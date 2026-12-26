package operator

import (
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/torob/certhub/internal/connlimit"
	"github.com/torob/certhub/pkg/netretry"
)

type Runtime struct {
	Config Config
	Kube   interface {
		KubernetesClient
		CertificateLister
		CertificateGetter
		CertificateWatcher
	}
	Backend BackendClient
	Logger  *slog.Logger
	Metrics *Metrics
}

type namespacedCertificateWatchEvent struct {
	namespace string
	event     CertificateWatchEvent
}

const (
	// maxReconcileBackoffDoublings caps the per-Certificate failure backoff at
	// ReconcileBackoff * 2^5 (32m with the 1m default), and never above
	// ResyncInterval.
	maxReconcileBackoffDoublings = 5
	// maxPendingDelay caps the requeue delay that doubles while a Certificate
	// stays pending.
	maxPendingDelay = time.Minute
	// maxReconciles is the number of reconciles that run at the same time. One
	// namespace gets at most maxNamespaceReconciles of them, so its slow
	// Certificates always leave workers to the other namespaces.
	maxReconciles          = 5
	maxNamespaceReconciles = 2
)

func NewInClusterRuntime(ctx context.Context, cfg Config) (*Runtime, error) {
	kube, err := NewInClusterRESTKubeClient()
	if err != nil {
		return nil, err
	}
	kube.retry = cfg.RetryPolicy
	kube.client = netretry.NewClient(kube.httpClient, cfg.RetryPolicy)
	backend, err := NewHTTPBackendFromConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Runtime{
		Config:  cfg,
		Kube:    kube,
		Backend: backend,
		Metrics: NewMetrics(),
	}, nil
}

func (r *Runtime) Run(ctx context.Context, stderr io.Writer) error {
	if r == nil || r.Kube == nil || r.Backend == nil {
		return errors.New("operator runtime is not configured")
	}
	logger := r.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	metrics := r.Metrics
	if metrics == nil {
		metrics = NewMetrics()
	}
	reconciler := NewReconciler(r.Kube, r.Backend)
	reconciler.Metrics = metrics
	if r.Config.ResyncInterval > 0 {
		reconciler.ResyncInterval = r.Config.ResyncInterval
	}
	if r.Config.ReconcileBackoff > 0 {
		reconciler.Backoff = r.Config.ReconcileBackoff
	}
	reconciler.RetryPolicy = r.Config.RetryPolicy
	reconciler.creations = newCreationLimiter(r.Config.MaxNewCertificatesPerNamespacePerDay)
	metrics.PerCertificate = r.Config.MetricsPerCertificate
	server := newMetricsServer(r.Config.MetricsBindAddr, metrics)
	errc := make(chan error, 1)
	go func() {
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	sched := r.newScheduler(reconciler, logger)
	ctx, cancel := context.WithCancel(ctx)
	defer sched.background.Wait()
	defer cancel()
	sched.background.Go(func() { sched.runLists(ctx) })
	watchCh, err := r.watchCertificateChanges(ctx)
	if err != nil {
		return err
	}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		sched.dispatch(ctx)
		resetTimer(timer, sched.nextWake().Sub(sched.now()))
		select {
		case <-ctx.Done():
			return nil
		case err := <-errc:
			return fmt.Errorf("metrics server failed: %w", err)
		case change := <-watchCh:
			sched.handleWatchEvent(change)
		case <-sched.wake:
		case <-timer.C:
		}
	}
}

// scheduler keeps one queue entry per CerthubCertificate, keyed by
// namespace/name, with its own due time and failure count. The runtime loop
// sleeps until the earliest due entry, so the requeue delay of one Certificate
// never reconciles another one. The reconciles and the lists have their own
// goroutines: they never keep the loop from watch events or shutdown.
type scheduler struct {
	runtime          *Runtime
	reconciler       *Reconciler
	logger           *slog.Logger
	now              func() time.Time
	reconcileTimeout time.Duration
	background       sync.WaitGroup
	// wake tells the loop, and relist the list goroutine, to look at the
	// state again.
	wake   chan struct{}
	relist chan struct{}

	// Only the list goroutine uses these two.
	nextResync     time.Time
	resyncFailures int

	// mu guards the fields below and all entries.
	mu         sync.Mutex
	entries    map[string]*scheduledCertificate
	namespaces map[string]*namespaceQueue
	running    int
	// turn is the number of started reconciles, lists that of started lists.
	turn  uint64
	lists uint64
	// expired holds the watched namespaces whose watch expired.
	expired map[string]struct{}
}

// namespaceQueue holds the waiting entries of one namespace and the number of
// its running reconciles. It exists as long as the namespace has an entry.
type namespaceQueue struct {
	waiting scheduleHeap
	running int
	// lastTurn is the turn in which the namespace last got a worker.
	lastTurn uint64
}

type scheduledCertificate struct {
	key       string
	namespace string
	name      string
	// scope is the watched namespace ("" for cluster scope) whose list and
	// watch own this entry.
	scope string
	state certificateState
	due   time.Time
	retry retryCounts
	// seen is the number of the newest list at the last sight of the
	// Certificate.
	seen uint64
	// A running entry is not in the queue, so no second reconcile of the same
	// Certificate starts. changed and deleted keep what the watch or a list
	// reports in the meantime; finish handles it.
	running bool
	changed bool
	deleted bool
	// index is the position in the queue, or -1.
	index int
}

// certificateState identifies a Certificate and its reconcile input. It keeps
// a digest of the input, because a namespace user decides how long the input
// is.
type certificateState struct {
	uid   string
	input [sha256.Size]byte
}

// retryCounts counts the results in a row that make the requeue delay grow.
type retryCounts struct {
	requests int
	failures int
	pending  int
}

// reconcileOutcome is what a reconcile reports to the scheduler.
type reconcileOutcome struct {
	gone  bool
	state certificateState
	retry retryCounts
	delay time.Duration
}

func (r *Runtime) newScheduler(reconciler *Reconciler, logger *slog.Logger) *scheduler {
	return &scheduler{
		runtime:    r,
		reconciler: reconciler,
		logger:     logger,
		now:        time.Now,
		// Enough for the two Certhub requests of a reconcile and the short
		// Kubernetes requests around them.
		reconcileTimeout: 2*r.Config.HTTPTimeout + kubeRequestTimeout,
		wake:             make(chan struct{}, 1),
		relist:           make(chan struct{}, 1),
		entries:          make(map[string]*scheduledCertificate),
		namespaces:       make(map[string]*namespaceQueue),
		expired:          make(map[string]struct{}),
	}
}

func (r *Runtime) resyncInterval() time.Duration {
	if r.Config.ResyncInterval > 0 {
		return r.Config.ResyncInterval
	}
	return 6 * time.Hour
}

func (r *Runtime) reconcileBackoff() time.Duration {
	if r.Config.ReconcileBackoff > 0 {
		return r.Config.ReconcileBackoff
	}
	return time.Minute
}

// failureBackoff returns the requeue delay after the given number of
// consecutive failures: ReconcileBackoff doubled per failure, capped.
func (r *Runtime) failureBackoff(failures int) time.Duration {
	base := r.reconcileBackoff()
	limit := base << maxReconcileBackoffDoublings
	if resync := r.resyncInterval(); limit > resync {
		limit = max(base, resync)
	}
	return doubledDelay(base, limit, failures)
}

func doubledDelay(delay, limit time.Duration, count int) time.Duration {
	for i := 1; i < count && delay < limit; i++ {
		delay *= 2
	}
	return min(delay, limit)
}

// requeue returns the delay before the next reconcile and the counts for it.
func (r *Runtime) requeue(retry retryCounts, result Result, err error) (time.Duration, retryCounts) {
	switch {
	case err == nil && result.RetryRequest:
		retry.requests++
		return result.RequeueAfter, retry
	case err != nil || result.RetryWithBackoff:
		retry.requests = 0
		retry.failures++
		return r.failureBackoff(retry.failures), retry
	case result.Pending:
		retry = retryCounts{pending: retry.pending + 1}
		first := result.RequeueAfter
		if first <= 0 {
			first = r.reconcileBackoff()
		}
		return doubledDelay(first, max(first, maxPendingDelay), retry.pending), retry
	case result.RequeueAfter > 0:
		return result.RequeueAfter, retryCounts{}
	default:
		return r.resyncInterval(), retryCounts{}
	}
}

// runLists lists all watched namespaces at start and at each resync, and a
// single one after its watch expired.
func (s *scheduler) runLists(ctx context.Context) {
	if err := s.resyncAll(ctx); err != nil && ctx.Err() == nil {
		s.logger.Error("operator initial list failed", "error", Sanitize(err.Error()))
	}
	timer := time.NewTimer(s.nextResync.Sub(s.now()))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.relist:
			s.resyncExpired(ctx)
		case <-timer.C:
			if err := s.resyncAll(ctx); err != nil && ctx.Err() == nil {
				s.logger.Error("operator periodic list failed", "error", Sanitize(err.Error()))
			}
		}
		resetTimer(timer, s.nextResync.Sub(s.now()))
	}
}

// resyncAll lists every watched namespace. It is the safety net for missed
// watch events: new or changed Certificates become due now, and queue entries
// whose Certificate is gone are dropped. Unchanged Certificates keep their
// own due time, so the list does not call the backend for them.
func (s *scheduler) resyncAll(ctx context.Context) error {
	var listErrors []error
	for _, namespace := range s.runtime.watchNamespaces() {
		if err := s.resyncNamespace(ctx, namespace); err != nil {
			listErrors = append(listErrors, fmt.Errorf("list namespace %q: %w", namespace, err))
		}
	}
	if len(listErrors) > 0 {
		s.resyncFailures++
		s.nextResync = s.now().Add(s.runtime.failureBackoff(s.resyncFailures))
	} else {
		s.resyncFailures = 0
		s.nextResync = s.now().Add(s.runtime.resyncInterval())
	}
	return errors.Join(listErrors...)
}

func (s *scheduler) resyncExpired(ctx context.Context) {
	s.mu.Lock()
	expired := s.expired
	s.expired = make(map[string]struct{})
	s.mu.Unlock()
	for namespace := range expired {
		if err := s.resyncNamespace(ctx, namespace); err != nil {
			s.logger.Error("operator namespace list after expired watch failed", "namespace", namespace, "error", Sanitize(err.Error()))
			s.nextResync = s.now()
		}
	}
}

func (s *scheduler) resyncNamespace(ctx context.Context, scope string) error {
	s.mu.Lock()
	s.lists++
	list := s.lists
	s.mu.Unlock()
	err := s.runtime.Kube.ListCertificates(ctx, scope, func(cert *CerthubCertificate) {
		if cert.Metadata.Namespace == "" {
			cert.Metadata.Namespace = scope
		}
		s.observe(scope, cert)
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range s.entries {
		// The watch can report a Certificate that is newer than the list, so
		// drop only an entry that neither of them saw since the list started.
		if entry.scope == scope && entry.seen < list {
			s.forget(entry)
		}
	}
	return nil
}

// observe records the latest reconcile input of a Certificate. A new
// Certificate, a re-created one (new UID), or a changed input is due now with
// a fresh failure count, or at the end of a running reconcile. A status-only
// change keeps the current due time.
func (s *scheduler) observe(scope string, cert *CerthubCertificate) {
	key := certificateKey(cert.Metadata.Namespace, cert.Metadata.Name)
	state := certificateStateOf(cert)
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	if !ok {
		entry = &scheduledCertificate{
			key:       key,
			namespace: cert.Metadata.Namespace,
			name:      cert.Metadata.Name,
			scope:     scope,
			state:     state,
			seen:      s.lists,
			index:     -1,
		}
		s.entries[key] = entry
		if s.namespaces[entry.namespace] == nil {
			s.namespaces[entry.namespace] = &namespaceQueue{lastTurn: s.turn}
		}
		s.schedule(entry, s.now())
		return
	}
	entry.seen = s.lists
	if entry.state == state && !entry.deleted {
		return
	}
	entry.state, entry.deleted = state, false
	if entry.running {
		entry.changed = true
		return
	}
	entry.retry = retryCounts{}
	s.schedule(entry, s.now())
}

// forget drops an entry. The entry of a running reconcile stays until finish,
// because the reconcile can still export the conditions of the Certificate.
func (s *scheduler) forget(entry *scheduledCertificate) {
	if entry.running {
		entry.deleted = true
		return
	}
	queue := s.namespaces[entry.namespace]
	if entry.index >= 0 {
		heap.Remove(&queue.waiting, entry.index)
	}
	if len(queue.waiting) == 0 && queue.running == 0 {
		delete(s.namespaces, entry.namespace)
	}
	delete(s.entries, entry.key)
	s.reconciler.Metrics.ClearCertificateConditions(entry.namespace, entry.name)
}

func (s *scheduler) schedule(entry *scheduledCertificate, due time.Time) {
	entry.due = due
	queue := s.namespaces[entry.namespace]
	if entry.index < 0 {
		heap.Push(&queue.waiting, entry)
	} else {
		heap.Fix(&queue.waiting, entry.index)
	}
	signal(s.wake)
}

func (s *scheduler) handleWatchEvent(change namespacedCertificateWatchEvent) {
	if change.event.Type == WatchEventRelist {
		s.mu.Lock()
		s.expired[change.namespace] = struct{}{}
		s.mu.Unlock()
		signal(s.relist)
		return
	}
	cert := change.event.Certificate
	if cert == nil {
		return
	}
	if cert.Metadata.Namespace == "" {
		cert.Metadata.Namespace = change.namespace
	}
	switch change.event.Type {
	case "DELETED":
		s.mu.Lock()
		defer s.mu.Unlock()
		entry, ok := s.entries[certificateKey(cert.Metadata.Namespace, cert.Metadata.Name)]
		if ok && (entry.state.uid == cert.Metadata.UID || cert.Metadata.UID == "") {
			s.forget(entry)
		}
	case "ADDED", "MODIFIED":
		s.observe(change.namespace, cert)
	}
}

// nextWake returns the earliest time at which a Certificate is due that can
// get a worker. The end of a reconcile wakes the loop for the other ones.
func (s *scheduler) nextWake() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	wake := s.now().Add(time.Hour)
	if s.running >= maxReconciles {
		return wake
	}
	for _, queue := range s.namespaces {
		if next := queue.next(); next != nil && next.due.Before(wake) {
			wake = next.due
		}
	}
	return wake
}

// next returns the entry with the earliest due time, or nil when the
// namespace has none or already uses its share of the workers.
func (q *namespaceQueue) next() *scheduledCertificate {
	if len(q.waiting) == 0 || q.running >= maxNamespaceReconciles {
		return nil
	}
	return q.waiting[0]
}

// dispatch starts a reconcile for each due Certificate while workers are free
// and reports whether it started one. The namespaces with a due Certificate
// take turns: the one that got no worker for the longest time comes first.
func (s *scheduler) dispatch(ctx context.Context) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	started := false
	for s.running < maxReconciles && ctx.Err() == nil {
		now := s.now()
		var queue *namespaceQueue
		for _, candidate := range s.namespaces {
			next := candidate.next()
			if next == nil || next.due.After(now) {
				continue
			}
			if queue == nil || candidate.lastTurn < queue.lastTurn {
				queue = candidate
			}
		}
		if queue == nil {
			break
		}
		entry := heap.Pop(&queue.waiting).(*scheduledCertificate)
		entry.running = true
		s.running++
		queue.running++
		s.turn++
		queue.lastTurn = s.turn
		state, retry := entry.state, entry.retry
		s.background.Go(func() {
			s.finish(entry, s.reconcile(ctx, entry.namespace, entry.name, state, retry))
		})
		started = true
	}
	return started
}

// finish puts the entry of an ended reconcile back into the queue. A change
// that the reconcile did not read yet makes it due now.
func (s *scheduler) finish(entry *scheduledCertificate, outcome reconcileOutcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer signal(s.wake)
	s.running--
	s.namespaces[entry.namespace].running--
	// The watch also reports the operator's own finalizer patch, which is
	// part of the state after the reconcile.
	changed := entry.changed && entry.state != outcome.state
	entry.running, entry.changed = false, false
	switch {
	case entry.deleted || outcome.gone && !changed:
		s.forget(entry)
	case changed:
		entry.retry = retryCounts{}
		s.schedule(entry, s.now())
	default:
		entry.state, entry.retry = outcome.state, outcome.retry
		s.schedule(entry, s.now().Add(outcome.delay))
	}
}

// reconcile reads the Certificate fresh from the Kubernetes API, so one that
// was deleted while its DELETED event was missed is dropped, and reconciles
// it. It runs in a worker and does not use the scheduler state.
func (s *scheduler) reconcile(ctx context.Context, namespace, name string, state certificateState, retry retryCounts) reconcileOutcome {
	ctx, cancel := context.WithTimeout(ctx, s.reconcileTimeout)
	defer cancel()
	reconciler := *s.reconciler
	reconciler.attempt = retry.requests + 1
	cert, err := s.runtime.Kube.GetCertificate(ctx, namespace, name)
	if errors.Is(err, ErrNotFound) {
		return reconcileOutcome{gone: true}
	}
	if err != nil {
		result, ok := reconciler.retryRead(err)
		if !ok {
			result = failureResult("certificate_read_failed", s.runtime.reconcileBackoff())
		}
		delay, retry := s.runtime.requeue(retry, result, nil)
		s.logger.Error("CerthubCertificate read failed", "namespace", namespace, "name", name, "result_requeue_after", delay.String(), "error", Sanitize(err.Error()))
		return reconcileOutcome{state: state, retry: retry, delay: delay}
	}
	if cert.Metadata.Namespace == "" {
		cert.Metadata.Namespace = namespace
	}
	if cert.Metadata.UID != state.uid {
		retry = retryCounts{}
		reconciler.attempt = 1
	}
	reconcileID := fmt.Sprintf("operator-%s-%d", cert.Metadata.UID, time.Now().UTC().UnixNano())
	reconciler.NewRequestID = func(*CerthubCertificate) string { return reconcileID }
	start := time.Now()
	result, err := reconciler.Reconcile(ctx, cert)
	reconciler.Metrics.ObserveReconcileDuration(time.Since(start).Seconds())
	delay, retry := s.runtime.requeue(retry, result, err)
	resultLabel := result.Result
	if resultLabel == "" {
		resultLabel = "unknown"
	}
	attrs := []any{"namespace", cert.Metadata.Namespace, "name", cert.Metadata.Name, "reconcile_id", reconcileID, "result", resultLabel, "result_requeue_after", delay.String()}
	if result.BackendCode != "" {
		attrs = append(attrs, "backend_error_code", result.BackendCode)
	}
	if cert.Status.CertificateID != "" {
		attrs = append(attrs, "certificate_id", cert.Status.CertificateID)
	}
	if err != nil {
		attrs = append(attrs, "error", Sanitize(err.Error()))
		s.logger.Error("CerthubCertificate reconcile failed", attrs...)
	} else {
		s.logger.Info("CerthubCertificate reconciled", attrs...)
	}
	// The state after Reconcile contains the operator's own finalizer patch,
	// so the watch event for it does not trigger a second reconcile.
	return reconcileOutcome{state: certificateStateOf(cert), retry: retry, delay: delay}
}

// signal wakes the reader of ch, which looks at all state when it wakes.
func signal(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// scheduleHeap is a min-heap of queue entries ordered by due time.
type scheduleHeap []*scheduledCertificate

func (h scheduleHeap) Len() int { return len(h) }

func (h scheduleHeap) Less(i, j int) bool { return h[i].due.Before(h[j].due) }

func (h scheduleHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}

func (h *scheduleHeap) Push(x any) {
	entry := x.(*scheduledCertificate)
	entry.index = len(*h)
	*h = append(*h, entry)
}

func (h *scheduleHeap) Pop() any {
	old := *h
	entry := old[len(old)-1]
	old[len(old)-1] = nil
	entry.index = -1
	*h = old[:len(old)-1]
	return entry
}

func (r *Runtime) watchNamespaces() []string {
	if len(r.Config.WatchNamespaces) == 0 {
		return []string{""}
	}
	return r.Config.WatchNamespaces
}

func (r *Runtime) watchCertificateChanges(ctx context.Context) (<-chan namespacedCertificateWatchEvent, error) {
	namespaces := r.watchNamespaces()
	events := make(chan namespacedCertificateWatchEvent)
	for _, namespace := range namespaces {
		watch, err := r.Kube.WatchCertificateChanges(ctx, namespace)
		if err != nil {
			return nil, fmt.Errorf("watch namespace %q: %w", namespace, err)
		}
		go r.forwardNamespaceWatch(ctx, namespace, watch, events)
	}
	return events, nil
}

func (r *Runtime) forwardNamespaceWatch(ctx context.Context, namespace string, watch <-chan CertificateWatchEvent, events chan<- namespacedCertificateWatchEvent) {
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-watch:
			if !ok {
				if ctx.Err() != nil {
					return
				}
				timer := time.NewTimer(5 * time.Second)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				next, err := r.Kube.WatchCertificateChanges(ctx, namespace)
				if err != nil {
					continue
				}
				watch = next
				continue
			}
			select {
			case events <- namespacedCertificateWatchEvent{namespace: namespace, event: event}:
			case <-ctx.Done():
				return
			}
		}
	}
}

func certificateKey(namespace, name string) string {
	return namespace + "/" + name
}

func certificateStateOf(cert *CerthubCertificate) certificateState {
	value := struct {
		Spec              CerthubCertificateSpec `json:"spec"`
		Generation        int64                  `json:"generation,omitempty"`
		RetryID           string                 `json:"retryId,omitempty"`
		Finalizers        []string               `json:"finalizers,omitempty"`
		DeletionTimestamp *time.Time             `json:"deletionTimestamp,omitempty"`
	}{
		Spec:              cert.Spec,
		Generation:        cert.Metadata.Generation,
		RetryID:           cert.Metadata.Annotations[AnnotationRetryID],
		Finalizers:        cert.Metadata.Finalizers,
		DeletionTimestamp: cert.Metadata.DeletionTimestamp,
	}
	encoded, _ := json.Marshal(value)
	return certificateState{uid: cert.Metadata.UID, input: sha256.Sum256(encoded)}
}

func resetTimer(timer *time.Timer, delay time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(delay)
}

// metricsMaxConnections is far above the need of the kubelet and Prometheus.
const metricsMaxConnections = 256

// newMetricsServer serves the metrics and the probes. The port has no
// authentication, so the timeouts and the header limit bound what a client can
// hold when it does not finish its request or does not read the response. Above
// the connection limit a new connection closes an old one, so the probes still
// get an answer.
func newMetricsServer(addr string, metrics *Metrics) *http.Server {
	server := &http.Server{
		Addr:              addr,
		Handler:           metricsMux(metrics),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    8 << 10,
	}
	connlimit.Apply(server, metricsMaxConnections)
	return server
}

func metricsMux(metrics *Metrics) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", metrics.Handler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}
