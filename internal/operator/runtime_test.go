package operator

import (
	"context"
	stderrors "errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/pkg/certhubclient"
	certerrors "github.com/torob/certhub/pkg/errors"
	"github.com/torob/certhub/pkg/material"
	"github.com/torob/certhub/pkg/netretry"
)

// backendFunc answers each material request with a function.
type backendFunc func(ctx context.Context, domain string) materialResponse

func (f backendFunc) GetTLSMaterial(ctx context.Context, criteria certhubclient.CertificateCriteria, _ certhubclient.RequestOptions) (*material.TLSMaterial, certhubclient.ResponseMeta, error) {
	response := f(ctx, strings.Join(criteria.Domains, ","))
	return response.value, response.meta, response.err
}

func (f backendFunc) EnsureCertificate(context.Context, certhubclient.CertificateCriteria, certhubclient.RequestOptions) (*certhubclient.CertificateResponse, certhubclient.ResponseMeta, error) {
	return nil, certhubclient.ResponseMeta{}, stderrors.New("unexpected ensure call")
}

var materialIsCurrent = materialResponse{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}}

// The Certificates of one namespace must not keep the operator from watch
// events, lists, and Certificates of another namespace, or from shutdown.
func TestRuntimeServesOtherNamespaceWhileOneIsBusy(t *testing.T) {
	tests := []struct {
		name    string
		respond func(ctx context.Context) materialResponse
	}{
		{name: "requests hang", respond: func(ctx context.Context) materialResponse {
			<-ctx.Done()
			return materialResponse{err: ctx.Err()}
		}},
		// A pass over all of them takes longer than their requeue delay, so
		// there is always one that is due.
		{name: "certificates are always due", respond: func(context.Context) materialResponse {
			time.Sleep(5 * time.Millisecond)
			return materialResponse{err: stderrors.New("connection refused")}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kube := newFakeKube()
			for i := range 40 {
				name := fmt.Sprintf("busy-%d", i)
				kube.put("ADDED", runtimeTestCertificate("busy", name, "uid-"+name, name+".example.com"))
			}
			kube.watchChannels = map[string]chan CertificateWatchEvent{"other": make(chan CertificateWatchEvent)}
			reconciled := make(chan string, 10)
			backend := backendFunc(func(ctx context.Context, domain string) materialResponse {
				if strings.HasPrefix(domain, "busy-") {
					return tt.respond(ctx)
				}
				reconciled <- domain
				return materialIsCurrent
			})
			runtime := runtimeUnderTest(kube, backend, []string{"busy", "other"}, time.Millisecond)
			runtime.Config.ResyncInterval = 50 * time.Millisecond
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stopped := make(chan error, 1)
			go func() { stopped <- runtime.Run(ctx, io.Discard) }()
			waitFor(t, "the busy namespace", func() bool {
				kube.mu.Lock()
				defer kube.mu.Unlock()
				return len(kube.gotCertificates) >= maxNamespaceReconciles
			})

			// The second event arrives only when the loop took the first one.
			event := kube.put("ADDED", runtimeTestCertificate("other", "new", "uid-new", "new.example.com")).event
			for range 2 {
				select {
				case kube.watchChannels["other"] <- event:
				case <-time.After(5 * time.Second):
					t.Fatal("the operator does not read watch events")
				}
			}
			select {
			case <-reconciled:
			case <-time.After(5 * time.Second):
				t.Fatal("a new Certificate of the other namespace was not reconciled")
			}
			waitFor(t, "a periodic list", func() bool {
				kube.mu.Lock()
				defer kube.mu.Unlock()
				lists := 0
				for _, namespace := range kube.listedNamespaces {
					if namespace == "other" {
						lists++
					}
				}
				return lists >= 3
			})
			cancel()
			select {
			case err := <-stopped:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the operator does not stop")
			}
		})
	}
}

// heldBackend holds each request until the test lets one of its namespace go.
// The domain is <name>.<namespace>.example.com.
type heldBackend struct {
	release map[string]chan materialResponse
}

func newHeldBackend(namespaces ...string) *heldBackend {
	backend := &heldBackend{release: map[string]chan materialResponse{}}
	for _, namespace := range namespaces {
		backend.release[namespace] = make(chan materialResponse)
	}
	return backend
}

func (b *heldBackend) backend() backendFunc {
	return func(ctx context.Context, domain string) materialResponse {
		select {
		case response := <-b.release[strings.Split(domain, ".")[1]]:
			return response
		case <-ctx.Done():
			return materialResponse{err: ctx.Err()}
		}
	}
}

func heldCertificate(namespace, name string) *CerthubCertificate {
	cert := runtimeTestCertificate(namespace, name, "uid-"+namespace+"-"+name, name+"."+namespace+".example.com")
	cert.Metadata.Finalizers = []string{Finalizer}
	return cert
}

func (s *scheduler) runningByNamespace() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	running := map[string]int{}
	for name, queue := range s.namespaces {
		if queue.running > 0 {
			running[name] = queue.running
		}
	}
	return running
}

func heldScheduler(t *testing.T, kube *fakeKube, backend backendFunc) (*scheduler, *time.Time, context.Context) {
	t.Helper()
	runtime := &Runtime{Config: Config{ResyncInterval: time.Hour, ReconcileBackoff: 5 * time.Second}, Kube: kube, Backend: backend}
	reconciler := testReconciler(kube, nil)
	reconciler.Backend = backend
	sched, clock := testScheduler(t, runtime, reconciler)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		sched.background.Wait()
	})
	return sched, clock, ctx
}

func TestSchedulerLimitsReconcilesOfOneNamespace(t *testing.T) {
	kube := newFakeKube()
	sched, clock, ctx := heldScheduler(t, kube, newHeldBackend("big", "late").backend())
	for i := range 20 {
		sched.handleWatchEvent(kube.put("ADDED", heldCertificate("big", fmt.Sprintf("cert-%d", i))))
	}
	sched.dispatch(ctx)
	if got := sched.runningByNamespace(); len(got) != 1 || got["big"] != maxNamespaceReconciles {
		t.Fatalf("running = %v; want %d of the only namespace", got, maxNamespaceReconciles)
	}
	if wake := sched.nextWake(); !wake.After(*clock) {
		t.Fatalf("next wake = %s; the loop would spin on Certificates that cannot get a worker", wake)
	}

	*clock = clock.Add(time.Second)
	sched.handleWatchEvent(kube.put("ADDED", heldCertificate("late", "cert")))
	sched.dispatch(ctx)
	if got := sched.runningByNamespace(); got["late"] != 1 || got["big"] != maxNamespaceReconciles {
		t.Fatalf("running = %v; want the late namespace served before the %d older Certificates", got, sched.queued())
	}
}

func TestSchedulerGivesWorkersToNamespacesInTurn(t *testing.T) {
	names := []string{"a", "b", "c", "d", "e", "f"}
	kube := newFakeKube()
	backend := newHeldBackend(names...)
	sched, _, ctx := heldScheduler(t, kube, backend.backend())
	for _, namespace := range names {
		for i := range 10 {
			sched.handleWatchEvent(kube.put("ADDED", heldCertificate(namespace, fmt.Sprintf("cert-%d", i))))
		}
	}
	sched.dispatch(ctx)
	first := sched.runningByNamespace()
	if len(first) != maxReconciles {
		t.Fatalf("running = %v; want one Certificate of %d namespaces", first, maxReconciles)
	}
	waiting := slices.IndexFunc(names, func(name string) bool { return first[name] == 0 })
	var served string
	for name := range first {
		served = name
	}

	backend.release[served] <- materialIsCurrent
	waitFor(t, "the end of a reconcile", func() bool { return len(sched.runningByNamespace()) == maxReconciles-1 })
	sched.dispatch(ctx)
	if got := sched.runningByNamespace(); got[names[waiting]] != 1 || got[served] != 0 {
		t.Fatalf("running = %v; want the free worker for namespace %s, which had none yet", got, names[waiting])
	}
}

func TestSchedulerRunsOneReconcilePerCertificate(t *testing.T) {
	const key = "ns/gateway"
	start := func(t *testing.T) (*scheduler, *fakeKube, *CerthubCertificate, func()) {
		t.Helper()
		kube := newFakeKube()
		backend := newHeldBackend("ns")
		sched, _, ctx := heldScheduler(t, kube, backend.backend())
		cert := heldCertificate("ns", "gateway")
		cert.Metadata.Finalizers = nil
		sched.handleWatchEvent(kube.put("ADDED", cert))
		if !sched.dispatch(ctx) {
			t.Fatal("new Certificate was not started")
		}
		waitFor(t, "the finalizer patch", func() bool {
			kube.mu.Lock()
			defer kube.mu.Unlock()
			return len(kube.operations) == 1
		})
		return sched, kube, cert, func() {
			t.Helper()
			if sched.dispatch(ctx) {
				t.Fatal("second reconcile of a running Certificate started")
			}
			backend.release["ns"] <- materialIsCurrent
			sched.background.Wait()
		}
	}
	due := func(sched *scheduler) bool {
		entry := sched.entries[key]
		return entry != nil && entry.index >= 0 && !entry.due.After(sched.now())
	}

	t.Run("change is reconciled afterwards", func(t *testing.T) {
		sched, kube, cert, finish := start(t)
		changed := cloneTestCertificate(cert)
		changed.Metadata.Generation++
		changed.Spec.Domains = []string{"other.ns.example.com"}
		sched.handleWatchEvent(kube.put("MODIFIED", changed))
		finish()
		if !due(sched) {
			t.Fatal("change during the reconcile was lost")
		}
	})
	t.Run("own finalizer patch is no change", func(t *testing.T) {
		sched, kube, cert, finish := start(t)
		patched := cloneTestCertificate(cert)
		patched.Metadata.Finalizers = []string{Finalizer}
		sched.handleWatchEvent(kube.put("MODIFIED", patched))
		finish()
		if due(sched) {
			t.Fatal("the operator's own patch started a second reconcile")
		}
	})
	t.Run("deleted Certificate leaves queue and metrics", func(t *testing.T) {
		sched, kube, cert, finish := start(t)
		sched.handleWatchEvent(kube.put("DELETED", cert))
		finish()
		if len(sched.entries) != 0 || len(sched.namespaces) != 0 {
			t.Fatalf("entries = %d, namespaces = %d; want none", len(sched.entries), len(sched.namespaces))
		}
		for _, line := range metricLines(sched.reconciler.Metrics) {
			if strings.Contains(line, `name="gateway"`) {
				t.Fatalf("metric of the deleted Certificate remained: %s", line)
			}
		}
	})
	t.Run("re-created Certificate is reconciled afterwards", func(t *testing.T) {
		sched, kube, cert, finish := start(t)
		sched.handleWatchEvent(kube.put("DELETED", cert))
		created := cloneTestCertificate(cert)
		created.Metadata.UID = "uid-new"
		sched.handleWatchEvent(kube.put("ADDED", created))
		finish()
		if !due(sched) || sched.entries[key].state.uid != "uid-new" {
			t.Fatalf("entry = %#v; want the new Certificate due", sched.entries[key])
		}
	})
}

func TestSchedulerStopsReconcileAtDeadline(t *testing.T) {
	kube := newFakeKube()
	sched, clock, ctx := heldScheduler(t, kube, newHeldBackend("ns").backend())
	if want := 30*time.Second + 2*time.Minute; (&Runtime{Config: Config{HTTPTimeout: time.Minute}}).newScheduler(nil, nil).reconcileTimeout != want {
		t.Fatalf("reconcile deadline does not leave time for two Certhub requests; want %s", want)
	}
	sched.reconcileTimeout = 20 * time.Millisecond
	sched.handleWatchEvent(kube.put("ADDED", heldCertificate("ns", "gateway")))
	sched.dispatch(ctx)
	sched.background.Wait()
	if entry := sched.entries["ns/gateway"]; entry.retry.failures != 1 || !entry.due.Equal(clock.Add(5*time.Second)) {
		t.Fatalf("entry = %#v; want the failure backoff after the deadline", entry)
	}
}

// The tries of a request wait in the queue. The status changes only after the
// last one.
func TestRuntimeRepeatsFailedRequestFromQueue(t *testing.T) {
	policy := netretry.Policy{MaxAttempts: 3, InitialBackoff: time.Second, MaxBackoff: 8 * time.Second}
	unavailable := &transientReadError{err: stderrors.New("status=503")}
	certhub := func(status int, retryAfter *int, err error) materialResponse {
		return materialResponse{meta: certhubclient.ResponseMeta{StatusCode: status, HeaderRetryAfterSeconds: retryAfter}, err: err}
	}
	internalError := certhub(http.StatusInternalServerError, nil, apiError(http.StatusInternalServerError, "internal_error", false, nil))
	html := certhub(http.StatusBadGateway, nil, stderrors.New("decode error response: status=502"))
	tests := []struct {
		name       string
		materials  []materialResponse
		secretErrs []error
		readErrs   []error
		// noStatus is set when the last try could not read the Certificate.
		noStatus bool
	}{
		{name: "Certhub error", materials: []materialResponse{internalError, internalError, internalError}},
		{name: "proxy error page", materials: []materialResponse{html, html, html}},
		{name: "Certhub connection", materials: slices.Repeat([]materialResponse{{err: io.ErrUnexpectedEOF}}, 3)},
		{name: "Secret read", secretErrs: []error{unavailable, unavailable, unavailable}},
		{name: "Certificate read", readErrs: []error{unavailable, unavailable, unavailable}, noStatus: true},
	}
	newRuntime := func(t *testing.T, backend *fakeBackend) (*scheduler, *time.Time, *fakeKube) {
		t.Helper()
		kube := newFakeKube()
		runtime := &Runtime{Config: Config{ResyncInterval: time.Hour, ReconcileBackoff: 5 * time.Second}, Kube: kube, Backend: backend}
		reconciler := testReconciler(kube, backend)
		reconciler.RetryPolicy = policy
		sched, clock := testScheduler(t, runtime, reconciler)
		sched.handleWatchEvent(kube.put("ADDED", heldCertificate("ns", "gateway")))
		return sched, clock, kube
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sched, clock, kube := newRuntime(t, &fakeBackend{materials: tt.materials})
			kube.secretErrs, kube.certificateErrs = tt.secretErrs, tt.readErrs
			entry := sched.entries["ns/gateway"]
			for try, longest := range []time.Duration{time.Second, 2 * time.Second} {
				sched.reconcileDue(context.Background())
				if delay := entry.due.Sub(*clock); delay <= 0 || delay > longest {
					t.Fatalf("delay after try %d = %s; want at most %s", try+1, delay, longest)
				}
				if kube.statusUpdates != 0 || len(kube.events) != 0 {
					t.Fatalf("status updates = %d, events = %v after try %d; want none before the last one", kube.statusUpdates, kube.events, try+1)
				}
				*clock = entry.due
			}
			sched.reconcileDue(context.Background())
			if delay := entry.due.Sub(*clock); delay != 5*time.Second || entry.retry != (retryCounts{failures: 1}) {
				t.Fatalf("delay = %s, counts = %+v after the last try; want the failure backoff", delay, entry.retry)
			}
			if got := kube.statusUpdates != 0; got == tt.noStatus {
				t.Fatalf("status updates after the last try = %d", kube.statusUpdates)
			}
		})
	}

	t.Run("next try succeeds", func(t *testing.T) {
		busy := certhub(http.StatusServiceUnavailable, ptr(7), apiError(http.StatusServiceUnavailable, certerrors.CodeServiceUnavailable, true, nil))
		sched, clock, kube := newRuntime(t, &fakeBackend{materials: []materialResponse{busy, materialIsCurrent}})
		entry := sched.entries["ns/gateway"]
		sched.reconcileDue(context.Background())
		if delay := entry.due.Sub(*clock); delay != 7*time.Second {
			t.Fatalf("delay = %s; want the Retry-After", delay)
		}
		*clock = entry.due
		sched.reconcileDue(context.Background())
		if entry.retry != (retryCounts{}) || entry.due.Sub(*clock) != time.Hour {
			t.Fatalf("entry = %#v; want a ready Certificate", entry)
		}
		if status := kube.certificatesByNamespace["ns"][0].Status; status.Phase != PhaseReady {
			t.Fatalf("status = %#v", status)
		}
	})
}

func TestHTTPBackendSendsEachRequestOnce(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"internal_error","message":"failed"}}`))
	}))
	defer server.Close()
	backend, err := NewHTTPBackendFromConfig(Config{CerthubURL: server.URL, Token: validOperatorToken, HTTPTimeout: 5 * time.Second, RetryPolicy: netretry.DefaultPolicy()})
	if err != nil {
		t.Fatal(err)
	}
	_, meta, err := backend.GetTLSMaterial(context.Background(), certhubclient.CertificateCriteria{Domains: []string{"example.com"}}, certhubclient.RequestOptions{})
	if err == nil || meta.StatusCode != http.StatusInternalServerError || calls != 1 {
		t.Fatalf("calls = %d, meta = %#v, err = %v; want one call, because a worker must not sleep between two tries", calls, meta, err)
	}
}

func TestRuntimePendingDelayGrowsUntilTheCertificateChanges(t *testing.T) {
	kube := newFakeKube()
	pending := materialResponse{err: apiError(http.StatusConflict, certerrors.CodeCertificateNotReady, true, ptr(5))}
	backend := &fakeBackend{materials: slices.Repeat([]materialResponse{pending}, 12)}
	runtime := &Runtime{Config: Config{ResyncInterval: time.Hour, ReconcileBackoff: 5 * time.Second}, Kube: kube, Backend: backend}
	sched, clock := testScheduler(t, runtime, testReconciler(kube, backend))
	cert := heldCertificate("ns", "gateway")
	sched.handleWatchEvent(kube.put("ADDED", cert))
	entry := sched.entries["ns/gateway"]
	check := func(want time.Duration) {
		t.Helper()
		sched.reconcileDue(context.Background())
		if got := entry.due.Sub(*clock); got != want {
			t.Fatalf("pending requeue = %s; want %s", got, want)
		}
	}
	for _, seconds := range []int{5, 10, 20, 40, 60, 60} {
		check(time.Duration(seconds) * time.Second)
		*clock = entry.due
	}
	check(time.Minute)

	cert.Spec.Domains = []string{"new.example.com"}
	sched.handleWatchEvent(kube.put("MODIFIED", cert))
	check(5 * time.Second)
	*clock = entry.due
	check(10 * time.Second)

	// The same name with a new UID is another Certificate, also when the
	// reconcile reads it before its event arrives.
	cert.Metadata.UID = "uid-2"
	sched.handleWatchEvent(kube.put("ADDED", cert))
	check(5 * time.Second)
	*clock = entry.due
	check(10 * time.Second)
	*clock = entry.due
	cert.Metadata.UID = "uid-3"
	kube.put("ADDED", cert)
	check(5 * time.Second)
}

func TestRequeueDelays(t *testing.T) {
	runtime := &Runtime{Config: Config{ResyncInterval: time.Hour, ReconcileBackoff: 90 * time.Second}}
	counts := retryCounts{requests: 1, failures: 2, pending: 3}
	tests := []struct {
		name   string
		result Result
		err    error
		delay  time.Duration
		counts retryCounts
	}{
		{name: "request retry", result: Result{RetryRequest: true, RequeueAfter: time.Second}, delay: time.Second, counts: retryCounts{requests: 2, failures: 2, pending: 3}},
		{name: "failure", result: Result{RetryWithBackoff: true}, delay: 6 * time.Minute, counts: retryCounts{failures: 3, pending: 3}},
		{name: "error", err: stderrors.New("failed"), delay: 6 * time.Minute, counts: retryCounts{failures: 3, pending: 3}},
		{name: "pending", result: Result{Pending: true, RequeueAfter: 5 * time.Second}, delay: 40 * time.Second, counts: retryCounts{pending: 4}},
		{name: "pending is never earlier than asked", result: Result{Pending: true, RequeueAfter: 2 * time.Minute}, delay: 2 * time.Minute, counts: retryCounts{pending: 4}},
		{name: "pending without a delay", result: Result{Pending: true}, delay: 90 * time.Second, counts: retryCounts{pending: 4}},
		{name: "ready", result: Result{RequeueAfter: time.Hour}, delay: time.Hour},
		{name: "terminal", delay: time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			delay, got := runtime.requeue(counts, tt.result, tt.err)
			if delay != tt.delay || got != tt.counts {
				t.Fatalf("requeue = %s, %+v; want %s, %+v", delay, got, tt.delay, tt.counts)
			}
		})
	}
}

// A namespace user can write a retry ID of 256 KiB. The queue must not keep
// it, however many Certificates carry one.
func TestSchedulerKeepsNoReconcileInput(t *testing.T) {
	kube := newFakeKube()
	sched, _ := testScheduler(t, &Runtime{Kube: kube}, testReconciler(kube, &fakeBackend{}))
	heap := func() int64 {
		var stats goruntime.MemStats
		// The second run also frees the buffers in pools.
		goruntime.GC()
		goruntime.GC()
		goruntime.ReadMemStats(&stats)
		return int64(stats.HeapAlloc)
	}
	before := heap()
	const count = 40
	for i := range count {
		cert := heldCertificate("ns", fmt.Sprintf("cert-%d", i))
		cert.Metadata.Annotations[AnnotationRetryID] = strings.Repeat("<", 256<<10)
		sched.observe("ns", cert)
	}
	grown := heap() - before
	t.Logf("queue of %d Certificates holds %d KiB", count, grown>>10)
	if grown > count*(256<<10)/4 {
		t.Fatal("the queue keeps the reconcile input")
	}
	if len(sched.entries) != count {
		t.Fatalf("entries = %d; want %d", len(sched.entries), count)
	}
}

func TestResyncDropsOnlyCertificatesThatAreGone(t *testing.T) {
	kube := newFakeKube()
	sched, _ := testScheduler(t, &Runtime{Config: Config{WatchNamespaces: []string{"ns"}}, Kube: kube}, testReconciler(kube, &fakeBackend{}))
	names := func() []string {
		var names []string
		for _, entry := range sched.entries {
			names = append(names, entry.name)
		}
		slices.Sort(names)
		return names
	}
	for _, name := range []string{"gone", "kept"} {
		sched.handleWatchEvent(kube.put("ADDED", heldCertificate("ns", name)))
	}
	kube.put("DELETED", heldCertificate("ns", "gone"))

	kube.listErrors = map[string]error{"ns": stderrors.New("connection reset after the first page")}
	if err := sched.resyncAll(context.Background()); err == nil {
		t.Fatal("list error was lost")
	}
	if got := names(); !slices.Equal(got, []string{"gone", "kept"}) {
		t.Fatalf("entries after an incomplete list = %v; want no change", got)
	}

	// The watch reports a Certificate that was created after the list was
	// read, before the list is applied.
	kube.listErrors = nil
	kube.afterListItems = func() {
		sched.handleWatchEvent(kube.put("ADDED", heldCertificate("ns", "new")))
	}
	if err := sched.resyncAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := names(); !slices.Equal(got, []string{"kept", "new"}) {
		t.Fatalf("entries = %v; want the deleted Certificate dropped and the new one kept", got)
	}
}
