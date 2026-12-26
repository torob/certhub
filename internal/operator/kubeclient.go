package operator

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/torob/certhub/pkg/netretry"
)

const (
	serviceAccountDir       = "/var/run/secrets/kubernetes.io/serviceaccount"
	serviceAccountTokenFile = "token"
	serviceAccountCAFile    = "ca.crt"
	serviceAccountNSFile    = "namespace"
	// serviceAccountTokenReloadPeriod is how long the client uses a service
	// account token before it reads the token file again, as client-go does.
	// The kubelet writes a new projected token long before the old one
	// expires, so the client changes to it in time.
	serviceAccountTokenReloadPeriod = time.Minute
)

type CertificateLister interface {
	// ListCertificates calls handle for each Certificate of the namespace,
	// or of all namespaces when it is empty. An error can come after some
	// calls, so the caller must not take the list as complete then.
	ListCertificates(ctx context.Context, namespace string, handle func(*CerthubCertificate)) error
}

type CertificateGetter interface {
	GetCertificate(ctx context.Context, namespace, name string) (*CerthubCertificate, error)
}

type CertificateWatcher interface {
	WatchCertificateChanges(ctx context.Context, namespace string) (<-chan CertificateWatchEvent, error)
}

// WatchEventRelist is a synthetic watch event type. The watcher sends it,
// with no Certificate, after the API server expired the watch resourceVersion
// (410 Gone). DELETED events may be lost in that gap, so the receiver must
// list the namespace again.
const WatchEventRelist = "RELIST"

type CertificateWatchEvent struct {
	Type        string
	Certificate *CerthubCertificate
}

const (
	// kubeRequestTimeout bounds a whole non-watch Kubernetes API request.
	kubeRequestTimeout = 30 * time.Second
	// A watch asks the API server to end the stream after a random
	// timeoutSeconds in [watchMinTimeout, watchMinTimeout+watchTimeoutJitter),
	// so watches in many namespaces do not reconnect at the same time.
	watchMinTimeout    = 5 * time.Minute
	watchTimeoutJitter = 5 * time.Minute
	// watchDeadlineGrace is added to timeoutSeconds for the client-side
	// deadline that ends a watch whose connection silently died.
	watchDeadlineGrace = 30 * time.Second
	// A stream that ends cleanly after at least watchMinHealthyDuration is
	// resumed at once; a shorter one waits for the watch retry delay.
	watchMinHealthyDuration = time.Second
	// listPageSize is the number of Certificates in one list response. A page
	// of the largest objects must arrive within kubeRequestTimeout.
	listPageSize = 50
	// listPageMaxBytes is the size of a page of the largest objects that the
	// API server accepts (3 MiB each).
	listPageMaxBytes = listPageSize * 3 << 20
)

// transientReadError marks a read that failed for a moment, such as a
// connection error or a 503. The read is not repeated in place, because a
// sleeping worker would hold up other Certificates: the scheduler repeats the
// reconcile after the request retry delay.
type transientReadError struct {
	err        error
	retryAfter time.Duration
}

func (e *transientReadError) Error() string { return e.err.Error() }

func (e *transientReadError) Unwrap() error { return e.err }

type RESTKubeClient struct {
	baseURL string
	// token is a fixed bearer token. When tokenFile is set, it supplies the
	// token instead: the in-cluster service account token that the kubelet
	// rotates.
	token            string
	tokenFile        *cachedTokenFile
	defaultNamespace string
	httpClient       *http.Client
	retry            netretry.Policy
	client           netretry.Doer
}

func NewInClusterRESTKubeClient() (*RESTKubeClient, error) {
	return newInClusterRESTKubeClient(serviceAccountDir)
}

// newInClusterRESTKubeClient builds the client from the service account
// files in dir.
func newInClusterRESTKubeClient(dir string) (*RESTKubeClient, error) {
	host := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST"))
	port := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT"))
	if host == "" || port == "" {
		return nil, errors.New("Kubernetes service environment is not available")
	}
	tokenFile, err := newCachedTokenFile(filepath.Join(dir, serviceAccountTokenFile), serviceAccountTokenReloadPeriod)
	if err != nil {
		return nil, fmt.Errorf("read service account token: %w", err)
	}
	namespaceBytes, _ := os.ReadFile(filepath.Join(dir, serviceAccountNSFile))
	caPool, err := x509.SystemCertPool()
	if err != nil || caPool == nil {
		caPool = x509.NewCertPool()
	}
	if caBytes, err := os.ReadFile(filepath.Join(dir, serviceAccountCAFile)); err == nil {
		caPool.AppendCertsFromPEM(caBytes)
	}
	return &RESTKubeClient{
		baseURL:          "https://" + netJoinHostPort(host, port),
		tokenFile:        tokenFile,
		defaultNamespace: strings.TrimSpace(string(namespaceBytes)),
		// The client Timeout covers whole normal requests. Watches use a copy
		// without it (see watchClient), so the transport limits connect, TLS
		// handshake, and response-header time for every request.
		httpClient: &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    caPool,
			},
			DialContext:           (&net.Dialer{Timeout: kubeRequestTimeout, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: kubeRequestTimeout,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConnsPerHost:   maxReconciles,
		}, Timeout: kubeRequestTimeout},
		retry: netretry.DefaultPolicy(),
	}, nil
}

// cachedTokenFile caches a bearer token that is read from a file which is
// replaced in place, such as the projected service account token. current
// reads the file again when the cached token is older than period; reload
// reads it at once.
type cachedTokenFile struct {
	path   string
	period time.Duration
	now    func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

func newCachedTokenFile(path string, period time.Duration) (*cachedTokenFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f := &cachedTokenFile{path: path, period: period, now: time.Now}
	f.token = strings.TrimSpace(string(data))
	f.expires = f.now().Add(period)
	return f, nil
}

// current returns the cached token and reads the file again after the cache
// period.
func (f *cachedTokenFile) current() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.now().Before(f.expires) {
		f.readLocked()
	}
	return f.token
}

// reload reads the file at once, after the API server rejected the cached
// token, and returns the token that is cached now.
func (f *cachedTokenFile) reload() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.readLocked()
	return f.token
}

// readLocked keeps the last token when the file cannot be read or is empty:
// the kubelet replaces the file atomically, and the old token stays valid for
// some time after a rotation. The next call tries the file again.
func (f *cachedTokenFile) readLocked() {
	data, err := os.ReadFile(f.path)
	if err != nil {
		return
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return
	}
	f.token = token
	f.expires = f.now().Add(f.period)
}

// bearerToken returns the token for the next request: the current service
// account token of an in-cluster client, or the fixed token.
func (c *RESTKubeClient) bearerToken() string {
	if c.tokenFile != nil {
		return c.tokenFile.current()
	}
	return c.token
}

// send sends req with the current bearer token. When the API server answers
// 401 Unauthorized to an in-cluster client, send reads the service account
// token file again and, if the token changed, sends the request one more time
// with the new token. The API server rejects an unauthenticated request before
// it processes it, so this is also safe for a mutation.
func (c *RESTKubeClient) send(client netretry.Doer, req *http.Request) (*http.Response, error) {
	token := c.bearerToken()
	setBearerToken(req, token)
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized || c.tokenFile == nil {
		return resp, err
	}
	next := c.tokenFile.reload()
	if next == token {
		return resp, nil
	}
	retry := req.Clone(req.Context())
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return resp, nil
		}
		retry.Body = body
	} else if req.Body != nil && req.Body != http.NoBody {
		return resp, nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	setBearerToken(retry, next)
	return client.Do(retry)
}

func setBearerToken(req *http.Request, token string) {
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

func (c *RESTKubeClient) DefaultNamespace() string {
	if c == nil {
		return ""
	}
	return c.defaultNamespace
}

func (c *RESTKubeClient) GetSecret(ctx context.Context, namespace, name string) (*Secret, error) {
	namespace = c.resolveNamespace(namespace)
	var secret Secret
	if err := c.do(ctx, http.MethodGet, coreNamespacedPath(namespace, "secrets", name), nil, &secret, http.StatusOK); err != nil {
		return nil, err
	}
	return &secret, nil
}

func (c *RESTKubeClient) CreateOrUpdateSecret(ctx context.Context, secret *Secret) error {
	if secret == nil {
		return errors.New("Secret is required")
	}
	secret.APIVersion = "v1"
	secret.Kind = "Secret"
	existing, err := c.GetSecret(ctx, secret.Metadata.Namespace, secret.Metadata.Name)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return c.do(ctx, http.MethodPost, coreNamespacedPath(secret.Metadata.Namespace, "secrets", ""), secret, nil, http.StatusCreated, http.StatusOK)
		}
		return err
	}
	if err := checkWritableExistingSecret(existing, secret); err != nil {
		return err
	}
	return c.doPatch(ctx, coreNamespacedPath(secret.Metadata.Namespace, "secrets", secret.Metadata.Name), managedSecretPatch(existing, secret), nil, http.StatusOK)
}

// managedSecretPatch returns a JSON merge patch from the live Secret to the
// desired one that changes only the operator-managed fields. The desired
// labels and annotations are set, and labels, annotations, and finalizers
// that other tools added stay. The owner references are set to the desired
// list: the ownership checks permit no owner reference other than the
// operator's own, so this only adds or removes that one. The type and the
// data are operator-owned: a managed Secret contains only the expected TLS
// data keys, so live data keys that are not desired are removed. The live
// resourceVersion makes the API server refuse the patch with 409 Conflict if
// the Secret changed after the ownership check.
func managedSecretPatch(live, desired *Secret) map[string]any {
	data := make(map[string]any, len(live.Data)+len(desired.Data))
	for key := range live.Data {
		data[key] = nil
	}
	for key, value := range desired.Data {
		data[key] = value
	}
	labels := desired.Metadata.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	annotations := desired.Metadata.Annotations
	if annotations == nil {
		annotations = map[string]string{}
	}
	ownerReferences := desired.Metadata.OwnerReferences
	if ownerReferences == nil {
		ownerReferences = []OwnerReference{}
	}
	patch := map[string]any{
		"metadata": map[string]any{
			"resourceVersion": live.Metadata.ResourceVersion,
			"labels":          labels,
			"annotations":     annotations,
			"ownerReferences": ownerReferences,
		},
		"data": data,
	}
	if desired.Type != "" {
		patch["type"] = desired.Type
	}
	return patch
}

func (c *RESTKubeClient) SetSecretOwnerReferences(ctx context.Context, secret *Secret, ownerReferences []OwnerReference) error {
	if secret == nil {
		return errors.New("Secret is required")
	}
	if secret.Metadata.ResourceVersion == "" {
		return errors.New("set Secret owner references requires resourceVersion")
	}
	namespace := c.resolveNamespace(secret.Metadata.Namespace)
	body := map[string]any{"metadata": map[string]any{
		"resourceVersion": secret.Metadata.ResourceVersion,
		"ownerReferences": ownerReferences,
	}}
	var updated Secret
	if err := c.doPatch(ctx, coreNamespacedPath(namespace, "secrets", secret.Metadata.Name), body, &updated, http.StatusOK); err != nil {
		return err
	}
	if err := validateSecretOwnerReferencePatchResponse(secret, &updated, ownerReferences); err != nil {
		return err
	}
	secret.Metadata.ResourceVersion = updated.Metadata.ResourceVersion
	secret.Metadata.OwnerReferences = append([]OwnerReference(nil), updated.Metadata.OwnerReferences...)
	return nil
}

func (c *RESTKubeClient) DeleteSecret(ctx context.Context, namespace, name string, expected *Secret) error {
	namespace = c.resolveNamespace(namespace)
	existing, err := c.GetSecret(ctx, namespace, name)
	if err != nil {
		return err
	}
	if expected == nil {
		return errors.New("delete requires expected Secret ownership")
	}
	if err := checkWritableExistingSecret(existing, expected); err != nil {
		return err
	}
	body := map[string]any{
		"apiVersion": "v1",
		"kind":       "DeleteOptions",
		"preconditions": map[string]any{
			"uid":             existing.Metadata.UID,
			"resourceVersion": existing.Metadata.ResourceVersion,
		},
	}
	if err := c.do(ctx, http.MethodDelete, coreNamespacedPath(namespace, "secrets", name), body, nil, http.StatusOK, http.StatusAccepted, http.StatusNoContent); err != nil {
		return err
	}
	remaining, err := c.GetSecret(ctx, namespace, name)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("confirm Secret deletion: %w", err)
	}
	if remaining.Metadata.UID != existing.Metadata.UID {
		return fmt.Errorf("confirm Secret deletion: replacement Secret has UID %q, expected deleted UID %q", remaining.Metadata.UID, existing.Metadata.UID)
	}
	return fmt.Errorf("%w: Secret %s/%s with UID %q still exists", ErrDeletionPending, namespace, name, existing.Metadata.UID)
}

func (c *RESTKubeClient) UpdateStatus(ctx context.Context, cert *CerthubCertificate) error {
	body := map[string]any{
		"apiVersion": APIVersion,
		"kind":       Kind,
		"metadata": map[string]any{
			"name":            cert.Metadata.Name,
			"namespace":       cert.Metadata.Namespace,
			"resourceVersion": cert.Metadata.ResourceVersion,
		},
		"status": cert.Status,
	}
	return c.do(ctx, http.MethodPut, crPath(cert.Metadata.Namespace, cert.Metadata.Name)+"/status", body, nil, http.StatusOK)
}

func (c *RESTKubeClient) UpdateFinalizers(ctx context.Context, cert *CerthubCertificate, finalizers []string) error {
	body := map[string]any{"metadata": map[string]any{
		"resourceVersion": cert.Metadata.ResourceVersion,
		"finalizers":      finalizers,
	}}
	var updated CerthubCertificate
	if err := c.doPatch(ctx, crPath(cert.Metadata.Namespace, cert.Metadata.Name), body, &updated, http.StatusOK); err != nil {
		return err
	}
	if updated.Metadata.ResourceVersion == "" {
		return errors.New("Kubernetes finalizer patch response is missing resourceVersion")
	}
	if !equalStringMultiset(updated.Metadata.Finalizers, finalizers) {
		return fmt.Errorf("Kubernetes finalizer patch response does not match requested finalizers: requested=%q returned=%q", finalizers, updated.Metadata.Finalizers)
	}
	cert.Metadata.ResourceVersion = updated.Metadata.ResourceVersion
	cert.Metadata.Finalizers = append([]string(nil), updated.Metadata.Finalizers...)
	return nil
}

func validateSecretOwnerReferencePatchResponse(before, updated *Secret, requested []OwnerReference) error {
	if updated.Metadata.ResourceVersion == "" {
		return errors.New("Kubernetes Secret owner-reference patch response is missing resourceVersion")
	}
	if !equalOwnerReferenceMultiset(updated.Metadata.OwnerReferences, requested) {
		return fmt.Errorf("Kubernetes Secret owner-reference patch response does not match requested owner references")
	}
	if updated.Metadata.Name != before.Metadata.Name ||
		updated.Metadata.Namespace != before.Metadata.Namespace ||
		updated.Metadata.UID != before.Metadata.UID ||
		updated.Metadata.Generation != before.Metadata.Generation ||
		!equalTimes(updated.Metadata.CreationTimestamp, before.Metadata.CreationTimestamp) ||
		!reflect.DeepEqual(updated.Metadata.Labels, before.Metadata.Labels) ||
		!reflect.DeepEqual(updated.Metadata.Annotations, before.Metadata.Annotations) ||
		!equalStringMultiset(updated.Metadata.Finalizers, before.Metadata.Finalizers) ||
		!equalTimes(updated.Metadata.DeletionTimestamp, before.Metadata.DeletionTimestamp) ||
		updated.Type != before.Type ||
		!reflect.DeepEqual(updated.Data, before.Data) {
		return errors.New("Kubernetes Secret owner-reference patch response changed fields outside ownerReferences/resourceVersion")
	}
	return nil
}

func equalStringMultiset(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	counts := make(map[string]int, len(left))
	for _, value := range left {
		counts[value]++
	}
	for _, value := range right {
		counts[value]--
		if counts[value] < 0 {
			return false
		}
	}
	return true
}

func equalOwnerReferenceMultiset(left, right []OwnerReference) bool {
	if len(left) != len(right) {
		return false
	}
	counts := make(map[OwnerReference]int, len(left))
	for _, value := range left {
		counts[value]++
	}
	for _, value := range right {
		counts[value]--
		if counts[value] < 0 {
			return false
		}
	}
	return true
}

func equalTimes(left, right *time.Time) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.Equal(*right)
}

func (c *RESTKubeClient) EmitEvent(ctx context.Context, event Event) error {
	now := time.Now().UTC().Format(time.RFC3339)
	body := map[string]any{
		"apiVersion": "v1",
		"kind":       "Event",
		"metadata": map[string]any{
			"generateName": "certhub-operator-",
			"namespace":    event.Namespace,
		},
		"involvedObject": map[string]any{
			"apiVersion": APIVersion,
			"kind":       Kind,
			"name":       event.Name,
			"namespace":  event.Namespace,
		},
		"type":           event.Type,
		"reason":         event.Reason,
		"message":        event.Message,
		"source":         map[string]any{"component": "certhub-operator"},
		"firstTimestamp": now,
		"lastTimestamp":  now,
		"count":          1,
	}
	return c.do(ctx, http.MethodPost, coreNamespacedPath(event.Namespace, "events", ""), body, nil, http.StatusCreated, http.StatusOK)
}

// ListCertificates reads the list in pages and decodes one Certificate at a
// time, so a namespace with many large objects cannot exhaust the memory. A
// list runs outside the workers, so it can repeat a failed request in place.
func (c *RESTKubeClient) ListCertificates(ctx context.Context, namespace string, handle func(*CerthubCertificate)) error {
	if c == nil || c.httpClient == nil {
		return errors.New("Kubernetes REST client is not configured")
	}
	listPath := "/apis/" + APIGroup + "/v1alpha1/certhubcertificates"
	if namespace != "" {
		listPath = "/apis/" + APIGroup + "/v1alpha1/namespaces/" + url.PathEscape(namespace) + "/certhubcertificates"
	}
	query := url.Values{"limit": {strconv.Itoa(listPageSize)}}
	for {
		next, err := c.listCertificatePage(ctx, listPath, query, handle)
		if err != nil {
			return err
		}
		if next == "" {
			return nil
		}
		query.Set("continue", next)
	}
}

func (c *RESTKubeClient) listCertificatePage(ctx context.Context, listPath string, query url.Values, handle func(*CerthubCertificate)) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+listPath+"?"+query.Encode(), nil)
	if err != nil {
		return "", fmt.Errorf("build Kubernetes request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.send(c.retryClient(), req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", responseError(http.MethodGet, listPath, resp)
	}
	next, err := decodeCertificatePage(resp.Body, listPageMaxBytes, handle)
	if err != nil {
		return "", fmt.Errorf("decode Kubernetes list: %w", err)
	}
	return next, nil
}

// listedCertificate leaves out the status. The scheduler does not need it, and
// a user who can write the status of one Certificate must not be able to make
// the whole list unreadable.
type listedCertificate struct {
	Metadata Metadata               `json:"metadata"`
	Spec     CerthubCertificateSpec `json:"spec"`
}

// decodeCertificatePage calls handle for each item of a list response and
// returns the token of the next page.
func decodeCertificatePage(body io.ReadCloser, maxBytes int64, handle func(*CerthubCertificate)) (string, error) {
	dec := json.NewDecoder(http.MaxBytesReader(nil, body, maxBytes))
	if _, err := expectDelim(dec, '{'); err != nil {
		return "", err
	}
	var next string
	for dec.More() {
		field, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch field {
		case "items":
			// null is an empty list.
			if isList, err := expectDelim(dec, '['); err != nil {
				return "", err
			} else if !isList {
				continue
			}
			for dec.More() {
				var item listedCertificate
				if err := dec.Decode(&item); err != nil {
					return "", err
				}
				handle(&CerthubCertificate{Metadata: item.Metadata, Spec: item.Spec})
			}
			if _, err := dec.Token(); err != nil {
				return "", err
			}
		case "metadata":
			var metadata struct {
				Continue string `json:"continue"`
			}
			if err := dec.Decode(&metadata); err != nil {
				return "", err
			}
			next = metadata.Continue
		default:
			var ignored json.RawMessage
			if err := dec.Decode(&ignored); err != nil {
				return "", err
			}
		}
	}
	_, err := dec.Token()
	return next, err
}

// expectDelim reads the start of an object or a list. It returns false for a
// null value.
func expectDelim(dec *json.Decoder, want json.Delim) (bool, error) {
	token, err := dec.Token()
	if err != nil || token == nil {
		return false, err
	}
	if token != want {
		return false, fmt.Errorf("unexpected %v; want %v", token, want)
	}
	return true, nil
}

func (c *RESTKubeClient) GetCertificate(ctx context.Context, namespace, name string) (*CerthubCertificate, error) {
	var cert CerthubCertificate
	if err := c.do(ctx, http.MethodGet, crPath(c.resolveNamespace(namespace), name), nil, &cert, http.StatusOK); err != nil {
		return nil, err
	}
	return &cert, nil
}

// WatchCertificateChanges streams Certificate events until ctx ends. Each
// stream asks the API server to close it after a jittered timeoutSeconds and
// the next stream resumes from the last seen resourceVersion. After 410 Gone
// it restarts without a resourceVersion and sends WatchEventRelist.
func (c *RESTKubeClient) WatchCertificateChanges(ctx context.Context, namespace string) (<-chan CertificateWatchEvent, error) {
	ch := make(chan CertificateWatchEvent)
	go func() {
		defer close(ch)
		resourceVersion := ""
		for ctx.Err() == nil {
			switch c.watchOnce(ctx, namespace, &resourceVersion, ch) {
			case watchEnded:
			case watchExpired:
				resourceVersion = ""
				select {
				case ch <- CertificateWatchEvent{Type: WatchEventRelist}:
				case <-ctx.Done():
					return
				}
			default:
				sleepWatchRetry(ctx)
			}
		}
	}()
	return ch, nil
}

type watchOutcome int

const (
	watchFailed watchOutcome = iota
	watchEnded
	watchExpired
)

func (c *RESTKubeClient) watchOnce(ctx context.Context, namespace string, resourceVersion *string, ch chan<- CertificateWatchEvent) watchOutcome {
	if c == nil || c.httpClient == nil {
		return watchFailed
	}
	timeout := watchMinTimeout + rand.N(watchTimeoutJitter)
	query := url.Values{}
	query.Set("watch", "true")
	query.Set("allowWatchBookmarks", "true")
	query.Set("timeoutSeconds", strconv.Itoa(int(timeout/time.Second)))
	if *resourceVersion != "" {
		query.Set("resourceVersion", *resourceVersion)
	}
	watchPath := "/apis/" + APIGroup + "/v1alpha1/certhubcertificates"
	if namespace != "" {
		watchPath = "/apis/" + APIGroup + "/v1alpha1/namespaces/" + url.PathEscape(namespace) + "/certhubcertificates"
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout+watchDeadlineGrace)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.baseURL+watchPath+"?"+query.Encode(), nil)
	if err != nil {
		return watchFailed
	}
	req.Header.Set("Accept", "application/json")
	started := time.Now()
	resp, err := c.send(netretry.NewClient(c.watchClient(), c.retry), req)
	if err != nil {
		return watchFailed
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusGone {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return watchExpired
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return watchFailed
	}
	dec := json.NewDecoder(resp.Body)
	for {
		var envelope struct {
			Type   string          `json:"type"`
			Object json.RawMessage `json:"object"`
		}
		if err := dec.Decode(&envelope); err != nil {
			if errors.Is(err, io.EOF) && time.Since(started) >= watchMinHealthyDuration {
				return watchEnded
			}
			return watchFailed
		}
		switch envelope.Type {
		case "ADDED", "MODIFIED", "DELETED":
		case "BOOKMARK":
			var bookmark struct {
				Metadata Metadata `json:"metadata"`
			}
			if err := json.Unmarshal(envelope.Object, &bookmark); err == nil && bookmark.Metadata.ResourceVersion != "" {
				*resourceVersion = bookmark.Metadata.ResourceVersion
			}
			continue
		case "ERROR":
			var status struct {
				Code int `json:"code"`
			}
			if err := json.Unmarshal(envelope.Object, &status); err == nil && status.Code == http.StatusGone {
				return watchExpired
			}
			return watchFailed
		default:
			continue
		}
		var cert CerthubCertificate
		if err := json.Unmarshal(envelope.Object, &cert); err != nil {
			continue
		}
		if cert.Metadata.ResourceVersion != "" {
			*resourceVersion = cert.Metadata.ResourceVersion
		}
		select {
		case ch <- CertificateWatchEvent{Type: envelope.Type, Certificate: &cert}:
		case <-ctx.Done():
			return watchFailed
		}
	}
}

// watchClient returns the HTTP client for watch streams: the normal client
// without its whole-request Timeout, which would also cut the streaming body.
// The transport connect, TLS, and response-header limits still apply, and
// watchOnce bounds each stream with timeoutSeconds plus a grace period.
func (c *RESTKubeClient) watchClient() *http.Client {
	client := *c.httpClient
	client.Timeout = 0
	return &client
}

func sleepWatchRetry(ctx context.Context) {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (c *RESTKubeClient) do(ctx context.Context, method, requestPath string, body any, out any, okStatuses ...int) error {
	return c.doWithContentType(ctx, method, requestPath, "application/json", body, out, okStatuses...)
}

func (c *RESTKubeClient) doPatch(ctx context.Context, requestPath string, body any, out any, okStatuses ...int) error {
	return c.doWithContentType(ctx, http.MethodPatch, requestPath, "application/merge-patch+json", body, out, okStatuses...)
}

func (c *RESTKubeClient) doWithContentType(ctx context.Context, method, requestPath, contentType string, body any, out any, okStatuses ...int) error {
	if c == nil || c.httpClient == nil {
		return errors.New("Kubernetes REST client is not configured")
	}
	var payload io.Reader
	if body != nil {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(body); err != nil {
			return fmt.Errorf("encode Kubernetes request: %w", err)
		}
		payload = &buf
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+requestPath, payload)
	if err != nil {
		return fmt.Errorf("build Kubernetes request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.send(c.httpClient, req)
	if err != nil {
		if method == http.MethodGet && netretry.IsTransientForContext(ctx, err) {
			return &transientReadError{err: err}
		}
		return err
	}
	defer resp.Body.Close()
	for _, ok := range okStatuses {
		if resp.StatusCode == ok {
			if out != nil {
				return json.NewDecoder(resp.Body).Decode(out)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			return nil
		}
	}
	err = responseError(method, requestPath, resp)
	if method == http.MethodGet && netretry.RetryableStatus(resp.StatusCode) {
		return &transientReadError{err: err, retryAfter: netretry.ParseRetryAfter(resp.Header.Get("Retry-After"), time.Now().UTC())}
	}
	return err
}

func responseError(method, requestPath string, resp *http.Response) error {
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, resp.Body)
		return ErrNotFound
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("Kubernetes API %s %s failed: status=%d body=%s", method, requestPath, resp.StatusCode, Sanitize(string(data)))
}

// retryClient repeats a failed read in place. Only a list uses it: the
// requests of a reconcile must not sleep.
func (c *RESTKubeClient) retryClient() netretry.Doer {
	if c.client != nil {
		return c.client
	}
	return netretry.NewClient(c.httpClient, c.retry)
}

func (c *RESTKubeClient) resolveNamespace(namespace string) string {
	if namespace != "" {
		return namespace
	}
	return c.defaultNamespace
}

func coreNamespacedPath(namespace, resource, name string) string {
	p := "/api/v1/namespaces/" + url.PathEscape(namespace) + "/" + resource
	if name != "" {
		p += "/" + url.PathEscape(name)
	}
	return p
}

func crPath(namespace, name string) string {
	return "/apis/" + APIGroup + "/v1alpha1/namespaces/" + url.PathEscape(namespace) + "/certhubcertificates/" + url.PathEscape(name)
}

func netJoinHostPort(host, port string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}
