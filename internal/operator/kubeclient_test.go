package operator

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/torob/certhub/pkg/netretry"
)

func TestRESTKubeClientRetriesListsInPlaceOnly(t *testing.T) {
	unavailableUntil := func(t *testing.T, call int, value any) (*RESTKubeClient, *int) {
		t.Helper()
		calls := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			requireKubeAuth(t, r)
			if r.Method != http.MethodGet {
				t.Errorf("method = %s; want GET", r.Method)
			}
			if calls < call {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			writeKubeJSON(t, w, value)
		}))
		t.Cleanup(server.Close)
		client := testRESTKubeClient(server.URL)
		client.retry = netretry.Policy{MaxAttempts: 3, InitialBackoff: time.Nanosecond, MaxBackoff: time.Nanosecond}
		return client, &calls
	}

	t.Run("list eventually succeeds", func(t *testing.T) {
		client, calls := unavailableUntil(t, 2, map[string]any{"items": []CerthubCertificate{*testCertificate()}})
		items, err := listAllCertificates(context.Background(), client, "ns")
		if err != nil || len(items) != 1 {
			t.Fatalf("list = %d items, %v", len(items), err)
		}
		if *calls != 2 {
			t.Fatalf("list calls = %d; want 2", *calls)
		}
	})

	// A reconcile must not sleep between two tries, so the scheduler repeats it.
	t.Run("read of a reconcile is sent once", func(t *testing.T) {
		client, calls := unavailableUntil(t, 100, nil)
		_, secretErr := client.GetSecret(context.Background(), "ns", "token")
		_, certificateErr := client.GetCertificate(context.Background(), "ns", "gateway")
		for _, err := range []error{secretErr, certificateErr} {
			var transient *transientReadError
			if !errors.As(err, &transient) || transient.retryAfter != time.Second {
				t.Fatalf("503 read error = %#v; want a transient error with Retry-After", err)
			}
		}
		if *calls != 2 {
			t.Fatalf("GET calls = %d; want one for each read", *calls)
		}
	})

	t.Run("refused read is not transient", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
		defer server.Close()
		_, err := testRESTKubeClient(server.URL).GetSecret(context.Background(), "ns", "token")
		var transient *transientReadError
		if err == nil || errors.As(err, &transient) {
			t.Fatalf("403 read error = %#v; want a permanent error", err)
		}
	})

	t.Run("POST is not replayed", func(t *testing.T) {
		getCalls := 0
		postCalls := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requireKubeAuth(t, r)
			switch r.Method {
			case http.MethodGet:
				getCalls++
				http.NotFound(w, r)
			case http.MethodPost:
				postCalls++
				w.WriteHeader(http.StatusServiceUnavailable)
			default:
				t.Fatalf("unexpected method %s", r.Method)
			}
		}))
		defer server.Close()
		client := testRESTKubeClient(server.URL)
		client.retry = netretry.Policy{MaxAttempts: 3, InitialBackoff: time.Nanosecond, MaxBackoff: time.Nanosecond}
		err := client.CreateOrUpdateSecret(context.Background(), ownedSecret(testCertificate(), "etag"))
		if err == nil {
			t.Fatal("503 mutation unexpectedly succeeded")
		}
		if getCalls != 1 || postCalls != 1 {
			t.Fatalf("GET calls=%d POST calls=%d; want 1 each", getCalls, postCalls)
		}
	})
}

func TestRESTKubeClientSecretCreateUpdateDeleteUsesKubernetesRESTSemantics(t *testing.T) {
	ctx := context.Background()
	var stored *Secret
	var sawPost, sawOwnerReferencePatch, sawUpdatePatch, sawDelete bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requireKubeAuth(t, r)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/ns/secrets/gateway-tls":
			if stored == nil {
				http.NotFound(w, r)
				return
			}
			writeKubeJSON(t, w, stored)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/ns/secrets":
			requireKubeContentType(t, r, "application/json")
			var created Secret
			decodeKubeJSON(t, r, &created)
			if created.APIVersion != "v1" || created.Kind != "Secret" {
				t.Fatalf("create did not set apiVersion/kind: apiVersion=%q kind=%q", created.APIVersion, created.Kind)
			}
			if created.Metadata.Name != "gateway-tls" || created.Metadata.Namespace != "ns" || created.Type != SecretTypeTLS {
				t.Fatalf("unexpected created Secret metadata/type: name=%q namespace=%q type=%q", created.Metadata.Name, created.Metadata.Namespace, created.Type)
			}
			if got := string(created.Data["tls.key"]); got != "KEY1" {
				t.Fatalf("unexpected created Secret tls.key length=%d", len(got))
			}
			created.Metadata.UID = "secret-uid"
			created.Metadata.ResourceVersion = "rv-1"
			stored = &created
			sawPost = true
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/namespaces/ns/secrets/gateway-tls" && sawOwnerReferencePatch:
			requireKubeContentType(t, r, "application/merge-patch+json")
			var patch map[string]any
			decodeKubeJSON(t, r, &patch)
			metadata, _ := patch["metadata"].(map[string]any)
			if got := slices.Sorted(maps.Keys(metadata)); !slices.Equal(got, []string{"annotations", "labels", "ownerReferences", "resourceVersion"}) {
				t.Fatalf("update patch metadata fields = %q; want only operator-managed fields and resourceVersion", got)
			}
			if metadata["resourceVersion"] != "rv-owned" {
				t.Fatalf("update did not carry resourceVersion: %#v", metadata)
			}
			if patch["type"] != SecretTypeTLS {
				t.Fatalf("update patch type = %#v", patch["type"])
			}
			patched := applyJSONMergePatch(rawKubeObject(t, stored), patch)
			var updated Secret
			if err := json.Unmarshal(mustJSON(t, patched), &updated); err != nil {
				t.Fatal(err)
			}
			if got := string(updated.Data["tls.key"]); got != "KEY2" {
				t.Fatalf("unexpected updated Secret tls.key length=%d", len(got))
			}
			if !slices.Equal(updated.Metadata.OwnerReferences, []OwnerReference{certhubOwnerReference(testCertificate())}) {
				t.Fatalf("update patch changed owner references: %#v", updated.Metadata.OwnerReferences)
			}
			updated.Metadata.ResourceVersion = "rv-2"
			stored = &updated
			sawUpdatePatch = true
			writeKubeJSON(t, w, updated)
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/namespaces/ns/secrets/gateway-tls":
			if r.Header.Get("Content-Type") != "application/merge-patch+json" {
				t.Fatalf("owner-reference patch content type = %q", r.Header.Get("Content-Type"))
			}
			var patch struct {
				Metadata Metadata          `json:"metadata"`
				Type     string            `json:"type"`
				Data     map[string][]byte `json:"data"`
			}
			decodeKubeJSON(t, r, &patch)
			if patch.Metadata.ResourceVersion != "rv-1" || !slices.Equal(patch.Metadata.OwnerReferences, []OwnerReference{certhubOwnerReference(testCertificate())}) {
				t.Fatalf("unexpected owner-reference patch: %#v", patch.Metadata)
			}
			if patch.Type != "" || patch.Data != nil || patch.Metadata.Labels != nil || patch.Metadata.Annotations != nil {
				t.Fatalf("owner-reference migration included non-ownership fields: %#v", patch)
			}
			stored.Metadata.OwnerReferences = append([]OwnerReference(nil), patch.Metadata.OwnerReferences...)
			stored.Metadata.ResourceVersion = "rv-owned"
			sawOwnerReferencePatch = true
			writeKubeJSON(t, w, stored)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/namespaces/ns/secrets/gateway-tls":
			requireKubeContentType(t, r, "application/json")
			var opts struct {
				APIVersion    string `json:"apiVersion"`
				Kind          string `json:"kind"`
				Preconditions struct {
					UID             string `json:"uid"`
					ResourceVersion string `json:"resourceVersion"`
				} `json:"preconditions"`
			}
			decodeKubeJSON(t, r, &opts)
			if opts.APIVersion != "v1" || opts.Kind != "DeleteOptions" || opts.Preconditions.UID != "secret-uid" || opts.Preconditions.ResourceVersion != "rv-2" {
				t.Fatalf("unexpected delete options: %#v", opts)
			}
			stored = nil
			sawDelete = true
			w.WriteHeader(http.StatusOK)
		default:
			t.Fatalf("unexpected Kubernetes request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer server.Close()

	client := testRESTKubeClient(server.URL)
	cert := testCertificate()
	secret := ownedSecret(cert, "etag-1")
	secret.Data["tls.key"] = []byte("KEY1")
	if err := client.CreateOrUpdateSecret(ctx, secret); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if !sawPost {
		t.Fatalf("create did not POST")
	}
	stored.Metadata.OwnerReferences = nil
	if err := client.SetSecretOwnerReferences(ctx, stored, []OwnerReference{certhubOwnerReference(cert)}); err != nil {
		t.Fatalf("owner-reference migration failed: %v", err)
	}
	if !sawOwnerReferencePatch {
		t.Fatalf("owner-reference migration did not PATCH")
	}

	updated := ownedSecret(cert, "etag-2")
	updated.Metadata.OwnerReferences = []OwnerReference{certhubOwnerReference(cert)}
	updated.Data["tls.key"] = []byte("KEY2")
	if err := client.CreateOrUpdateSecret(ctx, updated); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !sawUpdatePatch {
		t.Fatalf("update did not send a merge patch")
	}

	if err := client.DeleteSecret(ctx, "ns", "gateway-tls", stored); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if !sawDelete {
		t.Fatalf("delete did not use Kubernetes delete preconditions")
	}
}

func TestRESTKubeClientOwnerReferenceCleanupRequiresVersionedSecret(t *testing.T) {
	client := &RESTKubeClient{}
	if err := client.SetSecretOwnerReferences(context.Background(), nil, nil); err == nil {
		t.Fatal("nil Secret accepted for owner-reference cleanup")
	}
	if err := client.SetSecretOwnerReferences(context.Background(), &Secret{Metadata: Metadata{Name: "gateway-tls", Namespace: "ns"}}, nil); err == nil {
		t.Fatal("unversioned Secret accepted for owner-reference cleanup")
	}
}

func TestRESTKubeClientRejectsAlteredOwnerReferencePatchResponse(t *testing.T) {
	created := time.Date(2026, time.July, 23, 12, 0, 0, 0, time.UTC)
	requested := []OwnerReference{certhubOwnerReference(testCertificate())}
	tests := []struct {
		name   string
		alter  func(*Secret)
		needle string
	}{
		{
			name: "requested owner reference omitted",
			alter: func(updated *Secret) {
				updated.Metadata.OwnerReferences = nil
			},
			needle: "does not match requested owner references",
		},
		{
			name: "TLS data changed",
			alter: func(updated *Secret) {
				updated.Metadata.OwnerReferences = append([]OwnerReference(nil), requested...)
				updated.Data["tls.key"] = []byte("ALTERED")
			},
			needle: "changed fields outside",
		},
		{
			name: "labels changed",
			alter: func(updated *Secret) {
				updated.Metadata.OwnerReferences = append([]OwnerReference(nil), requested...)
				updated.Metadata.Labels["admission.example/altered"] = "true"
			},
			needle: "changed fields outside",
		},
		{
			name: "owner reference shape changed",
			alter: func(updated *Secret) {
				updated.Metadata.OwnerReferences = append([]OwnerReference(nil), requested...)
				updated.Metadata.OwnerReferences[0].Controller = true
			},
			needle: "does not match requested owner references",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret := ownedSecret(testCertificate(), "etag")
			secret.Metadata.OwnerReferences = nil
			secret.Metadata.UID = "secret-uid"
			secret.Metadata.ResourceVersion = "rv-before"
			secret.Metadata.CreationTimestamp = &created
			secret.Metadata.Finalizers = []string{"example.test/secret-protection"}
			beforeData := append([]byte(nil), secret.Data["tls.key"]...)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requireKubeAuth(t, r)
				if r.Method != http.MethodPatch || r.URL.Path != "/api/v1/namespaces/ns/secrets/gateway-tls" {
					t.Fatalf("unexpected Kubernetes request: %s %s", r.Method, r.URL.String())
				}
				updated := cloneKubeSecret(t, secret)
				updated.Metadata.ResourceVersion = "rv-after"
				tt.alter(updated)
				writeKubeJSON(t, w, updated)
			}))
			defer server.Close()

			err := testRESTKubeClient(server.URL).SetSecretOwnerReferences(context.Background(), secret, requested)
			if err == nil || !strings.Contains(err.Error(), tt.needle) {
				t.Fatalf("altered patch response error = %v", err)
			}
			if secret.Metadata.ResourceVersion != "rv-before" || len(secret.Metadata.OwnerReferences) != 0 || string(secret.Data["tls.key"]) != string(beforeData) {
				t.Fatalf("rejected response was adopted by caller: %#v", secret)
			}
		})
	}
}

func TestRESTKubeClientDeleteWaitsForConfirmedAbsence(t *testing.T) {
	tests := []struct {
		name         string
		stillPresent bool
		wantPending  bool
	}{
		{name: "accepted and absent", stillPresent: false, wantPending: false},
		{name: "accepted but terminating", stillPresent: true, wantPending: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := testCertificate()
			secret := ownedSecret(cert, "etag")
			secret.Metadata.UID = "secret-uid"
			secret.Metadata.ResourceVersion = "rv-secret"
			getCalls := 0
			deleteCalls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requireKubeAuth(t, r)
				switch r.Method {
				case http.MethodGet:
					getCalls++
					if getCalls == 2 && !tt.stillPresent {
						http.NotFound(w, r)
						return
					}
					response := cloneKubeSecret(t, secret)
					if getCalls == 2 {
						now := time.Now().UTC()
						response.Metadata.DeletionTimestamp = &now
						response.Metadata.ResourceVersion = "rv-terminating"
					}
					writeKubeJSON(t, w, response)
				case http.MethodDelete:
					deleteCalls++
					w.WriteHeader(http.StatusAccepted)
				default:
					t.Fatalf("unexpected Kubernetes request: %s %s", r.Method, r.URL.String())
				}
			}))
			defer server.Close()

			err := testRESTKubeClient(server.URL).DeleteSecret(context.Background(), "ns", "gateway-tls", secret)
			if tt.wantPending != errors.Is(err, ErrDeletionPending) {
				t.Fatalf("delete error = %v, want pending=%v", err, tt.wantPending)
			}
			if getCalls != 2 || deleteCalls != 1 {
				t.Fatalf("GET calls=%d DELETE calls=%d, want 2 and 1", getCalls, deleteCalls)
			}
		})
	}
}

func TestRESTKubeClientRefusesUnownedExistingSecretBeforeUpdate(t *testing.T) {
	ctx := context.Background()
	putCalled := false
	cert := testCertificate()
	existing := ownedSecret(cert, "old")
	existing.Metadata.Annotations[AnnotationOwnerUID] = "other-owner"
	existing.Metadata.ResourceVersion = "rv-conflict"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requireKubeAuth(t, r)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/ns/secrets/gateway-tls":
			writeKubeJSON(t, w, existing)
		case (r.Method == http.MethodPut || r.Method == http.MethodPatch) && r.URL.Path == "/api/v1/namespaces/ns/secrets/gateway-tls":
			putCalled = true
			t.Fatalf("unowned Secret must not be updated")
		default:
			t.Fatalf("unexpected Kubernetes request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer server.Close()

	client := testRESTKubeClient(server.URL)
	err := client.CreateOrUpdateSecret(ctx, ownedSecret(cert, "new"))
	if err == nil || !strings.Contains(err.Error(), "not owned") {
		t.Fatalf("unexpected ownership error: %v", err)
	}
	if putCalled {
		t.Fatalf("unowned Secret was written")
	}
}

func TestRESTKubeClientStatusFinalizersListAndWatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sawStatus, sawFinalizers bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requireKubeAuth(t, r)
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/apis/certs.torob.dev/v1alpha1/namespaces/ns/certhubcertificates/gateway/status":
			requireKubeContentType(t, r, "application/json")
			var body CerthubCertificate
			decodeKubeJSON(t, r, &body)
			if body.APIVersion != APIVersion || body.Kind != Kind || body.Metadata.ResourceVersion != "rv-cert" || body.Status.Phase != PhaseReady || body.Status.ObservedGeneration != 4 {
				t.Fatalf("unexpected status body: %#v", body)
			}
			sawStatus = true
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPatch && r.URL.Path == "/apis/certs.torob.dev/v1alpha1/namespaces/ns/certhubcertificates/gateway":
			if ct := r.Header.Get("Content-Type"); ct != "application/merge-patch+json" {
				t.Fatalf("patch content-type = %q", ct)
			}
			var body struct {
				Metadata Metadata `json:"metadata"`
			}
			decodeKubeJSON(t, r, &body)
			if body.Metadata.ResourceVersion != "rv-cert" || len(body.Metadata.Finalizers) != 1 || body.Metadata.Finalizers[0] != Finalizer {
				t.Fatalf("unexpected finalizer patch: %#v", body)
			}
			sawFinalizers = true
			writeKubeJSON(t, w, CerthubCertificate{Metadata: Metadata{
				Name:            "gateway",
				Namespace:       "ns",
				ResourceVersion: "rv-finalizer",
				Finalizers:      []string{Finalizer},
			}})
		case r.Method == http.MethodGet && r.URL.Path == "/apis/certs.torob.dev/v1alpha1/namespaces/ns/certhubcertificates" && r.URL.RawQuery == "limit=50":
			writeKubeJSON(t, w, map[string]any{"items": []CerthubCertificate{*testCertificate()}})
		case r.Method == http.MethodGet && r.URL.Path == "/apis/certs.torob.dev/v1alpha1/namespaces/ns/certhubcertificates" && r.URL.Query().Get("watch") == "true":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"type":"ADDED","object":{"metadata":{"name":"gateway"}}}` + "\n"))
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
		default:
			t.Fatalf("unexpected Kubernetes request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer server.Close()

	client := testRESTKubeClient(server.URL)
	cert := testCertificate()
	cert.Metadata.ResourceVersion = "rv-cert"
	cert.Status.Phase = PhaseReady
	cert.Status.ObservedGeneration = 4
	if err := client.UpdateStatus(ctx, cert); err != nil {
		t.Fatalf("status update failed: %v", err)
	}
	if err := client.UpdateFinalizers(ctx, cert, []string{Finalizer}); err != nil {
		t.Fatalf("finalizer update failed: %v", err)
	}
	if cert.Metadata.ResourceVersion != "rv-finalizer" || !slices.Contains(cert.Metadata.Finalizers, Finalizer) {
		t.Fatalf("finalizer response metadata not adopted: %#v", cert.Metadata)
	}
	items, err := listAllCertificates(ctx, client, "ns")
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if len(items) != 1 || items[0].Metadata.Name != "gateway" {
		t.Fatalf("unexpected list result: %#v", items)
	}
	watch, err := client.WatchCertificateChanges(ctx, "ns")
	if err != nil {
		t.Fatalf("watch failed: %v", err)
	}
	select {
	case event := <-watch:
		if event.Type != "ADDED" || event.Certificate == nil || event.Certificate.Metadata.Name != "gateway" {
			t.Fatalf("unexpected watch event: %#v", event)
		}
	case <-time.After(time.Second):
		t.Fatalf("watch did not publish change")
	}
	cancel()
	select {
	case _, ok := <-watch:
		if ok {
			t.Fatalf("watch channel remained open after context cancellation")
		}
	case <-time.After(time.Second):
		t.Fatalf("watch channel did not close after context cancellation")
	}
	if !sawStatus || !sawFinalizers {
		t.Fatalf("status/finalizer calls missing: status=%v finalizers=%v", sawStatus, sawFinalizers)
	}
}

// A watch stream must outlive the whole-request timeout of normal API calls.
// The server sends the second event after that timeout on the same stream.
func TestRESTKubeClientWatchOutlivesRequestTimeout(t *testing.T) {
	var connections atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") != "true" {
			t.Errorf("unexpected Kubernetes request: %s %s", r.Method, r.URL.String())
			return
		}
		connections.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		_, _ = w.Write([]byte(`{"type":"ADDED","object":{"metadata":{"name":"first","resourceVersion":"10"}}}` + "\n"))
		flusher.Flush()
		select {
		case <-time.After(600 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte(`{"type":"MODIFIED","object":{"metadata":{"name":"second","resourceVersion":"11"}}}` + "\n"))
		flusher.Flush()
		<-r.Context().Done()
	}))
	defer server.Close()
	// Cancel before server.Close, which waits for the open watch handler.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client := testRESTKubeClient(server.URL)
	client.httpClient = &http.Client{Timeout: 200 * time.Millisecond}
	watch, err := client.WatchCertificateChanges(ctx, "ns")
	if err != nil {
		t.Fatalf("watch failed: %v", err)
	}
	for _, want := range []string{"first", "second"} {
		select {
		case event := <-watch:
			if event.Certificate == nil || event.Certificate.Metadata.Name != want {
				t.Fatalf("watch event = %#v; want %s", event, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("watch event %q not received; the stream was cut by the request timeout (connections=%d)", want, connections.Load())
		}
	}
	if got := connections.Load(); got != 1 {
		t.Fatalf("watch connections = %d; want one stream that outlives the 200ms request timeout", got)
	}
}

// Each watch asks the API server for a bounded stream, resumes from the last
// seen resourceVersion, and restarts with a re-list signal after 410 Gone.
func TestRESTKubeClientWatchResumesAndRelistsAfterGone(t *testing.T) {
	type watchRequest struct {
		timeoutSeconds  string
		bookmarks       string
		resourceVersion string
		hasVersion      bool
	}
	requests := make(chan watchRequest, 8)
	var connections atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if query.Get("watch") != "true" {
			t.Errorf("unexpected Kubernetes request: %s %s", r.Method, r.URL.String())
			return
		}
		_, hasVersion := query["resourceVersion"]
		requests <- watchRequest{
			timeoutSeconds:  query.Get("timeoutSeconds"),
			bookmarks:       query.Get("allowWatchBookmarks"),
			resourceVersion: query.Get("resourceVersion"),
			hasVersion:      hasVersion,
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		switch connections.Add(1) {
		case 1:
			_, _ = w.Write([]byte(`{"type":"ADDED","object":{"metadata":{"name":"gateway","resourceVersion":"5"}}}` + "\n"))
			_, _ = w.Write([]byte(`{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"7"}}}` + "\n"))
			flusher.Flush()
			// End the stream cleanly, as the API server does at timeoutSeconds.
			time.Sleep(watchMinHealthyDuration + 100*time.Millisecond)
		case 2:
			_, _ = w.Write([]byte(`{"type":"ERROR","object":{"kind":"Status","code":410,"reason":"Expired"}}` + "\n"))
			flusher.Flush()
		default:
			<-r.Context().Done()
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	watch, err := testRESTKubeClient(server.URL).WatchCertificateChanges(ctx, "ns")
	if err != nil {
		t.Fatalf("watch failed: %v", err)
	}
	for _, want := range []string{"ADDED", WatchEventRelist} {
		select {
		case event := <-watch:
			if event.Type != want {
				t.Fatalf("watch event = %#v; want %s", event, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("watch event %s not received", want)
		}
	}
	var got []watchRequest
	for len(got) < 3 {
		select {
		case request := <-requests:
			got = append(got, request)
		case <-time.After(3 * time.Second):
			t.Fatalf("watch requests = %#v; want 3", got)
		}
	}
	for i, request := range got {
		seconds, err := strconv.Atoi(request.timeoutSeconds)
		if err != nil || seconds < int(watchMinTimeout/time.Second) || seconds >= int((watchMinTimeout+watchTimeoutJitter)/time.Second) {
			t.Fatalf("watch %d timeoutSeconds = %q; want jittered 300..599", i+1, request.timeoutSeconds)
		}
		if request.bookmarks != "true" {
			t.Fatalf("watch %d allowWatchBookmarks = %q", i+1, request.bookmarks)
		}
	}
	if got[0].hasVersion {
		t.Fatalf("first watch resourceVersion = %q; want none", got[0].resourceVersion)
	}
	if got[1].resourceVersion != "7" {
		t.Fatalf("resumed watch resourceVersion = %q; want the bookmark version 7", got[1].resourceVersion)
	}
	if got[2].hasVersion {
		t.Fatalf("watch after 410 Gone resourceVersion = %q; want none", got[2].resourceVersion)
	}
}

// The list arrives in pages, and the caller gets the Certificates of a page
// before the client asks for the next one.
func TestRESTKubeClientListsInPages(t *testing.T) {
	var handled []string
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requireKubeAuth(t, r)
		query := r.URL.Query()
		requests = append(requests, query.Get("limit")+"/"+query.Get("continue"))
		page := func(token string, names ...string) {
			items := make([]CerthubCertificate, 0, len(names))
			for _, name := range names {
				item := *testCertificate()
				item.Metadata.Name = name
				items = append(items, item)
			}
			writeKubeJSON(t, w, map[string]any{"apiVersion": APIVersion, "items": items, "kind": Kind + "List", "metadata": map[string]any{"continue": token, "resourceVersion": "7"}})
		}
		switch query.Get("continue") {
		case "":
			page("page/2", "a", "b")
		case "page/2":
			if !slices.Equal(handled, []string{"a", "b"}) {
				t.Errorf("handled before the second page = %v; want the first page", handled)
			}
			page("page/3", "c")
		case "page/3":
			page("", "d")
		default:
			t.Errorf("unexpected continue token %q", query.Get("continue"))
		}
	}))
	defer server.Close()

	err := testRESTKubeClient(server.URL).ListCertificates(context.Background(), "ns", func(cert *CerthubCertificate) {
		if cert.Metadata.UID != "uid-1" || !slices.Equal(cert.Spec.Domains, []string{"gateway.example.com"}) {
			t.Errorf("listed Certificate = %#v", cert)
		}
		handled = append(handled, cert.Metadata.Name)
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(handled, []string{"a", "b", "c", "d"}) {
		t.Fatalf("handled = %v", handled)
	}
	if want := []string{"50/", "50/page/2", "50/page/3"}; !slices.Equal(requests, want) {
		t.Fatalf("list requests = %v; want %v", requests, want)
	}
}

func TestDecodeCertificatePage(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		maxBytes int64
		want     []string
		next     string
		wantErr  bool
	}{
		{name: "metadata first", body: `{"metadata":{"continue":"next"},"items":[{"metadata":{"name":"a"}}]}`, want: []string{"a"}, next: "next"},
		{name: "empty list", body: `{"items":[],"metadata":{}}`},
		{name: "null list", body: `{"items":null,"metadata":{}}`},
		// The CRD schema accepts a time in lower case, and time.Time does not.
		{name: "unreadable status", body: `{"items":[{"metadata":{"name":"a"},"status":{"conditions":[{"lastTransitionTime":"2026-01-01t00:00:00z"}]}},{"metadata":{"name":"b"}}]}`, want: []string{"a", "b"}},
		{name: "cut between items", body: `{"items":[{"metadata":{"name":"a"}},`, want: []string{"a"}, wantErr: true},
		{name: "cut after items", body: `{"items":[{"metadata":{"name":"a"}}]`, want: []string{"a"}, wantErr: true},
		{name: "not a list", body: `{"items":"a"}`, wantErr: true},
		{name: "not an object", body: `[]`, wantErr: true},
		{name: "empty body", wantErr: true},
		{name: "too large", body: `{"items":[{"metadata":{"name":"a"}},{"metadata":{"name":"b"}}],"metadata":{}}`, maxBytes: 40, want: []string{"a"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.maxBytes == 0 {
				tt.maxBytes = 1 << 10
			}
			var names []string
			next, err := decodeCertificatePage(io.NopCloser(strings.NewReader(tt.body)), tt.maxBytes, func(cert *CerthubCertificate) {
				names = append(names, cert.Metadata.Name)
			})
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v; want error %v", err, tt.wantErr)
			}
			if !slices.Equal(names, tt.want) || err == nil && next != tt.next {
				t.Fatalf("names = %v, next = %q; want %v, %q", names, next, tt.want, tt.next)
			}
		})
	}
}

func TestRESTKubeClientGetCertificate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requireKubeAuth(t, r)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/apis/certs.torob.dev/v1alpha1/namespaces/ns/certhubcertificates/gateway":
			writeKubeJSON(t, w, *testCertificate())
		case r.Method == http.MethodGet && r.URL.Path == "/apis/certs.torob.dev/v1alpha1/namespaces/ns/certhubcertificates/missing":
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Errorf("unexpected Kubernetes request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer server.Close()
	client := testRESTKubeClient(server.URL)

	cert, err := client.GetCertificate(context.Background(), "ns", "gateway")
	if err != nil || cert.Metadata.UID != "uid-1" {
		t.Fatalf("GetCertificate = %#v, %v", cert, err)
	}
	if _, err := client.GetCertificate(context.Background(), "ns", "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetCertificate missing error = %v; want ErrNotFound", err)
	}
}

func TestRESTKubeClientRejectsAlteredFinalizerPatchResponse(t *testing.T) {
	tests := []struct {
		name      string
		before    []string
		requested []string
		returned  []string
	}{
		{name: "addition omitted", requested: []string{Finalizer}},
		{name: "removal denied", before: []string{Finalizer}, returned: []string{Finalizer}},
		{
			name:      "unexpected finalizer added",
			before:    []string{"example.test/existing"},
			requested: []string{"example.test/existing", Finalizer},
			returned:  []string{"example.test/existing", Finalizer, "example.test/injected"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requireKubeAuth(t, r)
				if r.Method != http.MethodPatch {
					t.Fatalf("method = %s; want PATCH", r.Method)
				}
				writeKubeJSON(t, w, CerthubCertificate{Metadata: Metadata{
					Name: "gateway", Namespace: "ns", ResourceVersion: "rv-after", Finalizers: tt.returned,
				}})
			}))
			defer server.Close()
			cert := testCertificate()
			cert.Metadata.ResourceVersion = "rv-before"
			cert.Metadata.Finalizers = append([]string(nil), tt.before...)
			err := testRESTKubeClient(server.URL).UpdateFinalizers(context.Background(), cert, tt.requested)
			if err == nil || !strings.Contains(err.Error(), "does not match requested finalizers") {
				t.Fatalf("altered finalizer response error = %v", err)
			}
			if cert.Metadata.ResourceVersion != "rv-before" || !slices.Equal(cert.Metadata.Finalizers, tt.before) {
				t.Fatalf("rejected response was adopted: %#v", cert.Metadata)
			}
		})
	}
}

func listAllCertificates(ctx context.Context, lister CertificateLister, namespace string) ([]*CerthubCertificate, error) {
	var items []*CerthubCertificate
	err := lister.ListCertificates(ctx, namespace, func(cert *CerthubCertificate) { items = append(items, cert) })
	return items, err
}

func testRESTKubeClient(baseURL string) *RESTKubeClient {
	return &RESTKubeClient{
		baseURL:          baseURL,
		token:            "test-token",
		defaultNamespace: "ns",
		httpClient:       http.DefaultClient,
	}
}

func requireKubeAuth(t *testing.T, r *http.Request) {
	t.Helper()
	if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
		t.Fatalf("authorization header = %q", got)
	}
	if accept := r.Header.Get("Accept"); !strings.Contains(accept, "application/json") {
		t.Fatalf("accept header = %q", accept)
	}
}

func requireKubeContentType(t *testing.T, r *http.Request, want string) {
	t.Helper()
	if ct := r.Header.Get("Content-Type"); ct != want {
		t.Fatalf("content-type = %q, want %q", ct, want)
	}
}

func decodeKubeJSON(t *testing.T, r *http.Request, out any) {
	t.Helper()
	defer r.Body.Close()
	if err := json.NewDecoder(r.Body).Decode(out); err != nil {
		t.Fatalf("decode request body: %v", err)
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func cloneKubeSecret(t *testing.T, secret *Secret) *Secret {
	t.Helper()
	encoded, err := json.Marshal(secret)
	if err != nil {
		t.Fatal(err)
	}
	var clone Secret
	if err := json.Unmarshal(encoded, &clone); err != nil {
		t.Fatal(err)
	}
	return &clone
}

func writeKubeJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Fatalf("encode response: %v", err)
	}
}
