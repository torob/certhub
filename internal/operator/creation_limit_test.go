package operator

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/torob/certhub/pkg/certhubclient"
	certerrors "github.com/torob/certhub/pkg/errors"
	"github.com/torob/certhub/pkg/material"
)

func TestCreationLimiter(t *testing.T) {
	now := time.Date(2026, 6, 26, 12, 0, 0, 0, time.UTC)
	limiter := newCreationLimiter(100)
	const interval = 24 * time.Hour / 50
	for i := range 50 {
		if wait := limiter.take("ns", now); wait != 0 {
			t.Fatalf("creation %d waits %s", i+1, wait)
		}
	}
	if wait := limiter.take("ns", now); wait != interval {
		t.Fatalf("wait above the burst = %s; want %s", wait, interval)
	}
	if wait := limiter.take("other", now); wait != 0 {
		t.Fatalf("another namespace waits %s", wait)
	}
	limiter.giveBack("ns")
	if wait := limiter.take("ns", now); wait != 0 {
		t.Fatalf("returned creation waits %s", wait)
	}

	now = now.Add(interval)
	if wait := limiter.take("ns", now); wait != 0 {
		t.Fatalf("creation after one interval waits %s", wait)
	}
	if wait := limiter.take("ns", now.Add(interval/4)); wait != 3*interval/4 {
		t.Fatalf("wait = %s; want the rest of the interval", wait)
	}
	if limiter.take("ns", now.Add(48*time.Hour)); len(limiter.fullAt) != 1 {
		t.Fatalf("limiter keeps %d namespaces; want only the active one", len(limiter.fullAt))
	}
}

// A namespace that creates a certificate whenever it can must stay at the limit
// in each period of 24 hours.
func TestCreationLimiterHoldsTheDailyNumber(t *testing.T) {
	start := time.Date(2026, 6, 26, 12, 0, 0, 0, time.UTC)
	for _, perDay := range []int{1, 2, 7, defaultMaxNewCertificatesPerDay} {
		limiter := newCreationLimiter(perDay)
		var created []time.Time
		for now := start; now.Before(start.Add(72 * time.Hour)); now = now.Add(time.Minute) {
			for limiter.take("ns", now) == 0 {
				created = append(created, now)
			}
			for now.Sub(created[0]) >= 24*time.Hour {
				created = created[1:]
			}
			if len(created) > perDay {
				t.Fatalf("limit %d: %d creations in the 24 hours before %s", perDay, len(created), now.Sub(start))
			}
		}
		// A namespace that uses everything at once gets half of the number on
		// each later day.
		if len(created) < perDay/2 {
			t.Fatalf("limit %d: only %d creations on the last day", perDay, len(created))
		}
	}
	unlimited := newCreationLimiter(0)
	for range 10 * defaultMaxNewCertificatesPerDay {
		if wait := unlimited.take("ns", start); wait != 0 {
			t.Fatalf("creation without a limit waits %s", wait)
		}
	}
	unlimited.giveBack("ns")
}

func TestCreationLimitSetting(t *testing.T) {
	const name = "CERTHUB_MAX_NEW_CERTIFICATES_PER_NAMESPACE_PER_DAY"
	load := func(namespaces, limit string) (Config, error) {
		return LoadConfig(func(key string) string {
			return map[string]string{"CERTHUB_URL": "https://certhub.example", "CERTHUB_TOKEN": validOperatorToken, "WATCH_NAMESPACES": namespaces, name: limit}[key]
		})
	}
	for _, tt := range []struct {
		namespaces, limit string
		want              int
	}{
		{"", "", defaultMaxNewCertificatesPerDay},
		{"apps,staging", "", defaultMaxNewCertificatesPerDay},
		{"apps", "", 0},
		{"apps", "20", 20},
		{"", "0", 0},
	} {
		cfg, err := load(tt.namespaces, tt.limit)
		if err != nil || cfg.MaxNewCertificatesPerNamespacePerDay != tt.want {
			t.Errorf("namespaces %q, limit %q: %d, %v; want %d", tt.namespaces, tt.limit, cfg.MaxNewCertificatesPerNamespacePerDay, err, tt.want)
		}
	}
	for _, limit := range []string{"-1", "many", "1.5"} {
		if _, err := load("", limit); err == nil {
			t.Errorf("limit %q was accepted", limit)
		}
	}
}

// creationCounter is a Certhub without certificates that accepts all new ones.
type creationCounter struct{ created atomic.Int64 }

func (b *creationCounter) GetTLSMaterial(context.Context, certhubclient.CertificateCriteria, certhubclient.RequestOptions) (*material.TLSMaterial, certhubclient.ResponseMeta, error) {
	return nil, certhubclient.ResponseMeta{StatusCode: http.StatusNotFound}, apiError(http.StatusNotFound, certerrors.CodeCertificateNotFound, false, nil)
}

func (b *creationCounter) EnsureCertificate(context.Context, certhubclient.CertificateCriteria, certhubclient.RequestOptions) (*certhubclient.CertificateResponse, certhubclient.ResponseMeta, error) {
	b.created.Add(1)
	return &certhubclient.CertificateResponse{}, certhubclient.ResponseMeta{StatusCode: http.StatusAccepted}, nil
}

func TestRuntimeUsesTheCreationLimitSetting(t *testing.T) {
	for limit, want := range map[int]int64{0: 3, 1: 1} {
		kube := newFakeKube()
		for _, name := range []string{"first", "second", "third"} {
			kube.put("ADDED", heldCertificate("ns", name))
		}
		backend := &creationCounter{}
		runtime := &Runtime{
			Config: Config{
				WatchNamespaces:                      []string{"ns"},
				MetricsBindAddr:                      "127.0.0.1:0",
				ResyncInterval:                       time.Hour,
				ReconcileBackoff:                     time.Hour,
				MaxNewCertificatesPerNamespacePerDay: limit,
			},
			Kube:    kube,
			Backend: backend,
			Metrics: NewMetrics(),
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- runtime.Run(ctx, io.Discard) }()
		// Each Certificate gets its status in its first reconcile.
		reconciled := func() bool {
			kube.mu.Lock()
			defer kube.mu.Unlock()
			return kube.statusUpdates >= 3
		}
		for deadline := time.Now().Add(5 * time.Second); !reconciled() && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if got := backend.created.Load(); got != want {
			t.Errorf("limit %d: %d creations, want %d", limit, got, want)
		}
	}
}

func TestReconcileDelaysCreationsAboveNamespaceLimit(t *testing.T) {
	notFound := materialResponse{err: apiError(http.StatusNotFound, certerrors.CodeCertificateNotFound, false, nil)}
	created := ensureResponse{value: &certhubclient.CertificateResponse{}, meta: certhubclient.ResponseMeta{StatusCode: http.StatusAccepted}}
	kube := newFakeKube()
	backend := &fakeBackend{}
	reconciler := testReconciler(kube, backend)
	reconciler.creations = newCreationLimiter(20)
	const burst, interval = 10, 24 * time.Hour / 10
	now := reconciler.Now()
	reconciler.Now = func() time.Time { return now }
	reconcile := func(namespace string, i int, ensures ...ensureResponse) (*CerthubCertificate, Result) {
		t.Helper()
		cert := heldCertificate(namespace, fmt.Sprintf("cert-%d", i))
		backend.materials, backend.ensures = []materialResponse{notFound}, ensures
		result, err := reconciler.Reconcile(context.Background(), cert)
		if err != nil {
			t.Fatal(err)
		}
		if len(backend.ensures) != 0 {
			t.Fatalf("Certificate %d in %s was not created: %#v", i, namespace, result)
		}
		return cert, result
	}

	// A request that creates nothing does not count.
	refused := ensureResponse{err: apiError(http.StatusConflict, certerrors.CodeIssuerNotConfigured, false, nil)}
	for i := range 2 * burst {
		reconcile("ns", i, refused)
	}
	for i := range burst {
		reconcile("ns", i, created)
	}
	kube.events = nil
	cert, result := reconcile("ns", burst)
	if result.Result != "creation_rate_limited" || !result.Pending || result.RequeueAfter != interval {
		t.Fatalf("result above the limit = %#v", result)
	}
	ready, _ := findCondition(cert.Status, ConditionReady)
	if cert.Status.Phase != PhasePending || ready.Status != ConditionFalse || ready.Reason != "CreationRateLimited" || ready.Message == "" {
		t.Fatalf("status above the limit = %#v", cert.Status)
	}
	if len(kube.events) != 1 || kube.events[0].Reason != "CertificatePending" {
		t.Fatalf("events = %#v", kube.events)
	}
	reconcile("other", 0, created)

	now = now.Add(interval)
	if _, result := reconcile("ns", burst, created); result.Result != "certificate_created" {
		t.Fatalf("result after the wait = %#v", result)
	}
}
