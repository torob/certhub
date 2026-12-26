package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func readinessTestHandler(t *testing.T, checks staticReadiness) (http.Handler, string) {
	t.Helper()
	authSvc, token := testUserAuthService(t)
	return New(testConfig(t, ""), WithIdentityServices(authSvc, nil), WithReadinessChecker(checks)).Handler(), token
}

func getReadiness(handler http.Handler, method, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/v1/readiness", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decodeReadiness(t *testing.T, rec *httptest.ResponseRecorder) (bool, []ReadinessCheck) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing no-store header")
	}
	var body struct {
		Ready  *bool            `json:"ready"`
		Checks []ReadinessCheck `json:"checks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Ready == nil || body.Checks == nil {
		t.Fatalf("body = %s", rec.Body.String())
	}
	return *body.Ready, body.Checks
}

func TestReadinessReturnsChecksToUser(t *testing.T) {
	handler, token := readinessTestHandler(t, staticReadiness{
		{Name: "postgresql", Status: "ok"},
		{Name: "migrations", Status: "ok"},
		{Name: "encryption_key", Status: "ok"},
		{Name: "process_configuration", Status: "ok"},
	})
	ready, checks := decodeReadiness(t, getReadiness(handler, http.MethodGet, token))
	if !ready || len(checks) != 4 || checks[0] != (ReadinessCheck{Name: "postgresql", Status: "ok"}) {
		t.Fatalf("ready = %t checks = %#v", ready, checks)
	}
}

func TestReadinessReturns200WithFailedCheck(t *testing.T) {
	handler, token := readinessTestHandler(t, staticReadiness{
		{Name: "postgresql", Status: "failed"},
		{Name: "migrations", Status: "ok"},
		{Name: "server_self_certificate", Status: "pending"},
	})
	ready, checks := decodeReadiness(t, getReadiness(handler, http.MethodGet, token))
	if ready {
		t.Fatalf("ready = true with a failed check")
	}
	if len(checks) != 3 || checks[0].Status != "failed" || checks[2].Status != "pending" {
		t.Fatalf("checks = %#v", checks)
	}
}

func TestReadinessNeedsUserLogin(t *testing.T) {
	handler, _ := readinessTestHandler(t, staticReadiness{{Name: "postgresql", Status: "ok"}})

	rec := getReadiness(handler, http.MethodGet, "")
	assertErrorCode(t, rec, http.StatusUnauthorized, "invalid_token")
	if strings.Contains(rec.Body.String(), "postgresql") {
		t.Fatalf("unauthenticated response shows a check: %s", rec.Body.String())
	}

	rec = getReadiness(handler, http.MethodGet, "cth_app_v1_"+strings.Repeat("A", 43))
	assertErrorCode(t, rec, http.StatusForbidden, "user_token_required")
}

func TestReadinessOtherMethodsAreUnknownRoutes(t *testing.T) {
	handler, token := readinessTestHandler(t, staticReadiness{{Name: "postgresql", Status: "ok"}})
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		assertErrorCode(t, getReadiness(handler, method, ""), http.StatusUnauthorized, "invalid_token")
		assertUnknownRoute(t, getReadiness(handler, method, token))
	}
}

// slowReadiness is a checker whose check needs some time. The result is the
// state at the start of the check.
type slowReadiness struct {
	duration time.Duration
	failed   atomic.Bool
	runs     atomic.Int64
	active   atomic.Int64
	parallel atomic.Bool
}

func (s *slowReadiness) CheckReadiness() []ReadinessCheck {
	s.runs.Add(1)
	if s.active.Add(1) > 1 {
		s.parallel.Store(true)
	}
	defer s.active.Add(-1)
	status := "ok"
	if s.failed.Load() {
		status = "failed"
	}
	time.Sleep(s.duration)
	return []ReadinessCheck{{Name: "postgresql", Status: status}}
}

func readyzStatus(handler http.Handler) int {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	return rec.Code
}

// /readyz needs no login, so a flood of requests must not start more checks.
func TestReadinessFloodSharesOneCheck(t *testing.T) {
	for duration, wantRuns := range map[time.Duration]int64{
		0:                       5,
		100 * time.Millisecond:  5,
		1250 * time.Millisecond: 4,
	} {
		t.Run(duration.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				checker := &slowReadiness{duration: duration}
				server := New(testConfig(t, ""), WithReadinessChecker(checker))
				start := time.Now()
				var wg sync.WaitGroup
				for range 20 {
					wg.Go(func() {
						for time.Since(start) < 5*time.Second {
							if got := readyzStatus(server.Handler()); got != http.StatusOK {
								t.Errorf("readyz status = %d", got)
								return
							}
							rec := httptest.NewRecorder()
							server.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
							if !strings.Contains(rec.Body.String(), "certhub_platform_ready 1\n") {
								t.Errorf("metrics = %s", rec.Body.String())
								return
							}
							time.Sleep(50 * time.Millisecond)
						}
					})
				}
				wg.Wait()
				if runs := checker.runs.Load(); runs != wantRuns {
					t.Errorf("checks in 5 seconds = %d, want %d", runs, wantRuns)
				}
				if checker.parallel.Load() {
					t.Error("two checks ran at the same time")
				}
			})
		})
	}
}

func TestReadinessAnswerIsAtMostTwoSecondsOld(t *testing.T) {
	// The checks of the server end after two seconds.
	for _, duration := range []time.Duration{0, 500 * time.Millisecond, 2 * time.Second} {
		t.Run(duration.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				checker := &slowReadiness{duration: duration}
				handler := New(testConfig(t, ""), WithReadinessChecker(checker)).Handler()
				for _, tc := range []struct {
					failed bool
					want   int
				}{{true, http.StatusServiceUnavailable}, {false, http.StatusOK}} {
					go readyzStatus(handler) // starts a check just before the change
					synctest.Wait()
					checker.failed.Store(tc.failed)
					changed := time.Now()
					for time.Since(changed) < 6*time.Second {
						if got := readyzStatus(handler); got != tc.want && time.Since(changed) > 2*time.Second {
							t.Fatalf("status = %d %s after the change, want %d", got, time.Since(changed), tc.want)
						}
						time.Sleep(10 * time.Millisecond)
					}
				}
			})
		})
	}
}

type panicReadiness struct{ calls atomic.Int64 }

func (p *panicReadiness) CheckReadiness() []ReadinessCheck {
	if p.calls.Add(1) == 1 {
		time.Sleep(time.Millisecond)
		panic("checker bug")
	}
	return []ReadinessCheck{{Name: "postgresql", Status: "ok"}}
}

// A panic in a check must not block the callers that wait for the same run.
func TestReadinessPanicDoesNotBlockOtherCallers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		handler := New(testConfig(t, ""), WithReadinessChecker(&panicReadiness{})).Handler()
		go func() {
			defer func() { _ = recover() }()
			readyzStatus(handler)
		}()
		synctest.Wait()
		if got := readyzStatus(handler); got != http.StatusServiceUnavailable {
			t.Fatalf("status of a waiting caller = %d", got)
		}
		time.Sleep(readinessMaxAge)
		if got := readyzStatus(handler); got != http.StatusOK {
			t.Fatalf("status after the panic = %d", got)
		}
	})
}
