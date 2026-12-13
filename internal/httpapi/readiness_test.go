package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
