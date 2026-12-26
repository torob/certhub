package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"testing/iotest"
	"testing/synctest"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/auth"
	certdomain "github.com/torob/certhub/internal/certificates"
	"github.com/torob/certhub/internal/config"
	dnsdomain "github.com/torob/certhub/internal/dnsproviders"
	issuerdomain "github.com/torob/certhub/internal/issuers"
	userdomain "github.com/torob/certhub/internal/users"
)

type staticReadiness []ReadinessCheck

func (s staticReadiness) CheckReadiness() []ReadinessCheck { return []ReadinessCheck(s) }

func testConfig(t *testing.T, extra string) *config.Config {
	t.Helper()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	return mustLoadConfig(t, `
database:
  url: "postgres://certhub:secret@db.example/certhub"
encryption:
  key: "`+key+`"
http:
  require_https: false
`+extra, config.LoadOptions{})
}

func mustLoadConfig(t *testing.T, body string, opts config.LoadOptions) *config.Config {
	t.Helper()
	cfg, err := config.Load([]byte(body), "/safe/server.yaml", opts)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestHealthAndRequestID(t *testing.T) {
	handler := New(testConfig(t, ""), WithReadinessChecker(staticReadiness{
		{Name: "postgresql", Status: "ok"},
		{Name: "migrations", Status: "ok"},
		{Name: "encryption_key", Status: "ok"},
		{Name: "process_configuration", Status: "ok"},
	})).Handler()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("X-Request-ID", "req-test-1")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Request-ID") != "req-test-1" {
		t.Fatalf("request id not propagated: %q", rec.Header().Get("X-Request-ID"))
	}
	if !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

// assertReadyzBody checks that /readyz returns only the ready flag: no check
// names, no error envelope.
func assertReadyzBody(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantReady bool) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 1 || body["ready"] != wantReady {
		t.Fatalf("body = %s, want only {\"ready\": %t}", rec.Body.String(), wantReady)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing no-store header")
	}
	if rec.Header().Get("Retry-After") != "" {
		t.Fatalf("Retry-After = %q", rec.Header().Get("Retry-After"))
	}
}

func TestReadyzReturnsOnlyReadyFlag(t *testing.T) {
	server := New(testConfig(t, ""), WithReadinessChecker(staticReadiness{
		{Name: "postgresql", Status: "ok"},
		{Name: "migrations", Status: "ok"},
		{Name: "encryption_key", Status: "ok"},
		{Name: "process_configuration", Status: "ok"},
	}))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	assertReadyzBody(t, rec, http.StatusOK, true)
}

func TestReadyzFailureReturnsOnlyReadyFlag(t *testing.T) {
	var logs bytes.Buffer
	server := New(testConfig(t, ""), WithLogWriter(&logs), WithReadinessChecker(staticReadiness{
		{Name: "postgresql", Status: "failed"},
		{Name: "migrations", Status: "ok"},
		{Name: "encryption_key", Status: "ok"},
		{Name: "process_configuration", Status: "ok"},
	}))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	assertReadyzBody(t, rec, http.StatusServiceUnavailable, false)
	if strings.Contains(rec.Body.String(), "postgresql") {
		t.Fatalf("readyz shows a check name: %s", rec.Body.String())
	}

	// The request log and the request counter still mark the failure.
	events := decodeLogEvents(t, logs.String())
	if len(events) != 1 || events[0]["status"] != float64(http.StatusServiceUnavailable) || events[0]["error_code"] != "service_unavailable" {
		t.Fatalf("events = %#v", events)
	}
	metrics := httptest.NewRecorder()
	server.MetricsHandler().ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(metrics.Body.String(), `certhub_http_requests_total{method="GET",path="/readyz",status="503",error_code="service_unavailable"} 1`) {
		t.Fatalf("metrics = %s", metrics.Body.String())
	}
}

func TestPublicListenerDoesNotServeMetrics(t *testing.T) {
	handler := New(testConfig(t, "")).Handler()
	for _, accept := range []string{"", "text/html"} {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertUnknownRoute(t, rec)
		if strings.Contains(rec.Body.String(), "certhub_http_requests_total") {
			t.Fatalf("public listener served metrics: %s", rec.Body.String())
		}
	}
}

func TestMetricsHandlerServesOnlyGetMetrics(t *testing.T) {
	handler := New(testConfig(t, "")).MetricsHandler()
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodPost, "/metrics", http.StatusMethodNotAllowed},
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodGet, "/healthz", http.StatusNotFound},
		{http.MethodGet, "/readyz", http.StatusNotFound},
		{http.MethodGet, "/v1/readiness", http.StatusNotFound},
		{http.MethodGet, "/metrics/extra", http.StatusNotFound},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.status {
			t.Fatalf("%s %s status = %d body = %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if tc.status == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("Allow = %q", rec.Header().Get("Allow"))
		}
	}
}

func TestMetricsEndpoint(t *testing.T) {
	server := New(testConfig(t, ""))
	server.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))
	rec := httptest.NewRecorder()
	server.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain") {
		t.Fatalf("content type = %q", ct)
	}
	if strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("metrics leaked unexpected secret-like string: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `certhub_http_requests_total{method="GET",path="/healthz",status="200",error_code=""} 1`) {
		t.Fatalf("metrics body = %s", rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing no-store header")
	}
}

// Metric labels stay in memory until the process ends, so a client must not be
// able to add one with each request.
func TestUnknownMethodsShareOneMetricLabel(t *testing.T) {
	var logs bytes.Buffer
	server := New(testConfig(t, ""), WithLogWriter(&logs))
	handler := server.Handler()
	const requests = 50
	for i := range requests {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Method = fmt.Sprintf("X%d%s", i, strings.Repeat("Y", 10_000))
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	if got := len(server.metrics.requests); got != 1 {
		t.Fatalf("%d methods made %d metric entries, want 1", requests, got)
	}
	rec := httptest.NewRecorder()
	server.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), fmt.Sprintf(`certhub_http_requests_total{method="OTHER",path="/healthz",status="404",error_code="invalid_request"} %d`, requests)) {
		t.Fatalf("metrics = %.2000s", rec.Body.String())
	}
	if logs.Len() > requests*1000 {
		t.Fatalf("%d log lines have %d bytes", requests, logs.Len())
	}
	for _, event := range decodeLogEvents(t, logs.String()) {
		if event["method"] != "OTHER" {
			t.Fatalf("logged method = %.100v", event["method"])
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
		if got := methodLabel(method); got != method {
			t.Fatalf("methodLabel(%s) = %s", method, got)
		}
	}
}

func TestMetricsReadinessGaugeReflectsCheckerFailure(t *testing.T) {
	handler := New(testConfig(t, ""), WithReadinessChecker(staticReadiness{
		{Name: "postgresql", Status: "failed"},
		{Name: "migrations", Status: "ok"},
		{Name: "encryption_key", Status: "ok"},
		{Name: "process_configuration", Status: "ok"},
	})).MetricsHandler()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "certhub_platform_ready 0\n") {
		t.Fatalf("metrics did not reflect failed readiness: %s", rec.Body.String())
	}
}

func TestStructuredRequestLogSanitizesCanaries(t *testing.T) {
	const canary = "cth_uat_v1_SECRET_CANARY_TOKEN"
	var logs bytes.Buffer
	handler := New(testConfig(t, ""), WithLogWriter(&logs)).Handler()
	req := httptest.NewRequest(http.MethodGet, "/v1/"+canary+"?token="+canary, nil)
	req.Header.Set("Authorization", "Bearer "+canary)
	req.Header.Set("X-Request-ID", canary)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(logs.String(), canary) || strings.Contains(logs.String(), "Authorization") || strings.Contains(logs.String(), "Bearer") {
		t.Fatalf("structured log leaked secret material: %s", logs.String())
	}
	events := decodeLogEvents(t, logs.String())
	if len(events) != 1 {
		t.Fatalf("events = %#v logs=%s", events, logs.String())
	}
	event := events[0]
	if event["event"] != "http_request" || event["method"] != http.MethodGet || event["path_template"] != "/v1/*" {
		t.Fatalf("event = %#v", event)
	}
	if event["status"] != float64(http.StatusNotFound) || event["error_code"] != "invalid_request" {
		t.Fatalf("event = %#v", event)
	}
	for _, field := range []string{"timestamp", "level", "latency_ms", "request_id", "correlation_id", "source_ip", "identity_type", "identity_id"} {
		if _, ok := event[field]; !ok {
			t.Fatalf("event missing %s: %#v", field, event)
		}
	}
	if event["source_ip"] != "192.0.2.1" {
		t.Fatalf("source_ip = %#v", event["source_ip"])
	}
}

// signalOnEncode closes itself when the logger encodes it.
type signalOnEncode chan struct{}

func (c signalOnEncode) MarshalJSON() ([]byte, error) {
	close(c)
	return []byte(`"encoded"`), nil
}

// Every request logs before its response is complete, so slow work under the
// logger lock would stop all requests.
func TestLoggerEncodesOutsideTheLock(t *testing.T) {
	var logs bytes.Buffer
	logger := &jsonLogger{out: &logs}
	encoded := make(signalOnEncode)
	written := make(chan struct{})
	logger.mu.Lock()
	go func() {
		defer close(written)
		logger.write(map[string]any{"value": encoded})
	}()
	select {
	case <-encoded:
	case <-time.After(5 * time.Second):
		t.Error("the logger waited for the lock before it encoded the line")
	}
	logger.mu.Unlock()
	<-written
	if logs.String() != `{"value":"encoded"}`+"\n" {
		t.Fatalf("logs = %q", logs.String())
	}
}

func TestLoggerOmitsLongValues(t *testing.T) {
	const canary = "cth_uat_v1_SECRET_CANARY_TOKEN"
	long := strings.Repeat("a", maxLogValueBytes) + canary
	var logs bytes.Buffer
	(&jsonLogger{out: &logs}).write(map[string]any{
		"text":   long,
		"list":   []string{long, "short"},
		"nested": map[string]any{"text": long},
		"short":  strings.Repeat("b", maxLogValueBytes),
	})
	if logs.Len() > 2*maxLogValueBytes || strings.Contains(logs.String(), "SECRET") {
		t.Fatalf("logs = %q", logs.String())
	}
	event := decodeLogEvents(t, logs.String())[0]
	omitted := fmt.Sprintf("[%d bytes omitted]", len(long))
	if event["text"] != omitted || event["short"] != strings.Repeat("b", maxLogValueBytes) {
		t.Fatalf("event = %#v", event)
	}

	logs.Reset()
	handler := New(testConfig(t, `
  trusted_proxy_cidrs: ["10.0.0.0/8"]
`), WithLogWriter(&logs)).Handler()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "10.0.0.20:443"
	zoned := "fe80::1%" + strings.Repeat("z", 10_000)
	req.Header.Set("X-Forwarded-For", zoned)
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if event := decodeLogEvents(t, logs.String())[0]; event["source_ip"] != fmt.Sprintf("[%d bytes omitted]", len(zoned)) {
		t.Fatalf("source_ip = %.100v", event["source_ip"])
	}
}

func TestIgnoredForwardedHeadersWarnOnceInAWhile(t *testing.T) {
	const extra = `
  trusted_proxy_cidrs: ["10.0.0.0/8"]
`
	send := func(handler http.Handler, remoteAddr string, headers map[string]string) {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = remoteAddr
		for name, value := range headers {
			req.Header.Set(name, value)
		}
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	warnings := func(logs *bytes.Buffer) []map[string]any {
		var out []map[string]any
		for _, event := range decodeLogEvents(t, logs.String()) {
			if event["event"] == "security.forwarded_headers_ignored" {
				out = append(out, event)
			}
		}
		return out
	}
	for name, value := range map[string]string{
		"Forwarded":         "for=203.0.113.9",
		"X-Forwarded-For":   "203.0.113.9",
		"X-Forwarded-Proto": "https",
		"X-Forwarded-Host":  "certhub.example.com",
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var logs bytes.Buffer
				handler := New(testConfig(t, extra), WithLogWriter(&logs)).Handler()

				send(handler, "10.0.0.20:443", map[string]string{name: value})
				send(handler, "198.51.100.10:1234", nil)
				if got := warnings(&logs); len(got) != 0 {
					t.Fatalf("warnings without ignored headers = %#v", got)
				}

				for range 3 {
					send(handler, "198.51.100.10:1234", map[string]string{name: value})
				}
				got := warnings(&logs)
				if len(got) != 1 {
					t.Fatalf("warnings = %#v, want 1", got)
				}
				if got[0]["level"] != "warn" || got[0]["peer_ip"] != "198.51.100.10" || got[0]["config_key"] != "http.trusted_proxy_cidrs" {
					t.Fatalf("warning = %#v", got[0])
				}
				if message, _ := got[0]["message"].(string); !strings.Contains(message, "http.trusted_proxy_cidrs") || !strings.Contains(message, "login rate limit") {
					t.Fatalf("message = %q", message)
				}
				if strings.Contains(fmt.Sprint(got[0]), value) {
					t.Fatalf("warning has a header value: %#v", got[0])
				}

				time.Sleep(forwardedWarningInterval)
				send(handler, "198.51.100.11:1234", map[string]string{name: value})
				if got := warnings(&logs); len(got) != 2 || got[1]["peer_ip"] != "198.51.100.11" {
					t.Fatalf("warnings after the interval = %#v", got)
				}
			})
		})
	}
}

func TestMalformedForwardedHeadersWriteSanitizedSecurityLog(t *testing.T) {
	const canary = "cth_uat_v1_SECRET_CANARY_TOKEN"
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg := mustLoadConfig(t, `
database:
  url: "postgres://certhub:secret@db.example/certhub"
encryption:
  key: "`+key+`"
server:
  public_hostname: "certhub.example.com"
http:
  require_https: true
  trusted_proxy_cidrs: ["10.0.0.0/8"]
`, config.LoadOptions{})
	var logs bytes.Buffer
	handler := New(cfg, WithLogWriter(&logs)).Handler()
	req := httptest.NewRequest(http.MethodGet, "/applications?token="+canary, nil)
	req.RemoteAddr = "10.0.0.20:443"
	req.Host = "internal.invalid"
	req.Header.Set("Forwarded", `for=203.0.113.9;proto=https;host=certhub.example.com`)
	req.Header.Set("X-Forwarded-Proto", "http")
	req.Header.Set("Authorization", "Bearer "+canary)
	req.Header.Set("X-Request-ID", canary)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(logs.String(), canary) || strings.Contains(logs.String(), "Authorization") || strings.Contains(logs.String(), "Bearer") || strings.Contains(logs.String(), "Forwarded") {
		t.Fatalf("security log leaked header material: %s", logs.String())
	}
	events := decodeLogEvents(t, logs.String())
	if len(events) != 2 {
		t.Fatalf("events = %#v logs=%s", events, logs.String())
	}
	var foundSecurity bool
	for _, event := range events {
		if event["event"] == "security.forwarded_headers_rejected" {
			foundSecurity = true
			if event["level"] != "warn" || event["reason"] != "malformed_or_conflicting_forwarded_headers" || event["path_template"] != "/{frontend}" {
				t.Fatalf("security event = %#v", event)
			}
			if event["source_ip"] != "203.0.113.9" {
				t.Fatalf("security source_ip = %#v", event["source_ip"])
			}
		}
	}
	if !foundSecurity {
		t.Fatalf("missing security log event: %#v", events)
	}
}

func TestReservedBackendPrefixNeverFallsBackToSPA(t *testing.T) {
	handler := New(testConfig(t, "")).Handler()
	req := httptest.NewRequest(http.MethodGet, "/v1/not-implemented", nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "<!doctype html>") {
		t.Fatalf("reserved backend path returned SPA shell")
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("content type = %q", rec.Header().Get("Content-Type"))
	}
}

func TestStaticSPAFallbackAndTraversalGuard(t *testing.T) {
	handler := New(testConfig(t, "")).Handler()
	for _, p := range []string{"/", "/applications/123"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<!doctype html>") {
			t.Fatalf("%s: status=%d body=%s", p, rec.Code, rec.Body.String())
		}
		if csp := rec.Header().Get("Content-Security-Policy"); strings.Contains(csp, "unsafe-inline") || csp == "" {
			t.Fatalf("%s: bad CSP %q", p, csp)
		}
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/%252e%252e/secret", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("traversal status = %d", rec.Code)
	}
}

// lastWriteRecorder keeps the slice of the last Write.
type lastWriteRecorder struct {
	*httptest.ResponseRecorder
	last []byte
}

func (w *lastWriteRecorder) Write(p []byte) (int, error) {
	w.last = p
	return w.ResponseRecorder.Write(p)
}

// A response keeps its data in memory while the client does not read it, so
// parallel downloads must share one copy of the file.
func TestStaticFileResponsesShareOneCopy(t *testing.T) {
	const name = "assets/index-AbC_12xY.js"
	content := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
	handler := New(testConfig(t, ""), WithStaticFS(fstest.MapFS{
		"index.html":                 {Data: []byte("<!doctype html>")},
		name:                         {Data: content},
		"assets/fonts.v1/inter.woff": {Data: []byte("font")},
	})).Handler()

	bodies := make(chan []byte)
	const downloads = 20
	for range downloads {
		go func() {
			rec := &lastWriteRecorder{ResponseRecorder: httptest.NewRecorder()}
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/"+name, nil))
			if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), content) {
				t.Errorf("status = %d, %d of %d bytes", rec.Code, rec.Body.Len(), len(content))
			}
			if rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
				t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
			}
			bodies <- rec.last
		}()
	}
	copies := map[*byte]bool{}
	for range downloads {
		copies[&(<-bodies)[0]] = true
	}
	if len(copies) != 1 {
		t.Fatalf("%d parallel downloads kept %d copies of the file", downloads, len(copies))
	}

	for _, path := range []string{"/assets/fonts.v1", "/assets/missing.js"} {
		for range 2 {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s status = %d body = %q", path, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestRuntimeConfigScriptReflectsOIDCEnabled(t *testing.T) {
	for _, tc := range []struct {
		name     string
		extra    string
		expected string
	}{
		{name: "disabled", expected: "oidcEnabled:false"},
		{
			name: "enabled",
			extra: `
auth:
  oidc:
    enabled: true
    issuer_url: "https://idp.example.com"
    client_id: "certhub-web"
    redirect_url: "https://certhub.example.com/v1/auth/oidc/callback"
`,
			expected: "oidcEnabled:true",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := New(testConfig(t, tc.extra)).Handler()
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/certhub-runtime-config.js", nil))

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/javascript") {
				t.Fatalf("content type = %q", ct)
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
			}
			if csp := rec.Header().Get("Content-Security-Policy"); strings.Contains(csp, "unsafe-inline") || csp == "" {
				t.Fatalf("bad CSP %q", csp)
			}
			body := rec.Body.String()
			if !strings.Contains(body, "window.__CERTHUB_CONFIG__") || !strings.Contains(body, tc.expected) {
				t.Fatalf("body = %s", body)
			}
			for _, secret := range []string{"idp.example.com", "certhub-web", "callback"} {
				if strings.Contains(body, secret) {
					t.Fatalf("runtime config leaked OIDC provider detail %q: %s", secret, body)
				}
			}
		})
	}
}

func TestIsHashedStaticAssetAcceptsViteHashSuffixes(t *testing.T) {
	for _, name := range []string{
		"assets/index-CM-8UJp0.js",
		"assets/index--n8dLrcE.css",
		"assets/app-icon-AbC_12xY.woff2",
	} {
		if !isHashedStaticAsset(name) {
			t.Fatalf("%s was not recognized as a hashed asset", name)
		}
	}
	for _, name := range []string{
		"assets/index.js",
		"assets/runtime-config.js",
		"certhub-runtime-config.js",
		"index-CM-8UJp0.js",
	} {
		if isHashedStaticAsset(name) {
			t.Fatalf("%s was incorrectly recognized as a hashed asset", name)
		}
	}
}

func TestProductionStaticAssetsFromDist(t *testing.T) {
	repoRoot := findRepoRoot(t)
	distWeb := filepath.Join(repoRoot, "dist", "web")
	entries, err := os.ReadDir(filepath.Join(distWeb, "assets"))
	if err != nil {
		t.Skipf("production web build is required for static asset certification: %v", err)
	}
	var jsAsset, cssAsset string
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case strings.HasSuffix(name, ".js"):
			jsAsset = "/assets/" + name
		case strings.HasSuffix(name, ".css"):
			cssAsset = "/assets/" + name
		}
	}
	if jsAsset == "" || cssAsset == "" {
		t.Fatalf("dist assets missing js/css: %#v", entries)
	}
	handler := New(testConfig(t, ""), WithStaticFS(os.DirFS(distWeb))).Handler()

	for _, path := range []string{"/", "/applications/123"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d body=%s", path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if strings.Contains(body, "Placeholder for generated production web assets") || !strings.Contains(body, "/assets/") {
			t.Fatalf("%s did not serve production shell: %s", path, body)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s Cache-Control = %q", path, rec.Header().Get("Cache-Control"))
		}
		if got := rec.Header().Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
			t.Fatalf("Cross-Origin-Opener-Policy = %q", got)
		}
		if rec.Header().Get("Strict-Transport-Security") == "" || rec.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("%s missing security headers", path)
		}
	}

	for _, tc := range []struct {
		path string
		mime string
	}{
		{jsAsset, "text/javascript"},
		{cssAsset, "text/css"},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d", tc.path, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), tc.mime) {
			t.Fatalf("%s Content-Type = %q", tc.path, rec.Header().Get("Content-Type"))
		}
		if rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
			t.Fatalf("%s Cache-Control = %q", tc.path, rec.Header().Get("Cache-Control"))
		}
		if strings.Contains(rec.Body.String(), "sourceMappingURL") {
			t.Fatalf("%s contains forbidden production asset reference", tc.path)
		}
	}
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		next := filepath.Dir(dir)
		if next == dir {
			t.Fatal("could not find repo root")
		}
		dir = next
	}
}

func TestHostAllowlistAndHTTPSRequirement(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg, err := config.Load([]byte(`
database:
  url: "postgres://certhub:secret@db.example/certhub"
encryption:
  key: "`+key+`"
server:
  public_hostname: "certhub.example.com"
http:
  require_https: true
  trusted_proxy_cidrs: ["192.0.2.0/24"]
`), "/safe/server.yaml", config.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	handler := New(cfg).Handler()

	badHost := httptest.NewRequest(http.MethodGet, "/applications", nil)
	badHost.Host = "evil.example.com"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, badHost)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad host status = %d", rec.Code)
	}

	plaintext := httptest.NewRequest(http.MethodGet, "/applications", nil)
	plaintext.Host = "certhub.example.com"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, plaintext)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("plaintext status = %d", rec.Code)
	}

	trusted := httptest.NewRequest(http.MethodGet, "/applications", nil)
	trusted.Host = "certhub.example.com"
	trusted.RemoteAddr = "192.0.2.10:1234"
	trusted.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, trusted)
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted proxy status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestOperationalEndpointsBypassHostAllowlist(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg := mustLoadConfig(t, `
database:
  url: "postgres://certhub:secret@db.example/certhub"
encryption:
  key: "`+key+`"
server:
  public_hostname: "certhub.example.com"
http:
  require_https: true
`, config.LoadOptions{})
	handler := New(cfg, WithReadinessChecker(staticReadiness{
		{Name: "postgresql", Status: "ok"},
		{Name: "migrations", Status: "ok"},
		{Name: "encryption_key", Status: "ok"},
		{Name: "process_configuration", Status: "ok"},
	})).Handler()

	for _, path := range []string{"/healthz", "/readyz"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Host = "probe.internal"
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
			}
		})
	}

	body := &failOnReadBody{}
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/login", body)
	req.Body = body
	req.Host = "probe.internal"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("normal API status = %d body = %s", rec.Code, rec.Body.String())
	}
	if body.read {
		t.Fatalf("request body was read before Host rejection")
	}

	req = httptest.NewRequest(http.MethodGet, "/applications", nil)
	req.Host = "probe.internal"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("normal web status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestTrustedProxyRequestContextDerivation(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg := mustLoadConfig(t, `
database:
  url: "postgres://certhub:secret@db.example/certhub"
encryption:
  key: "`+key+`"
http:
  require_https: true
  trusted_proxy_cidrs: ["10.0.0.0/8"]
`, config.LoadOptions{})
	server := New(cfg)

	req := httptest.NewRequest(http.MethodGet, "/v1/sync/certificates", nil)
	req.RemoteAddr = "10.0.0.20:443"
	req.Host = "internal.invalid"
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.10")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "certhub.example.com:443")

	ctx := server.deriveRequestContext(req, "req-1")
	if ctx.SourceIP.String() != "203.0.113.9" {
		t.Fatalf("source ip = %s", ctx.SourceIP)
	}
	if ctx.EffectiveScheme != "https" {
		t.Fatalf("scheme = %q", ctx.EffectiveScheme)
	}
	if ctx.EffectiveHost != "certhub.example.com" {
		t.Fatalf("host = %q", ctx.EffectiveHost)
	}
	if !ctx.TrustedProxyPeer || ctx.ForwardedMalformed {
		t.Fatalf("context = %#v", ctx)
	}
}

func TestForwardedHeaderFromTrustedProxy(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg := mustLoadConfig(t, `
database:
  url: "postgres://certhub:secret@db.example/certhub"
encryption:
  key: "`+key+`"
server:
  public_hostname: "certhub.example.com"
http:
  require_https: true
  trusted_proxy_cidrs: ["10.0.0.0/8", "192.0.2.0/24"]
`, config.LoadOptions{})
	handler := New(cfg).Handler()

	req := httptest.NewRequest(http.MethodGet, "/applications", nil)
	req.RemoteAddr = "10.0.0.20:443"
	req.Host = "internal.invalid"
	req.Header.Set("Forwarded", `for=203.0.113.9;proto=https;host="certhub.example.com:443"`)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted Forwarded status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestTrustedForwardedHeaderUsesRightmostElement(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg := mustLoadConfig(t, `
database:
  url: "postgres://certhub:secret@db.example/certhub"
encryption:
  key: "`+key+`"
server:
  public_hostname: "certhub.example.com"
http:
  require_https: true
  trusted_proxy_cidrs: ["10.0.0.0/8"]
`, config.LoadOptions{})
	server := New(cfg)

	req := httptest.NewRequest(http.MethodGet, "/applications", nil)
	req.RemoteAddr = "10.0.0.20:443"
	req.Host = "internal.invalid"
	req.Header.Set("Forwarded", `for=198.51.100.10;proto=http;host=evil.example.com, for=203.0.113.9;proto=https;host="certhub.example.com:443"`)

	ctx := server.deriveRequestContext(req, "req-1")
	if ctx.SourceIP.String() != "203.0.113.9" || ctx.EffectiveScheme != "https" || ctx.EffectiveHost != "certhub.example.com" {
		t.Fatalf("rightmost Forwarded element was not used: %#v", ctx)
	}
	if ctx.ForwardedMalformed {
		t.Fatalf("context marked malformed: %#v", ctx)
	}

	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted Forwarded status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestTrustedXForwardedProtoAndHostUseRightmostValues(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg := mustLoadConfig(t, `
database:
  url: "postgres://certhub:secret@db.example/certhub"
encryption:
  key: "`+key+`"
server:
  public_hostname: "certhub.example.com"
http:
  require_https: true
  trusted_proxy_cidrs: ["10.0.0.0/8"]
`, config.LoadOptions{})
	server := New(cfg)

	req := httptest.NewRequest(http.MethodGet, "/applications", nil)
	req.RemoteAddr = "10.0.0.20:443"
	req.Host = "internal.invalid"
	req.Header.Set("X-Forwarded-Proto", "http, https")
	req.Header.Set("X-Forwarded-Host", "evil.example.com, certhub.example.com")

	ctx := server.deriveRequestContext(req, "req-1")
	if ctx.EffectiveScheme != "https" || ctx.EffectiveHost != "certhub.example.com" || ctx.ForwardedMalformed {
		t.Fatalf("rightmost X-Forwarded values were not used: %#v", ctx)
	}

	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted X-Forwarded status = %d body = %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/applications", nil)
	req.RemoteAddr = "10.0.0.20:443"
	req.Host = "internal.invalid"
	req.Header.Set("X-Forwarded-Proto", "https, http")
	req.Header.Set("X-Forwarded-Host", "certhub.example.com, evil.example.com")
	ctx = server.deriveRequestContext(req, "req-2")
	if ctx.EffectiveScheme != "http" || ctx.EffectiveHost != "evil.example.com" {
		t.Fatalf("rightmost spoofed values were not authoritative: %#v", ctx)
	}
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("rightmost bad values status = %d body = %s", rec.Code, rec.Body.String())
	}
}

// A dual-stack proxy can write an IPv4 address in the IPv4-mapped IPv6 form.
func TestMappedIPv4AddressesMatchTrustedProxies(t *testing.T) {
	for _, tc := range []struct {
		name, trusted, remoteAddr, header, value, want string
	}{
		{"mapped proxy hop", "10.0.0.0/8", "10.0.0.20:443", "X-Forwarded-For", "203.0.113.9, ::ffff:10.0.0.1", "203.0.113.9"},
		{"mapped client", "10.0.0.0/8", "10.0.0.20:443", "X-Forwarded-For", "::ffff:203.0.113.9", "203.0.113.9"},
		{"mapped Forwarded hop with port", "10.0.0.0/8", "10.0.0.20:443", "Forwarded", `for=203.0.113.9, for="[::ffff:10.0.0.1]:8443"`, "203.0.113.9"},
		{"mapped Forwarded client", "10.0.0.0/8", "10.0.0.20:443", "Forwarded", `for="[::ffff:203.0.113.9]"`, "203.0.113.9"},
		{"mapped peer", "10.0.0.0/8", "[::ffff:10.0.0.20]:443", "X-Forwarded-For", "203.0.113.9", "203.0.113.9"},
		{"mapped trusted prefix", "::ffff:10.0.0.0/104", "10.0.0.20:443", "X-Forwarded-For", "203.0.113.9, ::ffff:10.0.0.1", "203.0.113.9"},
		{"mapped untrusted hop", "10.0.0.0/8", "10.0.0.20:443", "X-Forwarded-For", "203.0.113.9, ::ffff:192.0.2.1", "192.0.2.1"},
		{"IPv6 client", "10.0.0.0/8", "10.0.0.20:443", "X-Forwarded-For", "2001:db8::9, ::ffff:10.0.0.1", "2001:db8::9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := New(testConfig(t, `
  trusted_proxy_cidrs: ["`+tc.trusted+`"]
`))
			req := httptest.NewRequest(http.MethodGet, "/applications", nil)
			req.RemoteAddr = tc.remoteAddr
			req.Header.Set(tc.header, tc.value)
			ctx := server.deriveRequestContext(req, "req-1")
			if ctx.SourceIP.String() != tc.want || !ctx.TrustedProxyPeer || ctx.ForwardedMalformed {
				t.Fatalf("context = %#v, want source IP %s from a trusted peer", ctx, tc.want)
			}
		})
	}
}

func TestConflictingForwardedAndXForwardedHeadersRejected(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg := mustLoadConfig(t, `
database:
  url: "postgres://certhub:secret@db.example/certhub"
encryption:
  key: "`+key+`"
server:
  public_hostname: "certhub.example.com"
http:
  require_https: true
  trusted_proxy_cidrs: ["10.0.0.0/8"]
`, config.LoadOptions{})
	server := New(cfg)

	req := httptest.NewRequest(http.MethodGet, "/applications", nil)
	req.RemoteAddr = "10.0.0.20:443"
	req.Host = "internal.invalid"
	req.Header.Set("Forwarded", `for=203.0.113.9;proto=https;host=certhub.example.com`)
	req.Header.Set("X-Forwarded-Proto", "http")

	ctx := server.deriveRequestContext(req, "req-1")
	if !ctx.ForwardedMalformed {
		t.Fatalf("conflicting headers were not marked malformed: %#v", ctx)
	}
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("conflicting headers status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestUntrustedForwardedHeadersDoNotAffectHostSchemeOrSource(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg := mustLoadConfig(t, `
database:
  url: "postgres://certhub:secret@db.example/certhub"
encryption:
  key: "`+key+`"
server:
  public_hostname: "certhub.example.com"
http:
  require_https: true
  trusted_proxy_cidrs: ["10.0.0.0/8"]
`, config.LoadOptions{})
	server := New(cfg)
	req := httptest.NewRequest(http.MethodGet, "/applications", nil)
	req.RemoteAddr = "198.51.100.10:1234"
	req.Host = "evil.example.com"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "certhub.example.com")
	req.Header.Set("Forwarded", `for=203.0.113.9;proto=https;host=certhub.example.com`)

	ctx := server.deriveRequestContext(req, "req-1")
	if ctx.SourceIP.String() != "198.51.100.10" || ctx.EffectiveScheme != "http" || ctx.EffectiveHost != "evil.example.com" {
		t.Fatalf("untrusted headers influenced context: %#v", ctx)
	}

	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("untrusted forwarded request status = %d body = %s", rec.Code, rec.Body.String())
	}
}

type failOnReadBody struct {
	read bool
}

func (b *failOnReadBody) Read([]byte) (int, error) {
	b.read = true
	return 0, errors.New("body must not be read")
}

func (b *failOnReadBody) Close() error { return nil }

var _ io.ReadCloser = (*failOnReadBody)(nil)

func decodeLogEvents(t *testing.T, data string) []map[string]any {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(data))
	var events []map[string]any
	for {
		var event map[string]any
		if err := decoder.Decode(&event); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatal(err)
		}
		events = append(events, event)
	}
	return events
}

func TestPlaintextRejectionDoesNotReadBody(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg := mustLoadConfig(t, `
database:
  url: "postgres://certhub:secret@db.example/certhub"
encryption:
  key: "`+key+`"
http:
  require_https: true
`, config.LoadOptions{})
	handler := New(cfg).Handler()
	body := &failOnReadBody{}
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/login", body)
	req.Body = body
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if body.read {
		t.Fatalf("request body was read before HTTPS rejection")
	}
}

// heldBackBody is a request body that the client starts to send only after
// release ran.
type heldBackBody struct {
	io.Reader
	release func()
}

func (b *heldBackBody) Read(p []byte) (int, error) {
	if b.release != nil {
		b.release()
		b.release = nil
	}
	return b.Reader.Read(p)
}

// A client can open a request, lose its access, and send the body afterwards.
// The access check must then see the loss.
func TestAccessIsCheckedAfterTheBodyArrived(t *testing.T) {
	const id = "12345678-1234-4234-9234-123456789abc"
	keys := testKeySet(t)
	user := fakeUser()
	userToken := auth.UserAccessTokenPrefix + strings.Repeat("U", 43)
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/v1/users", `{"email":"new@example.com","global_role":"admin"}`},
		{http.MethodPatch, "/v1/users/" + id, `{"global_role":"admin","status":"active"}`},
		{http.MethodPost, "/v1/auth/password-2fa/confirm", `{"totp_code":"123456"}`},
		{http.MethodPost, "/v1/applications/" + id + "/tokens", `{"name":"ci","expires_at":null}`},
		{http.MethodPost, "/v1/applications/" + id + "/domain-scopes", `{"value":"*.example.com"}`},
		{http.MethodPatch, "/v1/issuers/" + id, `{"vault":{"address":"https://vault.example.com"}}`},
		{http.MethodPatch, "/v1/dns-providers/" + id, `{"status":"disabled"}`},
		{http.MethodPost, "/v1/certificates/" + id + "/versions/" + id + "/revoke", `{"reason":"superseded"}`},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			sessions := &identityFakeAuthRepo{session: auth.Session{
				ID:               "82345678-1234-4234-9234-123456789abc",
				UserID:           user.ID,
				AuthMethod:       auth.AuthMethodPassword,
				AccessTokenHash:  keys.HashToken(userToken),
				Status:           auth.SessionStatusActive,
				AccessExpiresAt:  time.Now().Add(time.Minute),
				SessionExpiresAt: time.Now().Add(time.Hour),
			}}
			authSvc := auth.NewService(auth.ServiceConfig{
				AuthRepository:  sessions,
				UserRepository:  &identityFakeUserRepo{user: user},
				AuditRepository: identityFakeAudit{},
				KeySet:          keys,
				Config:          testConfig(t, "").Auth,
			})
			handler := New(testConfig(t, ""),
				WithIdentityServices(authSvc, &userdomain.Service{}),
				WithApplicationAccessServices(&appdomain.Service{}, nil),
				WithIssuerService(&issuerdomain.Service{}),
				WithDNSProviderService(&dnsdomain.Service{}),
				WithCertificateService(&certdomain.Service{}),
			).Handler()
			req := httptest.NewRequest(tc.method, tc.path, &heldBackBody{
				Reader:  strings.NewReader(tc.body),
				release: func() { sessions.session.Status = auth.SessionStatusRevoked },
			})
			req.Header.Set("Authorization", "Bearer "+userToken)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assertErrorCode(t, rec, http.StatusUnauthorized, "invalid_token")
		})
	}

	t.Run("application token", func(t *testing.T) {
		fixture := newCertificateHTTPFixture(t)
		appToken := appdomain.ApplicationTokenPrefix + strings.Repeat("A", 43)
		appStore := &certificateHTTPAppStore{
			app: fixture.app,
			scopes: []appdomain.DomainScope{{
				ID:            "42345678-1234-4234-9234-123456789abc",
				ApplicationID: fixture.app.ID,
				Value:         "*.example.com",
				Kind:          appdomain.DomainScopeKindWildcard,
				CreatedAt:     fixture.now,
			}},
			tokenIdentity: appdomain.TokenIdentity{
				Token: appdomain.ApplicationToken{
					ID:            "52345678-1234-4234-9234-123456789abc",
					ApplicationID: fixture.app.ID,
					Name:          "sync",
					TokenHash:     fixture.keys.HashToken(appToken),
					Status:        appdomain.TokenStatusActive,
					CreatedAt:     fixture.now,
				},
				Application: fixture.app,
			},
		}
		appSvc := appdomain.NewService(appdomain.ServiceConfig{
			Repository:      appStore,
			AuditRepository: identityFakeAudit{},
			KeySet:          fixture.keys,
			Config:          testConfig(t, "").ApplicationToken,
		})
		certSvc := certdomain.NewService(certdomain.ServiceConfig{
			Repository:        fixture.certStore,
			ApplicationReader: appStore,
			IssuerReader:      fixture.issuerStore,
			AuditRepository:   &certificateHTTPAuditStore{},
			KeySet:            fixture.keys,
		})
		handler := New(testConfig(t, ""), WithApplicationAccessServices(appSvc, nil), WithCertificateService(certSvc)).Handler()
		req := httptest.NewRequest(http.MethodPost, "/v1/sync/certificates/tls-material", &heldBackBody{
			Reader:  strings.NewReader(`{"domains":["api.example.com"],"key_type":"ecdsa-p256","issuer":"letsencrypt"}`),
			release: func() { appStore.tokenIdentity.Token.Status = appdomain.TokenStatusRevoked },
		})
		req.RemoteAddr = "203.0.113.10:1234"
		req.Header.Set("Authorization", "Bearer "+appToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertErrorCode(t, rec, http.StatusUnauthorized, "invalid_token")
	})
}

// The copy of the body must not change which bodies the decoder accepts.
func TestReadRequestBodyKeepsTheDecoderResult(t *testing.T) {
	const value = `{"access_token":"x"}`
	valueOfSize := func(size int) string {
		return `{"access_token":"` + strings.Repeat("x", size-len(`{"access_token":""}`)) + `"}`
	}
	readErr := errors.New("connection reset")
	for _, tc := range []struct {
		name    string
		body    func() io.Reader
		wantErr error // errInvalid means any error
	}{
		{"complete", func() io.Reader { return strings.NewReader(value) }, nil},
		{"byte by byte", func() io.Reader { return iotest.OneByteReader(strings.NewReader(value)) }, nil},
		{"empty", func() io.Reader { return strings.NewReader("") }, io.EOF},
		{"second value", func() io.Reader { return strings.NewReader(value + value) }, errInvalid},
		{"largest small value", func() io.Reader { return strings.NewReader(valueOfSize(smallRequestBodyBytes)) }, nil},
		{"smallest large value", func() io.Reader { return strings.NewReader(valueOfSize(smallRequestBodyBytes + 1)) }, nil},
		{"largest value", func() io.Reader { return strings.NewReader(valueOfSize(maxRequestBodyBytes)) }, nil},
		{"too long value", func() io.Reader { return strings.NewReader(valueOfSize(maxRequestBodyBytes + 1)) }, io.ErrUnexpectedEOF},
		{"spaces after the limit", func() io.Reader {
			return strings.NewReader(value + strings.Repeat(" ", maxRequestBodyBytes))
		}, nil},
		{"broken in the value", func() io.Reader {
			return io.MultiReader(strings.NewReader(value[:5]), iotest.ErrReader(readErr))
		}, readErr},
		{"broken after the value", func() io.Reader {
			return io.MultiReader(strings.NewReader(value), iotest.ErrReader(readErr))
		}, errInvalid},
		{"broken in a large value", func() io.Reader {
			return io.MultiReader(strings.NewReader(valueOfSize(maxRequestBodyBytes)[:maxRequestBodyBytes/2]), iotest.ErrReader(readErr))
		}, readErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decode := func(read func(*http.Request)) error {
				req := httptest.NewRequest(http.MethodPost, "/v1/auth/refresh", tc.body())
				read(req)
				var body refreshRequest
				return decodeJSONBody(req, &body)
			}
			direct := decode(func(*http.Request) {})
			server := New(testConfig(t, ""))
			copied := decode(func(r *http.Request) { server.readRequestBody(r, time.Now())() })
			if left := len(server.largeBodies); left != 0 {
				t.Errorf("%d places for large bodies are still taken", left)
			}
			for source, err := range map[string]error{"direct": direct, "copied": copied} {
				if tc.wantErr == errInvalid && err == nil || tc.wantErr != errInvalid && !errors.Is(err, tc.wantErr) {
					t.Errorf("%s error = %v, want %v", source, err, tc.wantErr)
				}
			}
		})
	}
}

var errInvalid = errors.New("any error")

type endlessReader struct{ read int }

func (r *endlessReader) Read(p []byte) (int, error) {
	r.read += len(p)
	return len(p), nil
}

func TestReadRequestBodyStopsAtTheLimit(t *testing.T) {
	body := &endlessReader{}
	New(testConfig(t, "")).readRequestBody(httptest.NewRequest(http.MethodPost, "/v1/auth/login", body), time.Now())
	if body.read != maxRequestBodyBytes {
		t.Fatalf("read %d bytes, want %d", body.read, maxRequestBodyBytes)
	}

	// The web UI does not use a body, so its long responses must not keep one.
	body = &endlessReader{}
	New(testConfig(t, "")).readRequestBody(httptest.NewRequest(http.MethodPost, "/", body), time.Now())
	if body.read != 0 {
		t.Fatalf("read %d bytes of a body that nothing uses", body.read)
	}
}

// spacesThenStall is a body of size spaces that does not end before release is
// closed. It counts the bytes that the server took.
type spacesThenStall struct {
	size    int
	taken   *atomic.Int64
	release <-chan struct{}
}

func (b *spacesThenStall) Read(p []byte) (int, error) {
	if b.size == 0 {
		<-b.release
		return 0, io.EOF
	}
	n := min(len(p), b.size)
	for i := range p[:n] {
		p[i] = ' '
	}
	b.size -= n
	b.taken.Add(int64(n))
	return n, nil
}

// A client needs no login to send a body, so the bodies of all requests
// together must not fill the memory.
func TestParallelBodiesHaveAMemoryLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		authSvc, _ := testUserAuthService(t)
		server := New(testConfig(t, ""), WithIdentityServices(authSvc, nil))
		handler := server.Handler()
		post := func(body io.Reader) int {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/auth/login", body))
			return rec.Code
		}
		const requests, size = 100, maxRequestBodyBytes - 1
		var taken atomic.Int64
		release := make(chan struct{})
		codes := make(chan int, requests)
		for range requests {
			go func() { codes <- post(&spacesThenStall{size: size, taken: &taken, release: release}) }()
		}
		synctest.Wait()
		want := int64(maxLargeRequestBodies*size + (requests-maxLargeRequestBodies)*(smallRequestBodyBytes+1))
		if got := taken.Load(); got != want {
			t.Errorf("%d unfinished bodies have %d bytes in memory, want %d", requests, got, want)
		}
		// A request with a small body does not wait for the large ones.
		if code := post(strings.NewReader(`{"email":"user@example.com"}`)); code != http.StatusBadRequest {
			t.Errorf("status of a small request = %d", code)
		}

		// Later all requests get the answer that they would get alone.
		close(release)
		for range requests {
			if code := <-codes; code != http.StatusBadRequest {
				t.Errorf("status of a large request = %d", code)
			}
		}
		if got := taken.Load(); got != requests*size {
			t.Errorf("the server took %d bytes, want %d", got, requests*size)
		}
		if left := len(server.largeBodies); left != 0 {
			t.Errorf("%d places for large bodies are still taken", left)
		}
	})
}

// blockedLookupUserRepo stops each login at the lookup of the User.
type blockedLookupUserRepo struct {
	identityFakeUserRepo
	release chan struct{}
}

func (r *blockedLookupUserRepo) LookupByNormalizedEmail(ctx context.Context, email string) (userdomain.User, error) {
	<-r.release
	return r.identityFakeUserRepo.LookupByNormalizedEmail(ctx, email)
}

// A handler keeps the body in memory until it ends, so its place for a large
// body must not become free earlier.
func TestLargeBodyKeepsItsPlaceUntilTheRequestEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig(t, "")
		repo := &blockedLookupUserRepo{identityFakeUserRepo: identityFakeUserRepo{user: fakeUser()}, release: make(chan struct{})}
		authSvc := auth.NewService(auth.ServiceConfig{
			AuthRepository:  &identityFakeAuthRepo{},
			UserRepository:  repo,
			AuditRepository: identityFakeAudit{},
			KeySet:          testKeySet(t),
			Config:          cfg.Auth,
		})
		server := New(cfg, WithIdentityServices(authSvc, nil))
		var ended atomic.Int64
		for i := range maxLargeRequestBodies + 1 {
			go func() {
				// Different sources, because of the login rate limit.
				body := fmt.Sprintf(`{"email":"user%d@example.com","password":"wrong horse battery staple"}`, i) + strings.Repeat(" ", smallRequestBodyBytes)
				req := httptest.NewRequest(http.MethodPost, "/v1/auth/login", strings.NewReader(body))
				req.RemoteAddr = fmt.Sprintf("203.0.113.%d:1234", i+1)
				server.Handler().ServeHTTP(httptest.NewRecorder(), req)
				ended.Add(1)
			}()
		}
		synctest.Wait()
		waiting := make(chan struct{})
		var taken atomic.Int64
		go func() {
			server.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/auth/login", &spacesThenStall{size: maxRequestBodyBytes - 1, taken: &taken, release: repo.release}))
			close(waiting)
		}()
		synctest.Wait()
		if ended.Load() != 0 || taken.Load() != smallRequestBodyBytes+1 {
			t.Errorf("%d requests ended, and the server took %d bytes of another large body", ended.Load(), taken.Load())
		}
		close(repo.release)
		<-waiting
		synctest.Wait()
		if ended.Load() != maxLargeRequestBodies+1 || len(server.largeBodies) != 0 {
			t.Errorf("%d requests ended, %d places are still taken", ended.Load(), len(server.largeBodies))
		}
	})
}

// Slow clients must not keep the places for large bodies: a request that has
// one, and a request that waits for one, both end with the read timeout.
func TestSlowLargeBodiesEndAtTheReadTimeout(t *testing.T) {
	authSvc, _ := testUserAuthService(t)
	api := New(testConfig(t, ""), WithIdentityServices(authSvc, nil))
	server := httptest.NewUnstartedServer(api.Handler())
	server.Config.ReadTimeout = time.Second
	server.Start()
	defer server.Close()
	post := func(body io.Reader) (int, error) {
		resp, err := server.Client().Post(server.URL+"/v1/auth/login", "application/json", body)
		if err != nil {
			return 0, err
		}
		return resp.StatusCode, resp.Body.Close()
	}

	const requests = maxLargeRequestBodies + 8
	start := time.Now()
	errs := make(chan error, requests)
	for range requests {
		go func() {
			body, unfinished := io.Pipe()
			go func() { _, _ = unfinished.Write(bytes.Repeat([]byte(" "), smallRequestBodyBytes+100)) }()
			status, err := post(body)
			if err == nil && status != http.StatusBadRequest {
				err = fmt.Errorf("status = %d", status)
			}
			errs <- err
		}()
	}
	for range requests {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if took := time.Since(start); took < time.Second || took > 10*time.Second {
		t.Errorf("the slow requests ended after %s, the read timeout is 1s", took)
	}

	// A complete large body gets its usual answer again.
	login := func(size int) (int, error) {
		const body = `{"email":"user@example.com","password":"wrong horse battery staple"}`
		return post(strings.NewReader(body + strings.Repeat(" ", size-len(body))))
	}
	status, err := login(maxRequestBodyBytes)
	if err != nil || status != http.StatusUnauthorized {
		t.Fatalf("status = %d err = %v", status, err)
	}

	// Handlers that wait for a CA keep their places longer than the read
	// timeout. A small body needs no place, and a large one ends in time.
	for range maxLargeRequestBodies {
		api.largeBodies <- struct{}{}
	}
	status, err = login(smallRequestBodyBytes)
	if err != nil || status != http.StatusUnauthorized {
		t.Fatalf("status of a small body = %d err = %v", status, err)
	}
	start = time.Now()
	status, err = login(smallRequestBodyBytes + 1)
	if took := time.Since(start); err != nil || status != http.StatusBadRequest || took < time.Second {
		t.Fatalf("status of a large body without a place = %d after %s err = %v", status, took, err)
	}
	if got := len(api.largeBodies); got != maxLargeRequestBodies {
		t.Fatalf("%d places are taken, want %d", got, maxLargeRequestBodies)
	}
}

// The connection limit of the listener ends the context of a connection that it
// closes. A request that waits for a place must not stay in memory then.
func TestClosedConnectionEndsTheWaitForALargeBody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		authSvc, _ := testUserAuthService(t)
		api := New(testConfig(t, ""), WithIdentityServices(authSvc, nil))
		for range maxLargeRequestBodies {
			api.largeBodies <- struct{}{}
		}
		ctx, closeConnection := context.WithCancel(context.Background())
		body := strings.NewReader(strings.Repeat(" ", smallRequestBodyBytes+1))
		start := time.Now()
		time.AfterFunc(time.Second, closeConnection)
		api.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/auth/login", body).WithContext(ctx))
		if took := time.Since(start); took != time.Second {
			t.Fatalf("the request ended after %s", took)
		}
		if got := len(api.largeBodies); got != maxLargeRequestBodies {
			t.Fatalf("%d places are taken, want %d", got, maxLargeRequestBodies)
		}
	})
}

// A client that never completes its body must get an answer and lose the
// connection when the read deadline of the server ends.
func TestStalledBodyEndsAtTheReadDeadline(t *testing.T) {
	authSvc, _ := testUserAuthService(t)
	server := httptest.NewUnstartedServer(New(testConfig(t, ""), WithIdentityServices(authSvc, nil)).Handler())
	server.Config.ReadTimeout = 200 * time.Millisecond
	server.Start()
	defer server.Close()

	for name, request := range map[string]string{
		"content length": "POST /v1/auth/login HTTP/1.1\r\nHost: certhub.example.com\r\nContent-Length: 100\r\n\r\n{\"email\"",
		"chunked":        "POST /v1/auth/login HTTP/1.1\r\nHost: certhub.example.com\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n{\"email\"\r\n",
		"longer than the limit": "POST /v1/auth/login HTTP/1.1\r\nHost: certhub.example.com\r\nContent-Length: 2000000\r\n\r\n" +
			strings.Repeat("x", maxRequestBodyBytes),
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := net.Dial("tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(conn, request); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			resp, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			if _, err := reader.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("the connection stayed open: %v", err)
			}
		})
	}
}

// slowLookupUserRepo needs longer than the read timeout and then reports the
// state of the request context.
type slowLookupUserRepo struct {
	identityFakeUserRepo
	contextErr chan error
}

func (r *slowLookupUserRepo) LookupByNormalizedEmail(ctx context.Context, email string) (userdomain.User, error) {
	time.Sleep(300 * time.Millisecond)
	r.contextErr <- ctx.Err()
	return r.identityFakeUserRepo.LookupByNormalizedEmail(ctx, email)
}

// The read timeout ends the wait for the body. It must not end a handler that
// waits longer than that, for example for a CA.
func TestReadTimeoutDoesNotEndASlowHandler(t *testing.T) {
	cfg := testConfig(t, "")
	repo := &slowLookupUserRepo{identityFakeUserRepo: identityFakeUserRepo{user: fakeUser()}, contextErr: make(chan error, 1)}
	authSvc := auth.NewService(auth.ServiceConfig{
		AuthRepository:  &identityFakeAuthRepo{},
		UserRepository:  repo,
		AuditRepository: identityFakeAudit{},
		KeySet:          testKeySet(t),
		Config:          cfg.Auth,
	})
	server := httptest.NewUnstartedServer(New(cfg, WithIdentityServices(authSvc, nil)).Handler())
	server.Config.ReadTimeout = 100 * time.Millisecond
	server.Start()
	defer server.Close()
	resp, err := server.Client().Post(server.URL+"/v1/auth/login", "application/json", strings.NewReader(`{"email":"user@example.com","password":"wrong horse battery staple"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if err := <-repo.contextErr; err != nil {
		t.Fatalf("the request context ended: %v", err)
	}
}

func TestHTTPErrorReadinessAndMetricsRedactionCanary(t *testing.T) {
	const canary = "cth_uat_v1_SECRET_CANARY_TOKEN"
	authSvc, userToken := testUserAuthService(t)
	server := New(testConfig(t, ""), WithIdentityServices(authSvc, nil), WithReadinessChecker(staticReadiness{
		{Name: "postgresql", Status: canary},
		{Name: canary, Status: "failed"},
	}))
	handler := server.Handler()

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if strings.Contains(rec.Body.String(), canary) {
		t.Fatalf("readyz leaked canary: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/not-implemented", nil)
	req.Header.Set("Authorization", "Bearer "+canary)
	handler.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), canary) {
		t.Fatalf("error leaked canary: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/readiness", nil)
	req.Header.Set("Authorization", "Bearer "+userToken)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), canary) {
		t.Fatalf("readiness status = %d, leaked canary or failed: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	server.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if strings.Contains(rec.Body.String(), canary) {
		t.Fatalf("metrics leaked canary: %s", rec.Body.String())
	}
}
