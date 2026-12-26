package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	appdomain "github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/auth"
	certdomain "github.com/torob/certhub/internal/certificates"
	userdomain "github.com/torob/certhub/internal/users"
)

type certificateErrorBody struct {
	Error struct {
		Code              string         `json:"code"`
		Message           string         `json:"message"`
		Retryable         bool           `json:"retryable"`
		RetryAfterSeconds *int           `json:"retry_after_seconds"`
		Details           map[string]any `json:"details"`
	} `json:"error"`
}

func postCertificateRequest(t *testing.T, handler http.Handler, path, token, body string) (*httptest.ResponseRecorder, certificateErrorBody) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.10:1234"
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var decoded certificateErrorBody
	if rec.Code >= http.StatusBadRequest {
		if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
			t.Fatalf("%s: %v in %s", path, err, rec.Body.String())
		}
	}
	return rec, decoded
}

const syncCriteriaBody = `{"domains":["api.example.com"],"key_type":"ecdsa-p256","issuer":"letsencrypt"}`

// Clients retry a request only when the answer says so. An application above
// the limit must get its certificate later without a change of the request.
func TestSyncCertificateAboveTheDailyLimitAnswers409WithRetryAfter(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	fixture.maxNewCertificatesPerDay = 2
	fixture.certStore.newCertificates = 2
	fixture.certStore.noCertificates = true
	handler, token := newCertificateHTTPAppHandler(t, fixture, &certificateHTTPAuditStore{})
	rec, body := postCertificateRequest(t, handler, "/v1/sync/certificates", token, syncCriteriaBody)
	if rec.Code != http.StatusConflict || body.Error.Code != "conflict" || !body.Error.Retryable || len(body.Error.Details) != 0 {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") != "600" || body.Error.RetryAfterSeconds == nil || *body.Error.RetryAfterSeconds != 600 {
		t.Fatalf("Retry-After = %q body = %s", rec.Header().Get("Retry-After"), rec.Body.String())
	}
	if fixture.certStore.createParams.ID != "" {
		t.Fatal("the refused request created a certificate")
	}

	// A certificate that exists is not refused.
	fixture.certStore.noCertificates = false
	if rec, _ := postCertificateRequest(t, handler, "/v1/sync/certificates", token, syncCriteriaBody); rec.Code != http.StatusOK {
		t.Fatalf("existing certificate: status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestLifecycleOfADisabledApplicationAnswers409(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	fixture.app.Status = appdomain.StatusDisabled
	handler, token := newCertificateHTTPUserHandler(t, fixture, &certificateHTTPAuditStore{})
	for _, action := range []string{"renew", "rotate-key", "reissue"} {
		rec, body := postCertificateRequest(t, handler, "/v1/certificates/"+fixture.cert.ID+"/"+action, token, "")
		if rec.Code != http.StatusConflict || body.Error.Code != "conflict" || body.Error.Retryable || rec.Header().Get("Retry-After") != "" {
			t.Fatalf("%s: status = %d headers = %v body = %s", action, rec.Code, rec.Header(), rec.Body.String())
		}
		if !strings.Contains(body.Error.Message, "Application is disabled") {
			t.Fatalf("%s: message %q does not name the reason", action, body.Error.Message)
		}
	}
}

func TestSyncAnswers401WhenTheTokenLostItsAccessMeanwhile(t *testing.T) {
	for _, path := range []string{"/v1/sync/certificates", "/v1/sync/certificates/tls-material", "/v1/sync/certificates/tls-archive"} {
		fixture := newCertificateHTTPFixture(t)
		auditStore := &certificateHTTPAuditStore{}
		handler, token := newCertificateHTTPAppHandler(t, fixture, auditStore)
		if rec, _ := postCertificateRequest(t, handler, path, token, syncCriteriaBody); rec.Code != http.StatusOK {
			t.Fatalf("%s with an active token: status = %d body = %s", path, rec.Code, rec.Body.String())
		}
		// The second check must see the token of this request, also its hash:
		// a rotated token keeps its ID.
		want := certdomain.ApplicationActor{ApplicationID: fixture.app.ID, TokenID: "52345678-1234-4234-9234-123456789abc", TokenHash: fixture.keys.HashToken(token)}
		if fixture.certStore.tokenActor != want {
			t.Fatalf("%s: checked token = %#v, want %#v", path, fixture.certStore.tokenActor, want)
		}

		auditStore.events = nil
		fixture.certStore.inactiveToken = true
		rec, body := postCertificateRequest(t, handler, path, token, syncCriteriaBody)
		if rec.Code != http.StatusUnauthorized || body.Error.Code != "invalid_token" {
			t.Fatalf("%s: status = %d body = %s", path, rec.Code, rec.Body.String())
		}
		if len(auditStore.events) != 0 {
			t.Fatalf("%s: audit events = %#v", path, auditStore.events)
		}
	}
}

// Clients retry 500, so a request that can never succeed must get 400.
func TestCriteriaWithMoreThan100NamesAnswer400(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	names := make([]string, 101)
	for i := range names {
		names[i] = fmt.Sprintf(`"n%d.example.com"`, i)
	}
	criteria := `{"domains":[` + strings.Join(names, ",") + `]}`
	appHandler, appToken := newCertificateHTTPAppHandler(t, fixture, &certificateHTTPAuditStore{})
	for _, path := range []string{"/v1/sync/certificates", "/v1/sync/certificates/tls-material", "/v1/sync/certificates/tls-archive"} {
		if rec, body := postCertificateRequest(t, appHandler, path, appToken, criteria); rec.Code != http.StatusBadRequest || body.Error.Code != "invalid_request" {
			t.Fatalf("%s: status = %d body = %s", path, rec.Code, rec.Body.String())
		}
	}
	userHandler, userToken := newCertificateHTTPUserHandler(t, fixture, &certificateHTTPAuditStore{})
	if rec, body := postCertificateRequest(t, userHandler, "/v1/applications/"+fixture.app.ID+"/certificates", userToken, criteria); rec.Code != http.StatusBadRequest || body.Error.Code != "invalid_request" {
		t.Fatalf("create by a user: status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestCertificateActorKeepsTheSession(t *testing.T) {
	current := auth.AuthenticatedUser{
		User:    userdomain.User{ID: "72345678-1234-4234-9234-123456789abc", GlobalRole: userdomain.GlobalRoleAdmin},
		Session: auth.Session{ID: "62345678-1234-4234-9234-123456789abc"},
	}
	want := certdomain.Actor{ID: current.User.ID, SessionID: current.Session.ID, GlobalRole: userdomain.GlobalRoleAdmin}
	if got := certificateActor(current); got != want {
		t.Fatalf("actor = %#v, want %#v", got, want)
	}
}
