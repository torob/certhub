package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	certdomain "github.com/torob/certhub/internal/certificates"
	"github.com/torob/certhub/internal/users"
)

func TestApplicationIssuerAllowlistRoutes(t *testing.T) {
	const issuerID = "62345678-1234-4234-9234-123456789abc"
	app := httpFakeApplication(time.Now().UTC(), nil)
	store := &httpAppFakeStore{application: app}
	auditRepo := &httpAppFakeAudit{}
	handler, token := applicationDeleteTestHandler(t, users.GlobalRoleAdmin, store, auditRepo)
	serve := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	base := "/v1/applications/" + app.ID + "/issuers"
	if rec := serve(http.MethodPost, base, `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty body: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := serve(http.MethodPost, base, `{"issuer_id":"`+issuerID+`","extra":1}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec := serve(http.MethodPost, base, `{"issuer_id":"`+issuerID+`"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("add: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created map[string]map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created["issuer"]["issuer_id"] != issuerID || created["issuer"]["issuer_name"] != "pebble_e2e" {
		t.Fatalf("add body = %s", rec.Body.String())
	}
	rec = serve(http.MethodGet, base, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), issuerID) || !strings.Contains(rec.Body.String(), `"pagination"`) {
		t.Fatalf("list: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := serve(http.MethodDelete, base+"/"+issuerID, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("remove: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := serve(http.MethodDelete, base+"/"+issuerID, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("remove missing: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(auditRepo.events) != 2 || auditRepo.events[0].Action != "application_issuer_added" || auditRepo.events[1].Action != "application_issuer_removed" {
		t.Fatalf("audit events = %#v", auditRepo.events)
	}
}

func TestApplicationIssuerAllowlistRejectsNonAdmins(t *testing.T) {
	app := httpFakeApplication(time.Now().UTC(), nil)
	store := &httpAppFakeStore{application: app}
	handler, token := applicationDeleteTestHandler(t, users.GlobalRoleUser, store, &httpAppFakeAudit{})
	req := httptest.NewRequest(http.MethodPost, "/v1/applications/"+app.ID+"/issuers", strings.NewReader(`{"issuer_id":"62345678-1234-4234-9234-123456789abc"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || len(store.issuerEntries) != 0 {
		t.Fatalf("status=%d entries=%d body=%s", rec.Code, len(store.issuerEntries), rec.Body.String())
	}
}

func TestCertificateErrorsForIssuerAllowlistAndKeyType(t *testing.T) {
	rec := httptest.NewRecorder()
	writeCertificateError(rec, certdomain.ErrIssuerNotAuthorized)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"issuer_not_authorized"`) {
		t.Fatalf("issuer not authorized: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	writeCertificateError(rec, certdomain.ErrKeyTypeNotSupported)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"unsupported_key_type"`) || !strings.Contains(rec.Body.String(), `"key_type"`) {
		t.Fatalf("key type: status=%d body=%s", rec.Code, rec.Body.String())
	}
}
