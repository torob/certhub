package httpapi

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
	auditdomain "github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/auth"
	certdomain "github.com/torob/certhub/internal/certificates"
	security "github.com/torob/certhub/internal/crypto"
	issuerdomain "github.com/torob/certhub/internal/issuers"
	"github.com/torob/certhub/internal/storage"
	userdomain "github.com/torob/certhub/internal/users"
	"github.com/torob/certhub/pkg/certhubclient"
)

// newSyncMaterialHandler serves the API with an application token for the
// fixture application. It returns the handler and the raw token.
func newSyncMaterialHandler(t *testing.T, fixture certificateHTTPFixture, auditStore *certificateHTTPAuditStore) (http.Handler, string) {
	t.Helper()
	rawAppToken := appdomain.ApplicationTokenPrefix + strings.Repeat("A", 43)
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
				TokenHash:     fixture.keys.HashToken(rawAppToken),
				Status:        appdomain.TokenStatusActive,
				CreatedAt:     fixture.now,
			},
			Application: fixture.app,
		},
	}
	certSvc := certdomain.NewService(certdomain.ServiceConfig{
		Repository:        fixture.certStore,
		ApplicationReader: appStore,
		IssuerReader:      fixture.issuerStore,
		AuditRepository:   auditStore,
		KeySet:            fixture.keys,
	})
	appSvc := appdomain.NewService(appdomain.ServiceConfig{
		Repository:      appStore,
		AuditRepository: identityFakeAudit{},
		KeySet:          fixture.keys,
		Config:          testConfig(t, "").ApplicationToken,
	})
	handler := New(testConfig(t, ""), WithApplicationAccessServices(appSvc, nil), WithCertificateService(certSvc)).Handler()

	return handler, rawAppToken
}

func TestSyncMaterialMatchingETagReturns204WithoutPrivateKeyAudit(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	auditStore := &certificateHTTPAuditStore{}
	handler, rawAppToken := newSyncMaterialHandler(t, fixture, auditStore)

	req := httptest.NewRequest(http.MethodPost, "/v1/sync/certificates/tls-material", strings.NewReader(`{"domains":["api.example.com"],"key_type":"ecdsa-p256","issuer":"letsencrypt"}`))
	req.RemoteAddr = "203.0.113.10:1234"
	req.Header.Set("Authorization", "Bearer "+rawAppToken)
	req.Header.Set("If-None-Match", fixture.etag)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() != 0 || rec.Header().Get("ETag") != fixture.etag || rec.Header().Get("Vary") != "Authorization" {
		t.Fatalf("headers/body mismatch: etag=%q vary=%q body=%q", rec.Header().Get("ETag"), rec.Header().Get("Vary"), rec.Body.String())
	}
	if len(auditStore.events) != 0 {
		t.Fatalf("unexpected private_key_read audit: %#v", auditStore.events)
	}
}

func TestSyncMaterialRecordsTheApplicationTokenInThePrivateKeyAudit(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	auditStore := &certificateHTTPAuditStore{}
	handler, rawAppToken := newSyncMaterialHandler(t, fixture, auditStore)

	req := httptest.NewRequest(http.MethodPost, "/v1/sync/certificates/tls-material", strings.NewReader(`{"domains":["api.example.com"],"key_type":"ecdsa-p256","issuer":"letsencrypt"}`))
	req.RemoteAddr = "203.0.113.10:1234"
	req.Header.Set("Authorization", "Bearer "+rawAppToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if len(auditStore.events) != 1 || auditStore.events[0].Action != "private_key_read" || auditStore.events[0].IdentityType != auditdomain.IdentityTypeApplication {
		t.Fatalf("audit events = %#v", auditStore.events)
	}
	var metadata map[string]any
	if err := json.Unmarshal(auditStore.events[0].Metadata, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata["application_token_id"] != "52345678-1234-4234-9234-123456789abc" {
		t.Fatalf("private_key_read metadata = %v", metadata)
	}
}

func TestIDArchiveMatchingETagReturns304WithoutPrivateKeyAudit(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	auditStore := &certificateHTTPAuditStore{}
	handler, userToken := newCertificateHTTPUserHandler(t, fixture, auditStore)

	req := httptest.NewRequest(http.MethodGet, "/v1/certificates/"+fixture.cert.ID+"/tls-archive", nil)
	req.Header.Set("Authorization", "Bearer "+userToken)
	req.Header.Set("Accept", "application/gzip")
	req.Header.Set("If-None-Match", fixture.etag)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotModified {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() != 0 || rec.Header().Get("ETag") != fixture.etag || rec.Header().Get("Vary") != "Authorization" {
		t.Fatalf("headers/body mismatch: etag=%q vary=%q body=%q", rec.Header().Get("ETag"), rec.Header().Get("Vary"), rec.Body.String())
	}
	if len(auditStore.events) != 0 {
		t.Fatalf("unexpected private_key_read audit: %#v", auditStore.events)
	}
}

func TestTLSArchiveEndpointsSetEntryModes(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	appHandler, appToken := newCertificateHTTPAppHandler(t, fixture, &certificateHTTPAuditStore{})
	userHandler, userToken := newCertificateHTTPUserHandler(t, fixture, &certificateHTTPAuditStore{})

	criteriaReq := httptest.NewRequest(http.MethodPost, "/v1/sync/certificates/tls-archive", strings.NewReader(`{"domains":["api.example.com"],"key_type":"ecdsa-p256","issuer":"letsencrypt"}`))
	criteriaReq.RemoteAddr = "203.0.113.10:1234"
	criteriaReq.Header.Set("Authorization", "Bearer "+appToken)
	idReq := httptest.NewRequest(http.MethodGet, "/v1/certificates/"+fixture.cert.ID+"/tls-archive", nil)
	idReq.Header.Set("Authorization", "Bearer "+userToken)
	versionReq := httptest.NewRequest(http.MethodGet, "/v1/certificates/"+fixture.cert.ID+"/versions/"+fixture.version.ID+"/tls-archive", nil)
	versionReq.Header.Set("Authorization", "Bearer "+userToken)

	want := []tlsArchiveEntryMode{
		{Name: "cert.pem", Mode: 0o644},
		{Name: "chain.pem", Mode: 0o644},
		{Name: "fullchain.pem", Mode: 0o644},
		{Name: "privkey.pem", Mode: 0o600},
		{Name: "metadata.json", Mode: 0o644},
	}
	for _, tc := range []struct {
		name    string
		handler http.Handler
		req     *http.Request
	}{
		{name: "criteria", handler: appHandler, req: criteriaReq},
		{name: "certificate_id", handler: userHandler, req: idReq},
		{name: "certificate_version_id", handler: userHandler, req: versionReq},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.req.Header.Set("Accept", "application/gzip")
			rec := httptest.NewRecorder()
			tc.handler.ServeHTTP(rec, tc.req)
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/gzip" {
				t.Fatalf("status = %d content-type = %q body = %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
			}
			if got := readTLSArchiveEntryModes(t, rec.Body.Bytes()); !slices.Equal(got, want) {
				t.Fatalf("entries = %v want %v", got, want)
			}
		})
	}
}

type tlsArchiveEntryMode struct {
	Name string
	Mode fs.FileMode
}

func readTLSArchiveEntryModes(t *testing.T, archive []byte) []tlsArchiveEntryMode {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var entries []tlsArchiveEntryMode
	for {
		header, err := tr.Next()
		if err == io.EOF {
			return entries
		}
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, tlsArchiveEntryMode{Name: header.Name, Mode: fs.FileMode(header.Mode)})
	}
}

func TestIDTLSMaterialEndpointReturnsNotFound(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	handler, userToken := newCertificateHTTPUserHandler(t, fixture, &certificateHTTPAuditStore{})

	req := httptest.NewRequest(http.MethodGet, "/v1/certificates/"+fixture.cert.ID+"/tls-material", nil)
	req.Header.Set("Authorization", "Bearer "+userToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	// The certificate exists; only the route does not.
	assertUnknownRoute(t, rec)
}

func TestPatchCertificateEnabledReturnsBackendStateAndAudit(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	auditStore := &certificateHTTPAuditStore{}
	handler, userToken := newCertificateHTTPUserHandler(t, fixture, auditStore)

	req := httptest.NewRequest(http.MethodPatch, "/v1/certificates/"+fixture.cert.ID, strings.NewReader(`{"enabled":false}`))
	req.Header.Set("Authorization", "Bearer "+userToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(auditStore.events) != 1 || auditStore.events[0].Action != "certificate_disabled" {
		t.Fatalf("audit=%#v", auditStore.events)
	}

	req = httptest.NewRequest(http.MethodPatch, "/v1/certificates/"+fixture.cert.ID, strings.NewReader(`{"enabled":false}`))
	req.Header.Set("Authorization", "Bearer "+userToken)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || len(auditStore.events) != 1 {
		t.Fatalf("idempotent status=%d audit=%#v body=%s", rec.Code, auditStore.events, rec.Body.String())
	}
}

func TestDeleteCertificateRequiresForceForValidVersionsAndAuditsSuccess(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	auditStore := &certificateHTTPAuditStore{}
	handler, userToken := newCertificateHTTPUserHandler(t, fixture, auditStore)

	req := httptest.NewRequest(http.MethodDelete, "/v1/certificates/"+fixture.cert.ID, strings.NewReader(`{"force":true}`))
	req.Header.Set("Authorization", "Bearer "+userToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !fixture.certStore.deleteParams.Force || fixture.certStore.deleteParams.ID != fixture.cert.ID {
		t.Fatalf("delete params=%#v", fixture.certStore.deleteParams)
	}
	if len(auditStore.events) != 1 || auditStore.events[0].Action != "certificate_deleted" {
		t.Fatalf("audit=%#v", auditStore.events)
	}
}

func TestDeleteCertificateReturnsDeletionConflicts(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		code string
	}{
		{name: "busy", err: certdomain.CertificateBusyError{ActiveJobs: 1, UncleanChallenges: 2}, code: "certificate_busy"},
		{name: "valid versions", err: certdomain.CertificateHasValidVersionsError{Count: 2}, code: "certificate_has_valid_versions"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newCertificateHTTPFixture(t)
			fixture.certStore.deleteErr = test.err
			auditStore := &certificateHTTPAuditStore{}
			handler, userToken := newCertificateHTTPUserHandler(t, fixture, auditStore)
			req := httptest.NewRequest(http.MethodDelete, "/v1/certificates/"+fixture.cert.ID, nil)
			req.Header.Set("Authorization", "Bearer "+userToken)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"`+test.code+`"`) {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if len(auditStore.events) != 0 {
				t.Fatalf("audit=%#v", auditStore.events)
			}
		})
	}
}

func TestListCertificateVersionEventsReturnsOperationalTimeline(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	message := "TXT record propagated"
	jobID := "92345678-1234-4234-9234-123456789abc"
	correlationID := "corr-1"
	fixture.certStore.events = []certdomain.Event{
		{
			ID:                   "a2345678-1234-4234-9234-123456789abc",
			CertificateID:        fixture.cert.ID,
			CertificateVersionID: &fixture.version.ID,
			IssuanceJobID:        &jobID,
			EventType:            "dns_challenge_propagated",
			Result:               certdomain.EventResultSuccess,
			CorrelationID:        &correlationID,
			Message:              &message,
			Metadata:             json.RawMessage(`{"record_name":"_acme-challenge.api.example.com","provider":"cloudflare"}`),
			CreatedAt:            fixture.now.Add(time.Second),
		},
		{
			ID:                   "b2345678-1234-4234-9234-123456789abc",
			CertificateID:        fixture.cert.ID,
			CertificateVersionID: &fixture.version.ID,
			EventType:            "acme_challenge_accepted",
			Result:               certdomain.EventResultSuccess,
			Metadata:             json.RawMessage(`{}`),
			CreatedAt:            fixture.now.Add(2 * time.Second),
		},
	}
	handler, userToken := newCertificateHTTPUserHandler(t, fixture, &certificateHTTPAuditStore{})

	req := httptest.NewRequest(http.MethodGet, "/v1/certificates/"+fixture.cert.ID+"/versions/"+fixture.version.ID+"/events?limit=20", nil)
	req.Header.Set("Authorization", "Bearer "+userToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Events []apiCertificateEvent `json:"certificate_events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Events) != 2 {
		t.Fatalf("events = %#v body=%s", body.Events, rec.Body.String())
	}
	if body.Events[0].EventType != "dns_challenge_propagated" || string(body.Events[0].Metadata) != `{"record_name":"_acme-challenge.api.example.com","provider":"cloudflare"}` {
		t.Fatalf("first event = %#v", body.Events[0])
	}
	if body.Events[0].IssuanceJobID == nil || *body.Events[0].IssuanceJobID != jobID {
		t.Fatalf("issuance job id = %#v", body.Events[0].IssuanceJobID)
	}
	if strings.Contains(rec.Body.String(), "audit_events") {
		t.Fatalf("response used audit event shape: %s", rec.Body.String())
	}
}

func newCertificateHTTPUserHandler(t *testing.T, fixture certificateHTTPFixture, auditStore *certificateHTTPAuditStore) (http.Handler, string) {
	t.Helper()
	user := fakeUser()
	userToken := auth.UserAccessTokenPrefix + strings.Repeat("B", 43)
	authSvc := auth.NewService(auth.ServiceConfig{
		AuthRepository: &identityFakeAuthRepo{session: auth.Session{
			ID:               "62345678-1234-4234-9234-123456789abc",
			UserID:           user.ID,
			AuthMethod:       auth.AuthMethodPassword,
			AccessTokenHash:  fixture.keys.HashToken(userToken),
			Status:           auth.SessionStatusActive,
			AccessExpiresAt:  time.Now().Add(time.Minute),
			SessionExpiresAt: time.Now().Add(time.Hour),
		}},
		UserRepository:  &identityFakeUserRepo{user: user},
		AuditRepository: identityFakeAudit{},
		KeySet:          fixture.keys,
		Config:          testConfig(t, "").Auth,
	})
	certSvc := certdomain.NewService(certdomain.ServiceConfig{
		Repository:        fixture.certStore,
		ApplicationReader: &certificateHTTPAppStore{app: fixture.app},
		IssuerReader:      fixture.issuerStore,
		AuditRepository:   auditStore,
		KeySet:            fixture.keys,

		MaxNewCertificatesPerDay: fixture.maxNewCertificatesPerDay,
	})
	return New(testConfig(t, ""), WithIdentityServices(authSvc, nil), WithCertificateService(certSvc)).Handler(), userToken
}

func newCertificateHTTPAppHandler(t *testing.T, fixture certificateHTTPFixture, auditStore *certificateHTTPAuditStore) (http.Handler, string) {
	t.Helper()
	rawAppToken := appdomain.ApplicationTokenPrefix + strings.Repeat("A", 43)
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
				TokenHash:     fixture.keys.HashToken(rawAppToken),
				Status:        appdomain.TokenStatusActive,
				CreatedAt:     fixture.now,
			},
			Application: fixture.app,
		},
	}
	certSvc := certdomain.NewService(certdomain.ServiceConfig{
		Repository:        fixture.certStore,
		ApplicationReader: appStore,
		IssuerReader:      fixture.issuerStore,
		AuditRepository:   auditStore,
		KeySet:            fixture.keys,

		MaxNewCertificatesPerDay: fixture.maxNewCertificatesPerDay,
	})
	appSvc := appdomain.NewService(appdomain.ServiceConfig{
		Repository:      appStore,
		AuditRepository: identityFakeAudit{},
		KeySet:          fixture.keys,
		Config:          testConfig(t, "").ApplicationToken,
	})
	return New(testConfig(t, ""), WithApplicationAccessServices(appSvc, nil), WithCertificateService(certSvc)).Handler(), rawAppToken
}

func TestCertificateCriteriaRejectsApplicationID(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/v1/sync/certificates", strings.NewReader(`{
		"application_id":"22345678-1234-4234-9234-123456789abc",
		"domains":["api.example.com"],
		"key_type":"ecdsa-p256",
		"issuer":"letsencrypt"
	}`))
	if _, err := decodeCertificateCriteria(req); err == nil {
		t.Fatal("expected application_id to be rejected")
	}
}

func TestParseCertificateListParamsExpiresBefore(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/v1/certificates?expires_before=2026-07-26T12:00:00Z", nil)
	params, err := parseCertificateListParams(req)
	if err != nil {
		t.Fatal(err)
	}
	if params.ExpiresBefore == nil || !params.ExpiresBefore.Equal(time.Date(2026, 7, 26, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("expires_before = %#v", params.ExpiresBefore)
	}

	req = httptest.NewRequest(http.MethodGet, "/v1/certificates?expires_before=tomorrow", nil)
	if _, err := parseCertificateListParams(req); err == nil {
		t.Fatalf("invalid expires_before was accepted")
	}
}

func TestParseCertificateListParamsEnabled(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/v1/certificates?enabled=false", nil)
	params, err := parseCertificateListParams(req)
	if err != nil || params.Enabled == nil || *params.Enabled {
		t.Fatalf("params=%#v err=%v", params, err)
	}
	req = httptest.NewRequest(http.MethodGet, "/v1/certificates?enabled=disabled", nil)
	if _, err := parseCertificateListParams(req); err == nil {
		t.Fatal("invalid enabled filter was accepted")
	}
}

func TestSerializeCertificateIncludesLatestVersion(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	cert := fixture.cert
	cert.IssuerName = "letsencrypt_production"
	cert.LatestVersion = &fixture.version
	out := serializeCertificate(cert)
	if out.LatestVersion == nil || out.LatestVersion.ID != fixture.version.ID || out.LatestVersion.NotAfter == nil {
		t.Fatalf("latest_version = %#v", out.LatestVersion)
	}
	if out.IssuerName == nil || *out.IssuerName != "letsencrypt_production" {
		t.Fatalf("issuer_name = %#v", out.IssuerName)
	}
	if !out.HasActiveValidVersion || out.HasIssuingVersion {
		t.Fatalf("lifecycle flags = active:%t issuing:%t", out.HasActiveValidVersion, out.HasIssuingVersion)
	}
}

func TestWriteCertificateErrorRenewalNotDue(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	notBefore := time.Now().UTC().Add(24 * time.Hour)
	rec := httptest.NewRecorder()
	status, code := writeCertificateError(rec, certdomain.RenewalNotDueError{
		Certificate:      fixture.cert,
		Version:          fixture.version,
		RenewalNotBefore: notBefore,
	})
	if status != http.StatusConflict || code != "renewal_not_due" {
		t.Fatalf("status/code = %d %q body=%s", status, code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, required := range []string{`"code":"renewal_not_due"`, `"certificate_id":"` + fixture.cert.ID + `"`, `"renewal_not_before"`} {
		if !strings.Contains(body, required) {
			t.Fatalf("body missing %q: %s", required, body)
		}
	}
}

func TestWriteCertificateErrorRenewalOverlapExists(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	rec := httptest.NewRecorder()
	status, code := writeCertificateError(rec, certdomain.RenewalOverlapError{
		Certificate:   fixture.cert,
		ValidVersions: []certdomain.CertificateVersion{fixture.version},
	})
	if status != http.StatusConflict || code != "renewal_overlap_exists" {
		t.Fatalf("status/code = %d %q body=%s", status, code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, required := range []string{`"code":"renewal_overlap_exists"`, `"certificate_id":"` + fixture.cert.ID + `"`, `"valid_versions":[{`, `"id":"` + fixture.version.ID + `"`} {
		if !strings.Contains(body, required) {
			t.Fatalf("body missing %q: %s", required, body)
		}
	}
	if strings.Contains(body, "BEGIN") {
		t.Fatalf("overlap details leaked certificate material: %s", body)
	}
}

func TestWriteCertificateErrorDisabled(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	fixture.cert.Enabled = false
	rec := httptest.NewRecorder()
	status, code := writeCertificateError(rec, certdomain.StateError{Err: certdomain.ErrCertificateDisabled, Certificate: fixture.cert})
	if status != http.StatusConflict || code != "certificate_disabled" || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("status/code=%d %q body=%s", status, code, rec.Body.String())
	}
}

func TestWriteCertificateErrorMapsDisabledIssuerToIssuerNotConfigured(t *testing.T) {
	rec := httptest.NewRecorder()
	status, code := writeCertificateError(rec, certdomain.ErrIssuerDisabled)
	if status != http.StatusConflict || code != "issuer_not_configured" || !strings.Contains(rec.Body.String(), "The certificate issuer is disabled.") {
		t.Fatalf("status/code=%d %q body=%s", status, code, rec.Body.String())
	}
}

func TestListCertificatesForNonAdminUsesAccessibleApplicationIDs(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	user := fakeUser()
	user.GlobalRole = userdomain.GlobalRoleUser
	userToken := auth.UserAccessTokenPrefix + strings.Repeat("L", 43)
	authSvc := auth.NewService(auth.ServiceConfig{
		AuthRepository: &identityFakeAuthRepo{session: auth.Session{
			ID:               "62345678-1234-4234-9234-123456789abc",
			UserID:           user.ID,
			AuthMethod:       auth.AuthMethodPassword,
			AccessTokenHash:  fixture.keys.HashToken(userToken),
			Status:           auth.SessionStatusActive,
			AccessExpiresAt:  time.Now().Add(time.Minute),
			SessionExpiresAt: time.Now().Add(time.Hour),
		}},
		UserRepository:  &identityFakeUserRepo{user: user},
		AuditRepository: identityFakeAudit{},
		KeySet:          fixture.keys,
		Config:          testConfig(t, "").Auth,
	})
	certStore := fixture.certStore
	appStore := &certificateHTTPAppStore{app: fixture.app}
	certSvc := certdomain.NewService(certdomain.ServiceConfig{
		Repository:        certStore,
		ApplicationReader: appStore,
		IssuerReader:      fixture.issuerStore,
		AuditRepository:   &certificateHTTPAuditStore{},
		KeySet:            fixture.keys,
	})
	handler := New(testConfig(t, ""), WithIdentityServices(authSvc, nil), WithCertificateService(certSvc)).Handler()

	req := httptest.NewRequest(http.MethodGet, "/v1/certificates?limit=10", nil)
	req.Header.Set("Authorization", "Bearer "+userToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if len(certStore.listParams.ApplicationIDs) != 1 || certStore.listParams.ApplicationIDs[0] != fixture.app.ID {
		t.Fatalf("list application ids = %#v", certStore.listParams.ApplicationIDs)
	}
	if len(certStore.countParams.ApplicationIDs) != 1 || certStore.countParams.ApplicationIDs[0] != fixture.app.ID {
		t.Fatalf("count application ids = %#v", certStore.countParams.ApplicationIDs)
	}
}

func TestSyncCertificateAllowsExactAndCorrespondingWildcardSANs(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	rawAppToken := appdomain.ApplicationTokenPrefix + strings.Repeat("A", 43)
	pendingCert := fixture.cert
	pendingCert.NormalizedSANs = []string{"*.example.com", "example.com"}
	pendingCert.Status = certdomain.StatusPending
	appStore := &certificateHTTPAppStore{
		app: fixture.app,
		scopes: []appdomain.DomainScope{
			{
				ID:            "42345678-1234-4234-9234-123456789abc",
				ApplicationID: fixture.app.ID,
				Value:         "example.com",
				Kind:          appdomain.DomainScopeKindExact,
				CreatedAt:     fixture.now,
			},
			{
				ID:            "52345678-1234-4234-9234-123456789abc",
				ApplicationID: fixture.app.ID,
				Value:         "*.example.com",
				Kind:          appdomain.DomainScopeKindWildcard,
				CreatedAt:     fixture.now,
			},
		},
		tokenIdentity: appdomain.TokenIdentity{
			Token: appdomain.ApplicationToken{
				ID:            "62345678-1234-4234-9234-123456789abc",
				ApplicationID: fixture.app.ID,
				Name:          "sync",
				TokenHash:     fixture.keys.HashToken(rawAppToken),
				Status:        appdomain.TokenStatusActive,
				CreatedAt:     fixture.now,
			},
			Application: fixture.app,
		},
	}
	certStore := fixture.certStore
	certStore.createOrReuseCert = pendingCert
	certSvc := certdomain.NewService(certdomain.ServiceConfig{
		Repository:        certStore,
		ApplicationReader: appStore,
		IssuerReader:      fixture.issuerStore,
		AuditRepository:   &certificateHTTPAuditStore{},
		KeySet:            fixture.keys,
	})
	appSvc := appdomain.NewService(appdomain.ServiceConfig{
		Repository:      appStore,
		AuditRepository: identityFakeAudit{},
		KeySet:          fixture.keys,
		Config:          testConfig(t, "").ApplicationToken,
	})
	handler := New(testConfig(t, ""), WithApplicationAccessServices(appSvc, nil), WithCertificateService(certSvc)).Handler()

	req := httptest.NewRequest(http.MethodPost, "/v1/sync/certificates", strings.NewReader(`{"domains":["Example.COM.","*.Example.COM."],"key_type":"ecdsa-p256","issuer":"letsencrypt"}`))
	req.RemoteAddr = "203.0.113.10:1234"
	req.Header.Set("Authorization", "Bearer "+rawAppToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	want := []string{"*.example.com", "example.com"}
	if len(certStore.createParams.NormalizedSANs) != len(want) {
		t.Fatalf("normalized sans = %#v", certStore.createParams.NormalizedSANs)
	}
	for i := range want {
		if certStore.createParams.NormalizedSANs[i] != want[i] {
			t.Fatalf("normalized sans = %#v want %#v", certStore.createParams.NormalizedSANs, want)
		}
	}
}

func TestSharedClientAgainstHTTPHandlerSyncContract(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	rawAppToken := appdomain.ApplicationTokenPrefix + strings.Repeat("A", 43)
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
				TokenHash:     fixture.keys.HashToken(rawAppToken),
				Status:        appdomain.TokenStatusActive,
				CreatedAt:     fixture.now,
			},
			Application: fixture.app,
		},
	}
	auditStore := &certificateHTTPAuditStore{}
	certSvc := certdomain.NewService(certdomain.ServiceConfig{
		Repository:        fixture.certStore,
		ApplicationReader: appStore,
		IssuerReader:      fixture.issuerStore,
		AuditRepository:   auditStore,
		KeySet:            fixture.keys,
	})
	appSvc := appdomain.NewService(appdomain.ServiceConfig{
		Repository:      appStore,
		AuditRepository: identityFakeAudit{},
		KeySet:          fixture.keys,
		Config:          testConfig(t, "").ApplicationToken,
	})
	server := httptest.NewServer(New(testConfig(t, ""), WithApplicationAccessServices(appSvc, nil), WithCertificateService(certSvc)).Handler())
	defer server.Close()
	client, err := certhubclient.New(server.URL, rawAppToken, certhubclient.WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatal(err)
	}

	pendingCert := fixture.cert
	pendingCert.Status = certdomain.StatusPending
	fixture.certStore.createOrReuseCert = pendingCert
	ensured, ensureMeta, err := client.EnsureCertificate(context.Background(), certhubclient.CertificateCriteria{
		Domains: []string{"api.example.com"},
		KeyType: "ecdsa-p256",
		Issuer:  "letsencrypt",
	}, certhubclient.RequestOptions{RequestID: "req-m10-ensure-contract"})
	if err != nil {
		t.Fatalf("EnsureCertificate: %v", err)
	}
	if ensureMeta.StatusCode != http.StatusAccepted || ensureMeta.RequestID != "req-m10-ensure-contract" {
		t.Fatalf("ensure meta = %#v", ensureMeta)
	}
	if seconds, ok := ensureMeta.RetryAfterSeconds(); !ok || seconds != 5 {
		t.Fatalf("ensure Retry-After = %d, %v", seconds, ok)
	}
	if ensured == nil || ensured.Certificate.ID != fixture.cert.ID {
		t.Fatalf("ensure response = %#v", ensured)
	}

	mat, meta, err := client.GetTLSMaterial(context.Background(), certhubclient.CertificateCriteria{
		Domains: []string{"api.example.com"},
		KeyType: "ecdsa-p256",
		Issuer:  "letsencrypt",
	}, certhubclient.RequestOptions{RequestID: "req-m10-sync-contract"})
	if err != nil {
		t.Fatalf("GetTLSMaterial: %v", err)
	}
	if meta.StatusCode != http.StatusOK || meta.RequestID != "req-m10-sync-contract" || meta.ETag != fixture.etag {
		t.Fatalf("meta = %#v", meta)
	}
	if mat == nil || mat.CertificateID != fixture.cert.ID || mat.PrivateKeyPEM != "PRIVATE KEY" {
		t.Fatalf("material = %#v", mat)
	}
	if appStore.markedTokenID != "52345678-1234-4234-9234-123456789abc" {
		t.Fatalf("token was not marked used: %q", appStore.markedTokenID)
	}

	mat, meta, err = client.GetTLSMaterial(context.Background(), certhubclient.CertificateCriteria{
		Domains: []string{"api.example.com"},
		KeyType: "ecdsa-p256",
		Issuer:  "letsencrypt",
	}, certhubclient.RequestOptions{IfNoneMatch: fixture.etag})
	if err != nil {
		t.Fatalf("GetTLSMaterial 204: %v", err)
	}
	if mat != nil || meta.StatusCode != http.StatusNoContent || meta.ETag != fixture.etag {
		t.Fatalf("204 material/meta = %#v %#v", mat, meta)
	}
}

type certificateHTTPFixture struct {
	now         time.Time
	keys        *security.KeySet
	etag        string
	app         appdomain.Application
	issuer      issuerdomain.Issuer
	cert        certdomain.Certificate
	version     certdomain.CertificateVersion
	certStore   *certificateHTTPCertStore
	issuerStore *certificateHTTPIssuerStore
	// maxNewCertificatesPerDay is the limit of the certificate service.
	maxNewCertificatesPerDay int
}

func newCertificateHTTPFixture(t *testing.T) certificateHTTPFixture {
	t.Helper()
	now := time.Now().UTC()
	keys := testKeySet(t)
	etag := `"cth-mat-v1.JYjzT2o0Gd9c6SwJ5YYRWR6d9xWJ9G7dy2cW3rQpQ9E"`
	versionID := "82345678-1234-4234-9234-123456789abc"
	encrypted, err := keys.SealDatabaseValue([]byte("PRIVATE KEY"), "v1:table=certificate_versions:column=private_key_pem:row_id="+versionID)
	if err != nil {
		t.Fatal(err)
	}
	cert := certdomain.Certificate{
		ID:                    "72345678-1234-4234-9234-123456789abc",
		Enabled:               true,
		ApplicationID:         "22345678-1234-4234-9234-123456789abc",
		IssuerID:              "32345678-1234-4234-9234-123456789abc",
		NormalizedSANs:        []string{"api.example.com"},
		KeyType:               certdomain.KeyTypeECDSAP256,
		Status:                certdomain.StatusReady,
		CreatedAt:             now,
		UpdatedAt:             now,
		VersionCount:          1,
		HasActiveValidVersion: true,
	}
	notBefore := now.Add(-time.Hour)
	notAfter := now.Add(time.Hour)
	certPEM := "CERT"
	chainPEM := "CHAIN"
	fullchainPEM := "FULLCHAIN"
	serial := "01"
	fp := strings.Repeat("a", 64)
	kfp := strings.Repeat("b", 64)
	version := certdomain.CertificateVersion{
		ID:                     versionID,
		CertificateID:          cert.ID,
		Version:                1,
		Status:                 certdomain.VersionStatusValid,
		Reason:                 certdomain.IssuanceReasonInitialIssue,
		CertPEM:                &certPEM,
		ChainPEM:               &chainPEM,
		FullchainPEM:           &fullchainPEM,
		PrivateKeyPEMEncrypted: &encrypted,
		NotBefore:              &notBefore,
		NotAfter:               &notAfter,
		SerialNumber:           &serial,
		FingerprintSHA256:      &fp,
		KeyFingerprintSHA256:   &kfp,
		MaterialETag:           &etag,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	app := appdomain.Application{
		ID:          cert.ApplicationID,
		Name:        "api_app",
		DisplayName: "API App",
		Status:      appdomain.StatusActive,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	issuer := issuerdomain.Issuer{
		ID:        cert.IssuerID,
		Name:      "letsencrypt",
		Status:    issuerdomain.StatusActive,
		IsDefault: true,
		CreatedAt: now,
		UpdatedAt: now,
	}
	return certificateHTTPFixture{
		now:         now,
		keys:        keys,
		etag:        etag,
		app:         app,
		issuer:      issuer,
		cert:        cert,
		version:     version,
		certStore:   &certificateHTTPCertStore{cert: cert, version: version},
		issuerStore: &certificateHTTPIssuerStore{issuer: issuer},
	}
}

type certificateHTTPCertStore struct {
	cert              certdomain.Certificate
	createOrReuseCert certdomain.Certificate
	createParams      certdomain.CreateOrReuseCertificateParams
	version           certdomain.CertificateVersion
	events            []certdomain.Event
	listParams        certdomain.ListCertificatesParams
	countParams       certdomain.ListCertificatesParams
	summaryParams     *certdomain.ListCertificatesParams
	summary           certdomain.Summary
	deleteParams      certdomain.DeleteCertificateParams
	deleteErr         error
	// inactiveToken makes the second check of the application token fail.
	inactiveToken   bool
	tokenActor      certdomain.ApplicationActor
	newCertificates int
	noCertificates  bool
}

func (s *certificateHTTPCertStore) CreateOrReuse(_ context.Context, params certdomain.CreateOrReuseCertificateParams) (certdomain.Certificate, error) {
	s.createParams = params
	if s.createOrReuseCert.ID != "" {
		return s.createOrReuseCert, nil
	}
	return s.cert, nil
}

func (s *certificateHTTPCertStore) Get(context.Context, string) (certdomain.Certificate, error) {
	return s.cert, nil
}

func (s *certificateHTTPCertStore) UpdateEnabled(_ context.Context, params certdomain.UpdateCertificateEnabledParams) (certdomain.Certificate, bool, error) {
	changed := s.cert.Enabled != params.Enabled
	s.cert.Enabled = params.Enabled
	return s.cert, changed, nil
}

func (s *certificateHTTPCertStore) List(_ context.Context, params certdomain.ListCertificatesParams) ([]certdomain.Certificate, error) {
	s.listParams = params
	if s.noCertificates {
		return nil, nil
	}
	return []certdomain.Certificate{s.cert}, nil
}

func (s *certificateHTTPCertStore) Count(_ context.Context, params certdomain.ListCertificatesParams) (int64, error) {
	s.countParams = params
	return 1, nil
}

func (s *certificateHTTPCertStore) Summary(_ context.Context, params certdomain.ListCertificatesParams) (certdomain.Summary, error) {
	s.summaryParams = &params
	return s.summary, nil
}

func (s *certificateHTTPCertStore) LatestValidVersion(context.Context, string) (certdomain.CertificateVersion, error) {
	return s.version, nil
}

func (s *certificateHTTPCertStore) ListVersions(context.Context, certdomain.ListVersionsParams) ([]certdomain.CertificateVersion, error) {
	return []certdomain.CertificateVersion{s.version}, nil
}

func (s *certificateHTTPCertStore) CountVersions(context.Context, string) (int64, error) {
	return 1, nil
}

func (s *certificateHTTPCertStore) ListEvents(context.Context, certdomain.ListEventsParams) ([]certdomain.Event, error) {
	return append([]certdomain.Event(nil), s.events...), nil
}

func (s *certificateHTTPCertStore) CountEvents(context.Context, certdomain.ListEventsParams) (int64, error) {
	return int64(len(s.events)), nil
}

func (s *certificateHTTPCertStore) GetVersion(context.Context, string) (certdomain.CertificateVersion, error) {
	return s.version, nil
}

func (s *certificateHTTPCertStore) GetLatestValidMaterial(context.Context, string) (certdomain.CertificateVersion, error) {
	return s.version, nil
}

func (s *certificateHTTPCertStore) GetLatestValidMaterialForToken(_ context.Context, _ string, actor certdomain.ApplicationActor) (certdomain.CertificateVersion, error) {
	s.tokenActor = actor
	if s.inactiveToken {
		return certdomain.CertificateVersion{}, storage.ErrNoRows
	}
	return s.version, nil
}

func (s *certificateHTTPCertStore) ApplicationTokenActive(_ context.Context, actor certdomain.ApplicationActor) (bool, error) {
	s.tokenActor = actor
	return !s.inactiveToken, nil
}

func (s *certificateHTTPCertStore) LockApplication(context.Context, string) error {
	return nil
}

func (s *certificateHTTPCertStore) CountNewCertificates(_ context.Context, _ string, limit int) (int, error) {
	return min(s.newCertificates, limit), nil
}

func (s *certificateHTTPCertStore) CreateIssuingVersion(context.Context, certdomain.CreateIssuingVersionParams) (certdomain.CertificateVersion, error) {
	version := s.version
	version.Status = certdomain.VersionStatusIssuing
	return version, nil
}

func (s *certificateHTTPCertStore) EnsureIssuanceJob(context.Context, certdomain.EnsureIssuanceJobParams) (certdomain.IssuanceJob, error) {
	return certdomain.IssuanceJob{ID: "a2345678-1234-4234-9234-123456789abc"}, nil
}

func (s *certificateHTTPCertStore) RevokeCertificateVersion(context.Context, certdomain.RevokeCertificateVersionParams) (certdomain.CertificateVersion, bool, error) {
	return certdomain.CertificateVersion{}, false, errors.New("not implemented")
}

func (s *certificateHTTPCertStore) DeleteCertificate(_ context.Context, params certdomain.DeleteCertificateParams) (certdomain.Certificate, error) {
	s.deleteParams = params
	if s.deleteErr != nil {
		return certdomain.Certificate{}, s.deleteErr
	}
	return s.cert, nil
}

type certificateHTTPAppStore struct {
	app           appdomain.Application
	scopes        []appdomain.DomainScope
	tokenIdentity appdomain.TokenIdentity
	markedTokenID string
	// issuerDenied makes ApplicationIssuerAllowed return false.
	issuerDenied bool
}

func (s *certificateHTTPAppStore) ApplicationIssuerAllowed(context.Context, string, string) (bool, error) {
	return !s.issuerDenied, nil
}

func (s *certificateHTTPAppStore) AddApplicationIssuer(context.Context, appdomain.AddApplicationIssuerParams) (appdomain.ApplicationIssuer, error) {
	return appdomain.ApplicationIssuer{}, nil
}

func (s *certificateHTTPAppStore) ListApplicationIssuers(context.Context, string, storage.ListOptions) ([]appdomain.ApplicationIssuer, error) {
	return nil, nil
}

func (s *certificateHTTPAppStore) CountApplicationIssuers(context.Context, string) (int64, error) {
	return 0, nil
}

func (s *certificateHTTPAppStore) DeleteApplicationIssuer(context.Context, string, string) (bool, error) {
	return false, nil
}

func (s *certificateHTTPAppStore) Create(context.Context, appdomain.CreateApplicationParams) (appdomain.Application, error) {
	return s.app, nil
}

func (s *certificateHTTPAppStore) Get(context.Context, string) (appdomain.Application, error) {
	if s.app.ID != "" {
		return s.app, nil
	}
	return appdomain.Application{}, storage.ErrNoRows
}

func (s *certificateHTTPAppStore) GetByName(context.Context, string) (appdomain.Application, error) {
	return s.Get(context.Background(), s.app.ID)
}

func (s *certificateHTTPAppStore) List(context.Context, appdomain.ListApplicationsParams) ([]appdomain.Application, error) {
	return []appdomain.Application{s.app}, nil
}

func (s *certificateHTTPAppStore) Count(context.Context, appdomain.ListApplicationsParams) (int64, error) {
	return 1, nil
}

func (s *certificateHTTPAppStore) ListVisible(context.Context, string, appdomain.ListApplicationsParams) ([]appdomain.Application, error) {
	return []appdomain.Application{s.app}, nil
}

func (s *certificateHTTPAppStore) CountVisible(context.Context, string, appdomain.ListApplicationsParams) (int64, error) {
	return 1, nil
}

func (s *certificateHTTPAppStore) ListAccessibleApplicationIDs(context.Context, string) ([]string, error) {
	return []string{s.app.ID}, nil
}

func (s *certificateHTTPAppStore) Update(context.Context, string, appdomain.UpdateApplicationParams) (appdomain.Application, error) {
	return s.app, nil
}

func (s *certificateHTTPAppStore) CreateToken(context.Context, appdomain.CreateTokenParams) (appdomain.ApplicationToken, error) {
	return appdomain.ApplicationToken{}, errors.New("not implemented")
}

func (s *certificateHTTPAppStore) LookupTokenByHash(context.Context, string) (appdomain.TokenIdentity, error) {
	if s.tokenIdentity.Token.ID == "" {
		return appdomain.TokenIdentity{}, storage.ErrNoRows
	}
	return s.tokenIdentity, nil
}

func (s *certificateHTTPAppStore) MarkTokenUsed(_ context.Context, id string) error {
	s.markedTokenID = id
	return nil
}

func (s *certificateHTTPAppStore) RotateToken(context.Context, appdomain.RotateTokenParams) (appdomain.ApplicationToken, error) {
	return appdomain.ApplicationToken{}, errors.New("not implemented")
}

func (s *certificateHTTPAppStore) ListTokens(context.Context, string, appdomain.ListTokensParams) ([]appdomain.ApplicationToken, error) {
	return nil, errors.New("not implemented")
}

func (s *certificateHTTPAppStore) CountTokens(context.Context, string, appdomain.ListTokensParams) (int64, error) {
	return 0, errors.New("not implemented")
}

func (s *certificateHTTPAppStore) RevokeToken(context.Context, string, string) (bool, error) {
	return false, errors.New("not implemented")
}

func (s *certificateHTTPAppStore) AddDomainScope(context.Context, appdomain.AddDomainScopeParams) (appdomain.DomainScope, error) {
	return appdomain.DomainScope{}, errors.New("not implemented")
}

func (s *certificateHTTPAppStore) ListDomainScopes(context.Context, string, storage.ListOptions) ([]appdomain.DomainScope, error) {
	return s.scopes, nil
}

func (s *certificateHTTPAppStore) CountDomainScopes(context.Context, string, storage.ListOptions) (int64, error) {
	return int64(len(s.scopes)), nil
}

func (s *certificateHTTPAppStore) DeleteDomainScope(context.Context, string, string) (bool, error) {
	return false, errors.New("not implemented")
}

func (s *certificateHTTPAppStore) UpsertGrant(context.Context, appdomain.UpsertGrantParams) (appdomain.UserGrant, error) {
	return appdomain.UserGrant{}, errors.New("not implemented")
}

func (s *certificateHTTPAppStore) ListGrants(context.Context, string, storage.ListOptions) ([]appdomain.UserGrant, error) {
	return nil, errors.New("not implemented")
}

func (s *certificateHTTPAppStore) CountGrants(context.Context, string, storage.ListOptions) (int64, error) {
	return 0, errors.New("not implemented")
}

func (s *certificateHTTPAppStore) GetGrant(context.Context, string, string) (appdomain.UserGrant, error) {
	return appdomain.UserGrant{Role: appdomain.GrantRoleManager}, nil
}

func (s *certificateHTTPAppStore) DeleteGrant(context.Context, string, string) (bool, error) {
	return false, errors.New("not implemented")
}

func (s *certificateHTTPAppStore) DeleteApplication(context.Context, string) (appdomain.DeleteApplicationResult, error) {
	return appdomain.DeleteApplicationResult{}, errors.New("not implemented")
}

func (s *certificateHTTPAppStore) CountAttentionCertificates(context.Context, []string) (map[string]int64, error) {
	return map[string]int64{}, nil
}

type certificateHTTPIssuerStore struct {
	issuer issuerdomain.Issuer
}

func (s *certificateHTTPIssuerStore) Get(context.Context, string) (issuerdomain.Issuer, error) {
	return s.issuer, nil
}

func (s *certificateHTTPIssuerStore) GetByName(context.Context, string) (issuerdomain.Issuer, error) {
	return s.issuer, nil
}

func (s *certificateHTTPIssuerStore) GetActiveDefault(context.Context) (issuerdomain.Issuer, error) {
	return s.issuer, nil
}

type certificateHTTPAuditStore struct {
	events []auditdomain.AppendEventParams
}

func (s *certificateHTTPAuditStore) Append(_ context.Context, params auditdomain.AppendEventParams) (auditdomain.Event, error) {
	s.events = append(s.events, params)
	return auditdomain.Event{ID: "92345678-1234-4234-9234-123456789abc"}, nil
}
