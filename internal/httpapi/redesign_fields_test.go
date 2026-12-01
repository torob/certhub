package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
	auditdomain "github.com/torob/certhub/internal/audit"
	dnsdomain "github.com/torob/certhub/internal/dnsproviders"
	issuerdomain "github.com/torob/certhub/internal/issuers"
)

func marshalString(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestSerializedResourcesHaveTheNewCounts(t *testing.T) {
	now := time.Now()
	app := marshalString(t, serializeApplication(appdomain.ApplicationWithRole{
		Application: appdomain.Application{ID: "22345678-1234-4234-9234-123456789abc", Name: "api_app", UserGrantCount: 3, IssuerCount: 2, AttentionCertificateCount: 1, CreatedAt: now, UpdatedAt: now},
		CurrentRole: "admin",
	}))
	for _, required := range []string{`"user_grant_count":3`, `"issuer_count":2`, `"attention_certificate_count":1`} {
		if !strings.Contains(app, required) {
			t.Fatalf("application JSON is missing %s: %s", required, app)
		}
	}
	issuer := marshalString(t, serializeIssuer(issuerdomain.Issuer{ID: "32345678-1234-4234-9234-123456789abc", Name: "letsencrypt", CertificateCount: 7}))
	if !strings.Contains(issuer, `"certificate_count":7`) {
		t.Fatalf("issuer JSON = %s", issuer)
	}
	provider := marshalString(t, serializeDNSProvider(dnsdomain.Provider{ID: "42345678-1234-4234-9234-123456789abc", Name: "cloudflare_main", ZoneCount: 5}))
	if !strings.Contains(provider, `"zone_count":5`) {
		t.Fatalf("dns provider JSON = %s", provider)
	}
}

func TestSerializedAuditEventHasLabels(t *testing.T) {
	label := "api.example.com"
	event := marshalString(t, serializeAuditEvent(auditdomain.Event{ID: "52345678-1234-4234-9234-123456789abc", IdentityType: auditdomain.IdentityTypeSystem, TargetLabel: &label, CreatedAt: time.Now()}))
	for _, required := range []string{`"identity_label":null`, `"target_label":"api.example.com"`} {
		if !strings.Contains(event, required) {
			t.Fatalf("audit event JSON is missing %s: %s", required, event)
		}
	}
}

func TestParseAuditEventsParamsRepeatedActions(t *testing.T) {
	params, err := parseAuditEventsParams(httptest.NewRequest(http.MethodGet, "/v1/audit-events?action=private_key_read&action=certificate_revoked", nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(params.Actions) != 2 || params.Actions[0] != "private_key_read" || params.Actions[1] != "certificate_revoked" {
		t.Fatalf("actions = %#v", params.Actions)
	}
	if _, err := parseAuditEventsParams(httptest.NewRequest(http.MethodGet, "/v1/audit-events?action=", nil)); err == nil {
		t.Fatal("an empty action was accepted")
	}
}

func TestSerializedAuditEventHasTheApplicationToken(t *testing.T) {
	tokenID := "62345678-1234-4234-9234-123456789abc"
	tokenName := "k8s-operator"
	appID := "72345678-1234-4234-9234-123456789abc"
	withToken := marshalString(t, serializeAuditEvent(auditdomain.Event{ID: "52345678-1234-4234-9234-123456789abc", IdentityType: auditdomain.IdentityTypeApplication, IdentityID: &appID, ApplicationTokenID: &tokenID, ApplicationTokenName: &tokenName, CreatedAt: time.Now()}))
	for _, required := range []string{`"application_token_id":"` + tokenID + `"`, `"application_token_name":"k8s-operator"`} {
		if !strings.Contains(withToken, required) {
			t.Fatalf("audit event JSON is missing %s: %s", required, withToken)
		}
	}
	// The fields are always present; they are null without a token.
	system := marshalString(t, serializeAuditEvent(auditdomain.Event{ID: "52345678-1234-4234-9234-123456789abc", IdentityType: auditdomain.IdentityTypeSystem, CreatedAt: time.Now()}))
	for _, required := range []string{`"application_token_id":null`, `"application_token_name":null`} {
		if !strings.Contains(system, required) {
			t.Fatalf("audit event JSON is missing %s: %s", required, system)
		}
	}
}

func TestParseAuditEventsParamsApplicationToken(t *testing.T) {
	params, err := parseAuditEventsParams(httptest.NewRequest(http.MethodGet, "/v1/audit-events?application_token_id=62345678-1234-4234-9234-123456789abc", nil))
	if err != nil {
		t.Fatal(err)
	}
	if params.ApplicationTokenID == nil || *params.ApplicationTokenID != "62345678-1234-4234-9234-123456789abc" {
		t.Fatalf("application_token_id = %v", params.ApplicationTokenID)
	}
}
