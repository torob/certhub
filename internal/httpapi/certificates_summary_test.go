package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	certdomain "github.com/torob/certhub/internal/certificates"
)

func TestParseCertificateListParamsNewFilters(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/v1/certificates?status=pending&status=issuing&search=API.example&needs_attention=true&sort=expires_asc", nil)
	params, err := parseCertificateListParams(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(params.Statuses) != 2 || params.Statuses[0] != certdomain.StatusPending || params.Statuses[1] != certdomain.StatusIssuing {
		t.Fatalf("statuses = %#v", params.Statuses)
	}
	if params.Search != "API.example" || params.Sort != certdomain.ListSortExpiresAsc || params.NeedsAttention == nil || !*params.NeedsAttention {
		t.Fatalf("params = %#v", params)
	}

	req = httptest.NewRequest(http.MethodGet, "/v1/certificates?status=ready", nil)
	params, err = parseCertificateListParams(req)
	if err != nil || len(params.Statuses) != 1 || params.Statuses[0] != certdomain.StatusReady {
		t.Fatalf("one status: params=%#v err=%v", params, err)
	}

	for _, raw := range []string{"/v1/certificates?needs_attention=maybe", "/v1/certificates?status="} {
		if _, err := parseCertificateListParams(httptest.NewRequest(http.MethodGet, raw, nil)); err == nil {
			t.Fatalf("%s was accepted", raw)
		}
	}
}

func TestListCertificatesRejectsInvalidNewFiltersWith400(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	handler, userToken := newCertificateHTTPUserHandler(t, fixture, &certificateHTTPAuditStore{})
	for _, raw := range []string{
		"/v1/certificates?sort=name_asc",
		"/v1/certificates?status=almost_ready",
		"/v1/certificates?search=" + strings.Repeat("a", 256),
		"/v1/certificates?status=ready&status=ready&status=ready&status=ready&status=ready&status=ready&status=ready&status=ready&status=ready&status=ready&status=ready",
	} {
		req := httptest.NewRequest(http.MethodGet, raw, nil)
		req.Header.Set("Authorization", "Bearer "+userToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"invalid_request"`) {
			t.Fatalf("%s: status=%d body=%s", raw, rec.Code, rec.Body.String())
		}
	}
}

func TestListCertificatesPassesNewFiltersToTheStore(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	handler, userToken := newCertificateHTTPUserHandler(t, fixture, &certificateHTTPAuditStore{})
	req := httptest.NewRequest(http.MethodGet, "/v1/certificates?status=failed&status=expired&search=api&needs_attention=false&sort=expires_desc", nil)
	req.Header.Set("Authorization", "Bearer "+userToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	for name, params := range map[string]certdomain.ListCertificatesParams{"list": fixture.certStore.listParams, "count": fixture.certStore.countParams} {
		if len(params.Statuses) != 2 || params.Search != "api" || params.NeedsAttention == nil || *params.NeedsAttention || params.Sort != certdomain.ListSortExpiresDesc {
			t.Fatalf("%s params = %#v", name, params)
		}
	}
}

func TestCertificateSummaryEndpoint(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	startsAt := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	weeks := make([]certdomain.SummaryWeek, certdomain.SummaryExpiryWeeks)
	for i := range weeks {
		weeks[i] = certdomain.SummaryWeek{StartsAt: startsAt.Add(time.Duration(i) * 7 * 24 * time.Hour), Count: int64(i % 2)}
	}
	fixture.certStore.summary = certdomain.Summary{
		Total:                5,
		ByStatus:             map[certdomain.Status]int64{certdomain.StatusReady: 4, certdomain.StatusFailed: 1, certdomain.StatusPending: 0},
		Disabled:             1,
		ExpiringWithin7Days:  1,
		ExpiringWithin30Days: 2,
		NeedsAttention:       1,
		ExpiryWeeks:          weeks,
	}
	handler, userToken := newCertificateHTTPUserHandler(t, fixture, &certificateHTTPAuditStore{})
	req := httptest.NewRequest(http.MethodGet, "/v1/certificates/summary", nil)
	req.Header.Set("Authorization", "Bearer "+userToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control = %q", rec.Header().Get("Cache-Control"))
	}
	if fixture.certStore.summaryParams == nil {
		t.Fatal("the summary route did not reach the summary store; it was handled as a certificate ID")
	}
	var body struct {
		Total               int64            `json:"total"`
		ByStatus            map[string]int64 `json:"by_status"`
		Disabled            int64            `json:"disabled"`
		ExpiringWithin7Days int64            `json:"expiring_within_7d"`
		ExpiringWithin30    int64            `json:"expiring_within_30d"`
		NeedsAttention      int64            `json:"needs_attention"`
		ExpiryWeeks         []struct {
			StartsAt time.Time `json:"starts_at"`
			Count    int64     `json:"count"`
		} `json:"expiry_weeks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Total != 5 || body.ByStatus["ready"] != 4 || body.ByStatus["failed"] != 1 || body.Disabled != 1 || body.ExpiringWithin7Days != 1 || body.ExpiringWithin30 != 2 || body.NeedsAttention != 1 {
		t.Fatalf("summary body = %s", rec.Body.String())
	}
	if len(body.ExpiryWeeks) != certdomain.SummaryExpiryWeeks || !body.ExpiryWeeks[1].StartsAt.Equal(startsAt.Add(7*24*time.Hour)) || body.ExpiryWeeks[1].Count != 1 {
		t.Fatalf("expiry weeks = %#v", body.ExpiryWeeks)
	}

	req = httptest.NewRequest(http.MethodGet, "/v1/certificates/summary", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("summary without a token: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSerializeCertificateAlwaysHasAttentionAndRenewalFields(t *testing.T) {
	fixture := newCertificateHTTPFixture(t)
	cert := fixture.cert
	cert.AttentionReasons = nil
	cert.RenewalNotBefore = nil
	raw, err := json.Marshal(serializeCertificate(cert))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{`"attention_reasons":[]`, `"renewal_not_before":null`} {
		if !strings.Contains(string(raw), required) {
			t.Fatalf("certificate JSON is missing %s: %s", required, raw)
		}
	}
	renewal := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	cert.AttentionReasons = []string{"renewal_failed", "issuer_disabled"}
	cert.RenewalNotBefore = &renewal
	raw, _ = json.Marshal(serializeCertificate(cert))
	for _, required := range []string{`"attention_reasons":["renewal_failed","issuer_disabled"]`, `"renewal_not_before":"2026-12-20T00:00:00Z"`} {
		if !strings.Contains(string(raw), required) {
			t.Fatalf("certificate JSON is missing %s: %s", required, raw)
		}
	}
}
