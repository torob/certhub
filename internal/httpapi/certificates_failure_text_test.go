package httpapi

import (
	"encoding/json"
	"strings"
	"testing"

	certdomain "github.com/torob/certhub/internal/certificates"
)

// A stored text can have the address of an internal system. Viewers and
// Application tokens must not get it from any certificate answer.
func TestCertificateAnswersHideAddressesInStoredFailureTexts(t *testing.T) {
	code := "vault_login_failed"
	message := func(kind string) *string {
		text := kind + " failed: dial tcp 10.20.30.40:8200: connect: connection refused"
		return &text
	}
	version := certdomain.CertificateVersion{FailureCode: &code, FailureMessage: message("version"), IssuerRevocationFailureMessage: message("revocation")}
	cert := certdomain.Certificate{Status: certdomain.StatusFailed, FailureCode: &code, FailureMessage: message("certificate"), LatestVersion: &version}
	event := certdomain.Event{Message: message("event"), Metadata: json.RawMessage(`{"failure_message":"metadata failed: dial tcp 10.20.30.40:8200: connect: connection refused","last_lookup_error":"dial tcp 10.20.30.53:853: i/o timeout","dns_propagation_resolver_endpoint":"10.20.30.53:853","dns_propagation_resolver_tls_server_name":"dns.internal","dns_propagation_resolver_type":"dot","job_attempt":12345678901234567}`)}
	for name, tt := range map[string]struct {
		answer any
		want   []string
	}{
		"certificate":         {answer: serializeCertificate(cert), want: []string{"certificate failed: connection refused", "version failed: connection refused", "revocation failed: connection refused"}},
		"certificate state":   {answer: certificateStateDetails(certdomain.StateError{Err: certdomain.ErrCertificateIssuanceFailed, Certificate: cert}), want: []string{"certificate failed: connection refused"}},
		"version state":       {answer: certificateStateDetails(certdomain.StateError{Err: certdomain.ErrCertificateIssuanceFailed, Certificate: cert, Version: &version}), want: []string{"version failed: connection refused"}},
		"renewal overlap":     {answer: renewalOverlapDetails(certdomain.RenewalOverlapError{ValidVersions: []certdomain.CertificateVersion{version}}), want: []string{"revocation failed: connection refused"}},
		"certificate event":   {answer: serializeCertificateEvent(event), want: []string{"event failed: connection refused", "metadata failed: connection refused", `"last_lookup_error":"timeout"`, `"dns_propagation_resolver_type":"dot"`, `"job_attempt":12345678901234567`}},
		"event without extra": {answer: serializeCertificateEvent(certdomain.Event{}), want: []string{`"metadata":{}`}},
	} {
		raw, err := json.Marshal(tt.answer)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range tt.want {
			if !strings.Contains(string(raw), want) {
				t.Errorf("%s: %s does not have %q", name, raw, want)
			}
		}
		for _, address := range []string{"10.20.30", "dns.internal", "resolver_endpoint"} {
			if strings.Contains(string(raw), address) {
				t.Errorf("%s: %s names the internal address %q", name, raw, address)
			}
		}
	}
	if *cert.FailureMessage != *message("certificate") {
		t.Error("the answer changed the stored certificate")
	}
}

func TestCertificateEventKeepsNewMetadataUnchanged(t *testing.T) {
	metadata := json.RawMessage(`{"status": "ready", "acme_order_url":"https://acme.example.com/order/1?a=<b>", "failure_message":"vault login failed: connection refused", "next_run_at":null, "job_attempt": 2}`)
	message := "vault sign failed: status 400: common name api.example.com not allowed by this role"
	event := serializeCertificateEvent(certdomain.Event{Message: &message, Metadata: metadata})
	if string(event.Metadata) != string(metadata) || *event.Message != message {
		t.Fatalf("event = %s, message = %q", event.Metadata, *event.Message)
	}
}
