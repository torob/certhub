package workers

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/torob/certhub/internal/certificates"
	security "github.com/torob/certhub/internal/crypto"
	dnsdomain "github.com/torob/certhub/internal/dnsproviders"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/vaultpki"
	xacme "golang.org/x/crypto/acme"
)

func TestSanitizedFailureIsOneLineOfValidUTF8(t *testing.T) {
	joined := errors.Join(
		issuanceFailure{code: "acme_revocation_failed", err: errors.New("first\tfailure")},
		issuanceFailure{code: "acme_revocation_failed", err: errors.New("second failure\r\nwith a CRLF")},
	)
	code, message := sanitizedFailure(joined)
	if code != "acme_revocation_failed" {
		t.Fatalf("code = %q", code)
	}
	if err := storage.ValidateHumanString(message, "failure_message", 1, 2048); err != nil {
		t.Fatalf("message %q: %v", message, err)
	}
	if message != "first failure; second failure; with a CRLF" {
		t.Fatalf("message = %q", message)
	}

	// A long message is cut at a character boundary, not inside a character.
	_, long := sanitizedFailure(errors.New(strings.Repeat("é", 1500)))
	if len(long) > 2048 || !utf8.ValidString(long) {
		t.Fatalf("long message: %d bytes, valid UTF-8 = %v", len(long), utf8.ValidString(long))
	}
	// Only blank lines: the code is the message.
	if _, blank := sanitizedFailure(issuanceFailure{code: "x_failed", err: errors.New("\n\n")}); blank != "x_failed" {
		t.Fatalf("blank message = %q", blank)
	}
}

func revokedVersionWithCert(t *testing.T, id string, number int) certificates.CertificateVersion {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(int64(100 + number)), Subject: pkix.Name{CommonName: "api.cf.example.com"},
		DNSNames: []string{"api.cf.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	pending := certificates.IssuerRevocationPending
	return certificates.CertificateVersion{ID: id, Version: number, Status: certificates.VersionStatusRevoked, CertPEM: &certPEM, IssuerRevocationStatus: &pending}
}

// Before the fix, two failed ACME revocations in one job made a two-line
// failure message. The repository refused it, so the job stayed running
// until its lease ended, and then failed the same way again.
func TestACMERevocationRetryWithTwoFailuresIsRetried(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	configureSuccessfulIssuance(t, &fixture)
	fixture.store.claimJob.Reason = certificates.JobReasonRevocationRetry
	fixture.store.listVersions = []certificates.CertificateVersion{
		revokedVersionWithCert(t, "82345678-1234-4234-9234-123456789ab1", 1),
		revokedVersionWithCert(t, "82345678-1234-4234-9234-123456789ab2", 2),
	}
	fixture.order.revokeErr = fmt.Errorf("acme: urn:ietf:params:acme:error:serverInternal: try again")

	job, processed, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
	if !processed || err == nil {
		t.Fatalf("processed=%v err=%v", processed, err)
	}
	if job.Status != certificates.JobStatusPending {
		t.Fatalf("job status = %q, want pending for a retry (fail job calls %#v)", job.Status, fixture.store.failJobCalls)
	}
	call := fixture.store.failJobCalls[0]
	if call.FailureCode != "acme_revocation_failed" || !call.Retryable || strings.Count(*call.FailureMessage, "try again") != 2 {
		t.Fatalf("failure = %s retryable=%v message=%q", call.FailureCode, call.Retryable, deref(call.FailureMessage))
	}
}

func TestDNSCleanupWithTwoFailuresIsRetried(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	fixture.store.claimJob = certificates.IssuanceJob{
		ID:            "62345678-1234-4234-9234-123456789abc",
		CertificateID: fixture.job.CertificateID,
		Reason:        certificates.JobReasonDNSCleanup,
		Status:        certificates.JobStatusRunning,
		Attempt:       1,
	}
	fixture.store.cert = certificates.Certificate{ID: fixture.job.CertificateID, Status: certificates.StatusReady}
	fixture.store.version = certificates.CertificateVersion{ID: fixture.version.ID, CertificateID: fixture.job.CertificateID, Status: certificates.VersionStatusValid}
	for i, name := range []string{"api", "www"} {
		recordID := fmt.Sprintf("record-cleanup-%d", i)
		encrypted, err := fixture.service.KeySet.SealDatabaseValue([]byte("txt-"+name), dnsChallengeTXTValueAAD(recordID))
		if err != nil {
			t.Fatal(err)
		}
		fixture.store.records = append(fixture.store.records, certificates.DNSChallengeRecord{
			ID:                      recordID,
			IssuanceJobID:           fixture.job.ID,
			CertificateID:           fixture.job.CertificateID,
			CertificateVersionID:    fixture.version.ID,
			DNSProviderID:           "provider-cloudflare",
			DNSProviderZoneID:       "zone-cloudflare",
			AuthorizationIdentifier: name + ".cf.example.com",
			RecordName:              "_acme-challenge." + name + ".cf.example.com",
			TXTValueEncrypted:       encrypted,
			Status:                  certificates.DNSChallengeStatusCleanupPending,
		})
	}
	fixture.service.Cloudflare = fakeCloudflareOperator{recorder: fixture.recorder, cleanupErr: fmt.Errorf("provider cleanup failed")}

	job, processed, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
	if !processed || err == nil {
		t.Fatalf("processed=%v err=%v", processed, err)
	}
	if job.Status != certificates.JobStatusPending {
		t.Fatalf("cleanup job status = %q, want pending for a retry (fail job calls %#v)", job.Status, fixture.store.failJobCalls)
	}
	if call := fixture.store.failJobCalls[0]; call.FailureCode != "dns_challenge_cleanup_failed" || strings.ContainsAny(deref(call.FailureMessage), "\n\r") {
		t.Fatalf("failure = %s message=%q", call.FailureCode, deref(call.FailureMessage))
	}
	// Each record gets one cleanup attempt in one run, also after it failed.
	attempts := 0
	for _, event := range fixture.recorder.events {
		if strings.HasPrefix(event, "cleanup:") {
			attempts++
		}
	}
	if attempts != 2 {
		t.Fatalf("cleanup attempts = %d, want 2 (events %v)", attempts, fixture.recorder.events)
	}
}

// networkErrors are errors of the Go network packages for internal systems,
// with the text that a stored failure message has instead.
func networkErrors() map[string]error {
	server := &net.TCPAddr{IP: net.IPv4(10, 20, 30, 40), Port: 8443}
	lookup := func(reason string) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: reason, Name: "vault.internal.example", Server: "10.20.30.53:53"}}
	}
	refused := &net.OpError{Op: "dial", Net: "tcp", Addr: server, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	return map[string]error{
		"connection refused":  refused,
		"connection closed":   &net.OpError{Op: "read", Net: "tcp", Source: server, Addr: server, Err: os.NewSyscallError("read", syscall.ECONNRESET)},
		"network unreachable": &net.OpError{Op: "dial", Net: "tcp", Addr: server, Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)},
		"DNS name not found":  lookup("no such host"),
		"DNS lookup failed":   lookup("server misbehaving"),
		"timeout":             &net.OpError{Op: "dial", Net: "tcp", Addr: server, Err: os.ErrDeadlineExceeded},
		"TLS verification failed": &tls.CertificateVerificationError{Err: x509.HostnameError{
			Certificate: &x509.Certificate{DNSNames: []string{"other.internal.example"}}, Host: "vault.internal.example",
		}},
		"TLS handshake failed":    &net.OpError{Op: "remote error", Net: "tcp", Addr: server, Err: errors.New("tls: handshake failure")},
		"proxy connection failed": &net.OpError{Op: "proxyconnect", Net: "tcp", Err: refused},
		"connection failed":       &net.OpError{Op: "write", Net: "tcp", Source: server, Addr: server, Err: errors.New("strange state of vault.internal.example")},
	}
}

type failingVaultTransport struct{ err error }

func (t failingVaultTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, t.err }

// vaultNetworkError is the error of the real Vault client, which keeps only the
// text of its cause.
func vaultNetworkError(t *testing.T, cause error) error {
	t.Helper()
	client := vaultpki.NewClient(&http.Client{Transport: failingVaultTransport{cause}})
	_, err := client.Login(context.Background(), "https://vault.internal.example:8443", "approle", vaultpki.Credentials{RoleID: "role", SecretID: "secret"})
	if err == nil {
		t.Fatal("login succeeded")
	}
	return err
}

// eventTimestamp can hold digits that look like a port, for example ":53".
var eventTimestamp = regexp.MustCompile(`\d{4}-\d\d-\d\dT[0-9:.]+Z`)

func assertNoInternalAddress(t *testing.T, text string) {
	t.Helper()
	text = eventTimestamp.ReplaceAllString(text, "")
	for _, part := range []string{"internal.example", "10.20.30", "8443", ":53"} {
		if strings.Contains(text, part) {
			t.Fatalf("text %q names the internal address %q", text, part)
		}
	}
}

func TestPublicErrorTextHidesNetworkDetails(t *testing.T) {
	for want, cause := range networkErrors() {
		t.Run(want, func(t *testing.T) {
			if raw := cause.Error(); !strings.Contains(raw, "10.20.30") && !strings.Contains(raw, "internal.example") {
				t.Fatalf("the test error %q has no internal address", raw)
			}
			for text, err := range map[string]error{
				want:                          cause,
				"vault login failed: " + want: vaultNetworkError(t, cause),
				"proxy CONNECT: " + want:      fmt.Errorf("proxy CONNECT: %w", cause),
				want + "; a b c":              fmt.Errorf("udp lookup failed: %w; tcp fallback failed: %w", cause, errors.New("a b c")),
				"order failed: " + want:       issuanceFailure{code: "x_failed", err: fmt.Errorf("order failed: %w", &url.Error{Op: "Post", URL: "https://vault.internal.example:8443/order", Err: cause})},
				"first; then: " + want:        errors.Join(errors.New("first"), fmt.Errorf("then: %w", cause)),
			} {
				_, message := sanitizedFailure(err)
				if message != text {
					t.Errorf("message = %q, want %q (error %q)", message, text, err)
				}
				assertNoInternalAddress(t, message)
				// The API filters the stored text again. It must not change this
				// message, and it must also filter the full text of the error.
				if public := security.PublicFailureText(message); public != message {
					t.Errorf("the API changes %q to %q", message, public)
				}
				assertNoInternalAddress(t, security.PublicFailureText(singleLineMessage(err.Error(), maxFailureMessageBytes)))
			}
		})
	}
}

// The storage package keeps only the text of a connection error.
func TestPublicErrorTextHidesDatabaseAddress(t *testing.T) {
	for raw, want := range map[string]string{
		"failed to connect to `user=certhub database=certhub`: 10.20.30.40:8443 (db.internal.example): dial error: dial tcp 10.20.30.40:8443: connect: connection refused": "connection refused",
		"failed to connect to `user=certhub database=certhub`: hostname resolving error: lookup db.internal.example on 10.20.30.53:53: no such host":                       "DNS name not found",
		"read tcp 10.20.30.1:41000->10.20.30.40:8443: read: connection reset by peer":                                                                                      "connection closed",
	} {
		_, message := sanitizedFailure(issuanceFailure{code: "certificate_not_found", err: fmt.Errorf("get certificate: %w", errors.New(raw))})
		if message != "get certificate: "+want {
			t.Errorf("message = %q, want the reason %q", message, want)
		}
	}
}

func TestPublicErrorTextKeepsUpstreamAnswers(t *testing.T) {
	for want, err := range map[string]error{
		"400 urn:ietf:params:acme:error:dns: DNS problem: query timed out looking up TXT for _acme-challenge.api.example.com": &xacme.Error{
			StatusCode: 400, ProblemType: "urn:ietf:params:acme:error:dns", Detail: "DNS problem: query timed out looking up TXT for _acme-challenge.api.example.com",
		},
		"vault sign failed: status 400: common name api.example.com not allowed by this role": &vaultpki.Error{Op: vaultpki.OpSign, StatusCode: 400, Messages: []string{"common name api.example.com not allowed by this role"}},
		"doh server returned HTTP 503":                              errors.New("doh server returned HTTP 503"),
		"dns challenge TXT record did not propagate before timeout": errors.New("dns challenge TXT record did not propagate before timeout"),
	} {
		if _, message := sanitizedFailure(fmt.Errorf("call failed: %w", err)); message != "call failed: "+want {
			t.Errorf("message = %q, want the answer %q", message, want)
		}
	}
	// The Vault client writes this text itself.
	client := vaultpki.NewClient(&http.Client{Transport: vaultRoundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})})
	_, err := client.Login(context.Background(), "https://vault.internal.example:8443", "approle", vaultpki.Credentials{RoleID: "role", SecretID: "secret"})
	if _, message := sanitizedFailure(err); message != "vault login failed: response has no client token" {
		t.Errorf("message = %q", message)
	}
}

// Vault sends the text of a storage error in its 500 answer.
func TestVaultServerErrorKeepsOnlyStatus(t *testing.T) {
	for status, want := range map[int]string{
		http.StatusInternalServerError: "vault login failed: status 500",
		http.StatusServiceUnavailable:  "vault login failed: status 503",
		http.StatusBadRequest:          "vault login failed: status 400: storage 10.20.30.40 has no leader",
	} {
		fixture := newIssuanceWorkerFixture(t)
		configureVaultIssuance(t, &fixture, "app.example.com")
		fixture.service.Vault = vaultpki.NewClient(&http.Client{Transport: vaultRoundTrip(func(*http.Request) (*http.Response, error) {
			body := io.NopCloser(strings.NewReader(`{"errors":["storage 10.20.30.40 has no leader"]}`))
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: body}, nil
		})})
		_, _, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
		if message := deref(fixture.store.failJobCalls[0].FailureMessage); message != want {
			t.Errorf("message = %q, want %q", message, want)
		}
		// The worker log prints this error.
		if err == nil || !strings.Contains(err.Error(), "storage 10.20.30.40 has no leader") {
			t.Errorf("status %d: the error lost the answer: %v", status, err)
		}
	}
}

type vaultRoundTrip func(*http.Request) (*http.Response, error)

func (f vaultRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// Each failure of a joined error has its own secret values.
func TestSanitizedFailureAppliesEveryRedaction(t *testing.T) {
	_, message := sanitizedFailure(errors.Join(
		issuanceFailure{code: "dns_challenge_cleanup_failed", err: errors.New("record value-one"), redactions: []string{"value-one"}},
		issuanceFailure{code: "dns_challenge_cleanup_failed", err: errors.New("record value-two"), redactions: []string{"value-two"}},
	))
	if message != "record [redacted]; record [redacted]" {
		t.Fatalf("message = %q", message)
	}
}

type workerLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *workerLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *workerLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestVaultNetworkErrorIsPublicInStoreAndFullInLog(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	configureVaultIssuance(t, &fixture, "app.example.com")
	fixture.vault.loginErr = vaultNetworkError(t, networkErrors()["connection refused"])
	log := &workerLogBuffer{}
	runner, err := StartCertificateIssuanceWorkers(context.Background(), CertificateIssuanceConfig{
		Service: fixture.service, Concurrency: 1, PollInterval: time.Hour, LogWriter: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return log.String() != "" })
	stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := runner.Stop(stopCtx); err != nil {
		t.Fatal(err)
	}

	call := fixture.store.failJobCalls[0]
	if call.FailureCode != "vault_login_failed" || deref(call.FailureMessage) != "vault login failed: connection refused" {
		t.Fatalf("failure = %s: %q", call.FailureCode, deref(call.FailureMessage))
	}
	for _, event := range fixture.store.events {
		assertNoInternalAddress(t, deref(event.Message)+string(event.Metadata))
	}
	if !strings.Contains(log.String(), "dial tcp 10.20.30.40:8443: connect: connection refused") {
		t.Fatalf("the log lost the full error: %s", log.String())
	}
}

func TestVaultRevocationNetworkErrorIsPublic(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	configureVaultRevocation(t, &fixture, 2)
	fixture.vault.revokeErr = vaultNetworkError(t, networkErrors()["DNS name not found"])
	_, _, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
	// The worker log prints this error.
	if err == nil || strings.Count(err.Error(), "lookup vault.internal.example on 10.20.30.53:53") != 2 {
		t.Fatalf("the error lost the network details: %v", err)
	}
	for _, mark := range fixture.store.revocationFailed {
		if deref(mark.FailureMessage) != "vault login failed: DNS name not found" {
			t.Fatalf("revocation message = %q", deref(mark.FailureMessage))
		}
	}
	if message := deref(fixture.store.failJobCalls[0].FailureMessage); message != "version 1: vault login failed: DNS name not found; version 2: vault login failed: DNS name not found" {
		t.Fatalf("job message = %q", message)
	}
}

type failingTXTChecker struct{ err error }

func (c failingTXTChecker) TXTVisible(context.Context, string, string) (bool, error) {
	return false, c.err
}

func (c failingTXTChecker) Metadata() map[string]any {
	return map[string]any{
		"dns_propagation_resolver_type":            "dot",
		"dns_propagation_resolver_proxy":           "corp_proxy",
		"dns_propagation_resolver_endpoint":        "10.20.30.53:853",
		"dns_propagation_resolver_tls_server_name": "dns.internal.example",
	}
}

func TestPropagationLookupErrorInEventIsPublicAndShort(t *testing.T) {
	for name, tt := range map[string]struct {
		err  error
		want string
	}{
		"network error": {err: networkErrors()["timeout"], want: "timeout"},
		// The server or the proxy chooses this text.
		"long text": {err: fmt.Errorf("proxy CONNECT: malformed HTTP response %q", strings.Repeat("x", 3<<20)), want: "proxy CONNECT: malformed HTTP response"},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newIssuanceWorkerFixture(t)
			configureSuccessfulIssuance(t, &fixture)
			fixture.service.PropagationTimeout = 20 * time.Millisecond
			fixture.service.PropagationResolvers = map[dnsdomain.ProviderType]TXTVisibilityChecker{dnsdomain.ProviderTypeCloudflare: failingTXTChecker{tt.err}}
			_, _, _ = fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")

			// The search for secret values is slow, so it must not get all.
			if size := len(publicErrorText(tt.err)); size > 4*maxLoggedErrorBytes {
				t.Fatalf("the public text has %d bytes", size)
			}
			call := fixture.store.failJobCalls[0]
			if call.FailureCode != "dns_propagation_timeout" || !strings.HasPrefix(deref(call.FailureMessage), "dns challenge TXT record did not propagate before timeout: last lookup error: "+tt.want) {
				t.Fatalf("failure = %s: %.200q", call.FailureCode, deref(call.FailureMessage))
			}
			for _, eventType := range []string{"dns_challenge_propagation_failed", "certificate_issuance_failed"} {
				metadata := recordedEventMetadata(t, fixture.store.events, eventType)
				lookupError, _ := metadata["last_lookup_error"].(string)
				if !strings.HasPrefix(lookupError, tt.want) || len(lookupError) > maxFailureMessageBytes {
					t.Fatalf("%s: last_lookup_error has %d bytes: %.200q", eventType, len(lookupError), lookupError)
				}
				if metadata["dns_propagation_resolver_type"] != "dot" || metadata["dns_propagation_resolver_proxy"] != "corp_proxy" {
					t.Fatalf("%s: resolver metadata = %#v", eventType, metadata)
				}
			}
			for _, event := range fixture.store.events {
				assertNoInternalAddress(t, string(event.Metadata))
			}
		})
	}
}

func TestEventMetadataLimitsUpstreamText(t *testing.T) {
	var metadata map[string]any
	raw := eventMetadataJSON(certificates.IssuanceJob{Reason: certificates.JobReasonRenewal, Attempt: 2}, map[string]any{
		"status": strings.Repeat("é", 1<<20),
		"url":    "https://acme.test/\x00order\n/1",
		"count":  3,
	})
	if err := json.Unmarshal(raw, &metadata); err != nil {
		t.Fatal(err)
	}
	if status := metadata["status"].(string); len(status) > maxFailureMessageBytes || !utf8.ValidString(status) || status == "" {
		t.Fatalf("status has %d bytes", len(status))
	}
	// PostgreSQL refuses a NUL character in a JSON text.
	if metadata["url"] != "https://acme.test/ order; /1" || metadata["count"] != float64(3) || metadata["job_reason"] != "renewal" || metadata["job_attempt"] != float64(2) {
		t.Fatalf("metadata = %.300s", raw)
	}
}

func TestWorkerLogsLongErrorOnOneShortLine(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	configureSuccessfulIssuance(t, &fixture)
	fixture.order.waitOrderErr = errors.New("first line\nsecond line " + strings.Repeat("x", 1<<20))
	log := &workerLogBuffer{}
	runner, err := StartCertificateIssuanceWorkers(context.Background(), CertificateIssuanceConfig{
		Service: fixture.service, Concurrency: 1, PollInterval: time.Hour, LogWriter: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	stopRunnerOnCleanup(t, runner.Stop)
	waitFor(t, 5*time.Second, func() bool { return log.String() != "" })
	if text := log.String(); strings.Count(text, "\n") != 1 || !strings.Contains(text, "first line; second line") || len(text) > maxLoggedErrorBytes+200 {
		t.Fatalf("log has %d bytes: %.200q", len(text), text)
	}
}
