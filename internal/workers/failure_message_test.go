package workers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/torob/certhub/internal/certificates"
	"github.com/torob/certhub/internal/storage"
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
