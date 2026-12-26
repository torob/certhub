package workers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/certificates"
	"github.com/torob/certhub/internal/storage"
)

const (
	renewalAppAllowed        = "allowed"
	renewalAppWithoutScope   = "without-scope"
	renewalAppWithoutIssuer  = "without-issuer"
	renewalAppRotatesKeysNow = "rotates-keys"
)

// renewalFixture is a renewal store and an application store in one. The
// candidates are in expiry order. The application ID tells what the scan must
// do with a candidate.
type renewalFixture struct {
	mu         sync.Mutex
	candidates []certificates.RenewalCandidate
	queued     []string
	read       int
	jobErr     error
}

func (f *renewalFixture) add(applicationID string, count int) {
	start := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	for range count {
		notAfter := start.Add(time.Duration(len(f.candidates)) * time.Minute)
		f.candidates = append(f.candidates, certificates.RenewalCandidate{
			CertificateID:  fmt.Sprintf("%s-%05d", applicationID, len(f.candidates)),
			ApplicationID:  applicationID,
			IssuerID:       "issuer",
			NormalizedSANs: []string{"api.example.com"},
			ActiveVersion:  certificates.CertificateVersion{NotAfter: &notAfter},
		})
	}
}

func (f *renewalFixture) ListRenewalCandidatesAfter(_ context.Context, after certificates.RenewalCursor, limit int, skipApplications []string) ([]certificates.RenewalCandidate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	queued := map[string]bool{}
	for _, id := range f.queued {
		queued[id] = true
	}
	var page []certificates.RenewalCandidate
	for _, candidate := range f.candidates {
		if !queued[candidate.CertificateID] && !slices.Contains(skipApplications, candidate.ApplicationID) && candidate.ActiveVersion.NotAfter.After(after.NotAfter) && len(page) < limit {
			page = append(page, candidate)
		}
	}
	f.read += len(page)
	return page, nil
}

func (f *renewalFixture) CreateIssuingVersion(_ context.Context, params certificates.CreateIssuingVersionParams) (certificates.CertificateVersion, error) {
	reason := params.Reason
	if strings.HasPrefix(params.CertificateID, renewalAppRotatesKeysNow) {
		reason = certificates.IssuanceReasonKeyRotation
	}
	return certificates.CertificateVersion{ID: "version", CertificateID: params.CertificateID, Reason: reason}, nil
}

func (f *renewalFixture) EnsureIssuanceJob(_ context.Context, params certificates.EnsureIssuanceJobParams) (certificates.IssuanceJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.jobErr != nil {
		return certificates.IssuanceJob{}, f.jobErr
	}
	f.queued = append(f.queued, params.CertificateID)
	return certificates.IssuanceJob{}, nil
}

func (f *renewalFixture) ListDomainScopes(_ context.Context, applicationID string, _ storage.ListOptions) ([]appdomain.DomainScope, error) {
	if applicationID == renewalAppWithoutScope {
		return nil, nil
	}
	return []appdomain.DomainScope{{Value: "*.example.com", Kind: appdomain.DomainScopeKindWildcard}}, nil
}

func (f *renewalFixture) ApplicationIssuerAllowed(_ context.Context, applicationID, _ string) (bool, error) {
	return applicationID != renewalAppWithoutIssuer, nil
}

func TestSkippedCertificatesDoNotTakeThePlacesOfOtherRenewals(t *testing.T) {
	f := &renewalFixture{}
	f.add(renewalAppWithoutScope, 400)
	f.add(renewalAppWithoutIssuer, 300)
	f.add(renewalAppRotatesKeysNow, 200)
	f.add(renewalAppAllowed, maxRenewalsPerApplication+30)
	scan, err := enqueueDueCertificateRenewals(context.Background(), f, f, certificates.RenewalCursor{})
	if err != nil {
		t.Fatal(err)
	}
	if scan.queued != maxRenewalsPerApplication || scan.uncoveredDomains != 400 || scan.issuerNotAllowed != 300 || scan.otherIssuance != 200 || len(scan.full) != 1 {
		t.Fatalf("scan = %+v", scan)
	}
	if scan.next != (certificates.RenewalCursor{}) {
		t.Fatalf("a scan that read all candidates must not skip the certificates that expire first: %+v", scan.next)
	}
	if f.queued[0] != "allowed-00900" || f.queued[maxRenewalsPerApplication-1] != "allowed-00999" {
		t.Fatalf("renewals are not in expiry order: first %s, last %s", f.queued[0], f.queued[maxRenewalsPerApplication-1])
	}
	if scan, err = enqueueDueCertificateRenewals(context.Background(), f, f, scan.next); err != nil || scan.queued != 30 {
		t.Fatalf("second scan = %+v, %v, want the other 30 renewals", scan, err)
	}
}

// All certificates of the large application are due, valid, and expire first.
func TestRenewalsOfALargeApplicationDoNotDelayTheOthers(t *testing.T) {
	f := &renewalFixture{}
	f.add("large", 2*maxRenewalScanCandidates)
	f.add(renewalAppAllowed, 3)
	scan, err := enqueueDueCertificateRenewals(context.Background(), f, f, certificates.RenewalCursor{})
	if err != nil {
		t.Fatal(err)
	}
	started := map[string]int{}
	for _, id := range f.queued {
		started[id[:strings.LastIndex(id, "-")]]++
	}
	if started["large"] != maxRenewalsPerApplication || started[renewalAppAllowed] != 3 || !slices.Equal(scan.full, []string{"large"}) {
		t.Fatalf("started renewals = %v, scan = %+v", started, scan)
	}
	if scan.next != (certificates.RenewalCursor{}) {
		t.Fatalf("the next scan does not start with the certificates that expire first: %+v", scan.next)
	}
}

func TestRenewalScanIsBoundedAndTheNextOneGoesOn(t *testing.T) {
	f := &renewalFixture{}
	f.add(renewalAppWithoutScope, maxRenewalScanCandidates+10)
	f.add(renewalAppAllowed, 5)
	scan, err := enqueueDueCertificateRenewals(context.Background(), f, f, certificates.RenewalCursor{})
	if err != nil {
		t.Fatal(err)
	}
	if f.read != maxRenewalScanCandidates || scan.queued != 0 || scan.uncoveredDomains != maxRenewalScanCandidates {
		t.Fatalf("first scan read %d candidates: %+v", f.read, scan)
	}
	if want := f.candidates[maxRenewalScanCandidates-1].Cursor(); scan.next != want {
		t.Fatalf("next cursor = %+v, want %+v", scan.next, want)
	}
	if scan, err = enqueueDueCertificateRenewals(context.Background(), f, f, scan.next); err != nil || scan.queued != 5 || scan.uncoveredDomains != 10 {
		t.Fatalf("second scan = %+v, %v, want the 5 renewals behind the skipped certificates", scan, err)
	}
	if scan.next != (certificates.RenewalCursor{}) {
		t.Fatalf("the scan after the last candidate must start again: %+v", scan.next)
	}
}

func TestRenewalScanStopsAfterTooManyErrors(t *testing.T) {
	f := &renewalFixture{jobErr: errors.New("database is read-only")}
	f.add(renewalAppAllowed, 3*maxRenewalScanErrors)
	scan, err := enqueueDueCertificateRenewals(context.Background(), f, f, certificates.RenewalCursor{})
	if !errors.Is(err, f.jobErr) || scan.failed != maxRenewalScanErrors || scan.queued != 0 {
		t.Fatalf("scan = %+v, err = %v", scan, err)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRenewalWorkerLogsSkippedCertificates(t *testing.T) {
	f := &renewalFixture{}
	f.add(renewalAppWithoutScope, 2)
	f.add(renewalAppWithoutIssuer, 1)
	f.add(renewalAppAllowed, 1)
	log := &lockedBuffer{}
	runner, err := StartCertificateRenewalWorker(context.Background(), CertificateRenewalConfig{Store: f, Applications: f, PollInterval: time.Hour, LogWriter: log})
	if err != nil {
		t.Fatal(err)
	}
	stopRunnerOnCleanup(t, runner.Stop)
	waitFor(t, 5*time.Second, func() bool { return strings.Contains(log.String(), "\n") })
	if want := "queued=1 domain_not_authorized=2 issuer_not_authorized=1 other_issuance_in_progress=0 applications_at_limit=0"; !strings.Contains(log.String(), want) {
		t.Fatalf("log = %q, want %q", log.String(), want)
	}
}
