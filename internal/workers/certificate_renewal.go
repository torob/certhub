package workers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/certificates"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/storage"
)

const (
	// maxRenewalsPerApplication is the number of renewals that one scan starts
	// for one application. With one number for all of them, an application with
	// many certificates would delay the renewals of the others.
	maxRenewalsPerApplication = 100
	// maxRenewalScanErrors ends a scan that meets the same problem again and
	// again, for example a database that is read-only.
	maxRenewalScanErrors = 100
	renewalScanPageSize  = 500
	// maxRenewalScanCandidates bounds the work of one scan. The next scan goes
	// on behind the last candidate.
	maxRenewalScanCandidates = 5000
)

type CertificateRenewalStore interface {
	ListRenewalCandidatesAfter(ctx context.Context, after certificates.RenewalCursor, limit int, skipApplications []string) ([]certificates.RenewalCandidate, error)
	CreateIssuingVersion(context.Context, certificates.CreateIssuingVersionParams) (certificates.CertificateVersion, error)
	EnsureIssuanceJob(context.Context, certificates.EnsureIssuanceJobParams) (certificates.IssuanceJob, error)
}

type CertificateRenewalApplicationStore interface {
	ListDomainScopes(context.Context, string, storage.ListOptions) ([]appdomain.DomainScope, error)
	ApplicationIssuerAllowed(context.Context, string, string) (bool, error)
}

type CertificateRenewalConfig struct {
	Store        CertificateRenewalStore
	Applications CertificateRenewalApplicationStore
	PollInterval time.Duration
	LogWriter    io.Writer
	WorkerPrefix string
	// InstanceID identifies the server process in the worker ID. When it is
	// empty, a new random instance ID is generated.
	InstanceID string
}

type CertificateRenewalRunner struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func StartCertificateRenewalWorker(ctx context.Context, cfg CertificateRenewalConfig) (*CertificateRenewalRunner, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("certificate renewal store is required")
	}
	if cfg.Applications == nil {
		return nil, fmt.Errorf("certificate renewal application store is required")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Minute
	}
	if cfg.LogWriter == nil {
		cfg.LogWriter = io.Discard
	}
	if cfg.WorkerPrefix == "" {
		cfg.WorkerPrefix = "cert-renewal"
	}
	ids, err := workerIDs(cfg.WorkerPrefix, cfg.InstanceID, 1)
	if err != nil {
		return nil, fmt.Errorf("certificate renewal worker IDs: %w", err)
	}
	workerCtx, cancel := context.WithCancel(ctx)
	runner := &CertificateRenewalRunner{cancel: cancel, done: make(chan struct{})}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		runCertificateRenewalWorker(workerCtx, cfg.Store, cfg.Applications, cfg.PollInterval, cfg.LogWriter, ids[0])
	}()
	go func() {
		wg.Wait()
		close(runner.done)
	}()
	return runner, nil
}

func (r *CertificateRenewalRunner) Stop(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.cancel()
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func runCertificateRenewalWorker(ctx context.Context, store CertificateRenewalStore, apps CertificateRenewalApplicationStore, pollInterval time.Duration, logWriter io.Writer, workerID string) {
	var after certificates.RenewalCursor
	for {
		scan, err := enqueueDueCertificateRenewals(ctx, store, apps, after)
		if err != nil && ctx.Err() == nil {
			fmt.Fprintf(logWriter, "certificate renewal worker failed worker_id=%s error=%s\n", workerID, security.RedactString(err.Error()))
		}
		if scan.uncoveredDomains+scan.issuerNotAllowed+scan.otherIssuance+len(scan.full) > 0 {
			fmt.Fprintf(logWriter, "certificate renewal worker skipped due certificates worker_id=%s queued=%d domain_not_authorized=%d issuer_not_authorized=%d other_issuance_in_progress=%d applications_at_limit=%d\n", workerID, scan.queued, scan.uncoveredDomains, scan.issuerNotAllowed, scan.otherIssuance, len(scan.full))
		}
		after = scan.next
		select {
		case <-ctx.Done():
			return
		case <-time.After(pollInterval):
		}
	}
}

// renewalScan counts what one scan did with the due certificates.
type renewalScan struct {
	queued           int
	failed           int
	uncoveredDomains int
	issuerNotAllowed int
	otherIssuance    int
	// started counts the renewals that the scan started for each application.
	started map[string]int
	// full has the applications that reached maxRenewalsPerApplication.
	full []string
	// next is the cursor for the next scan. It is the zero value unless the
	// scan stopped at maxRenewalScanCandidates.
	next certificates.RenewalCursor
}

// enqueueDueCertificateRenewals starts the renewals of each application that
// expire first. It reads further candidates for those that it skips. A skipped
// certificate stays a candidate until it expires, so many of them would
// otherwise take every place of each scan and stop the renewals of all other
// applications.
func enqueueDueCertificateRenewals(ctx context.Context, store CertificateRenewalStore, apps CertificateRenewalApplicationStore, after certificates.RenewalCursor) (renewalScan, error) {
	scan := renewalScan{started: map[string]int{}}
	var joined error
	for seen := 0; seen < maxRenewalScanCandidates; {
		candidates, err := store.ListRenewalCandidatesAfter(ctx, after, renewalScanPageSize, scan.full)
		if err != nil {
			return scan, errors.Join(joined, err)
		}
		for _, candidate := range candidates {
			if err := scan.enqueue(ctx, store, apps, candidate); err != nil {
				scan.failed++
				joined = errors.Join(joined, err)
			}
			if scan.failed >= maxRenewalScanErrors {
				return scan, joined
			}
			after = candidate.Cursor()
		}
		if len(candidates) < renewalScanPageSize {
			return scan, joined
		}
		seen += len(candidates)
	}
	scan.next = after
	return scan, joined
}

func (s *renewalScan) enqueue(ctx context.Context, store CertificateRenewalStore, apps CertificateRenewalApplicationStore, candidate certificates.RenewalCandidate) error {
	if s.started[candidate.ApplicationID] >= maxRenewalsPerApplication {
		return nil
	}
	covered, err := renewalDomainsCovered(ctx, apps, candidate)
	if err != nil {
		return err
	}
	if !covered {
		s.uncoveredDomains++
		return nil
	}
	// An application renews only with an issuer on its allowlist.
	allowed, err := apps.ApplicationIssuerAllowed(ctx, candidate.ApplicationID, candidate.IssuerID)
	if err != nil {
		return err
	}
	if !allowed {
		s.issuerNotAllowed++
		return nil
	}
	version, err := store.CreateIssuingVersion(ctx, certificates.CreateIssuingVersionParams{
		CertificateID: candidate.CertificateID,
		Reason:        certificates.IssuanceReasonRenewal,
	})
	if err != nil {
		return err
	}
	if version.Reason != certificates.IssuanceReasonRenewal {
		s.otherIssuance++
		return nil
	}
	if _, err := store.EnsureIssuanceJob(ctx, certificates.EnsureIssuanceJobParams{
		CertificateID:        candidate.CertificateID,
		CertificateVersionID: &version.ID,
		Reason:               certificates.JobReasonRenewal,
		NextRunAt:            time.Now().UTC(),
	}); err != nil {
		return err
	}
	s.queued++
	if s.started[candidate.ApplicationID]++; s.started[candidate.ApplicationID] == maxRenewalsPerApplication {
		s.full = append(s.full, candidate.ApplicationID)
	}
	return nil
}

func renewalDomainsCovered(ctx context.Context, apps CertificateRenewalApplicationStore, candidate certificates.RenewalCandidate) (bool, error) {
	scopes, err := apps.ListDomainScopes(ctx, candidate.ApplicationID, storage.ListOptions{Limit: storage.MaxListLimit})
	if err != nil {
		return false, err
	}
	coverage, err := appdomain.ScopesCoverIdentifiers(scopes, candidate.NormalizedSANs)
	if err != nil {
		return false, err
	}
	return len(coverage.UncoveredIdentifiers) == 0, nil
}

var _ CertificateRenewalStore = certificates.Repository{}
var _ CertificateRenewalApplicationStore = appdomain.Repository{}
