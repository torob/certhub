package workers

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	acmedomain "github.com/torob/certhub/internal/acme"
	appdomain "github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/certificates"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/dnspropagation"
	dnsdomain "github.com/torob/certhub/internal/dnsproviders"
	issuerdomain "github.com/torob/certhub/internal/issuers"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/vaultpki"
)

const (
	defaultIssuanceLeaseDuration = 20 * time.Minute
	// issuanceAttemptLeases limits the work of one job attempt to this number
	// of lease durations. One lease covers an order timeout and a propagation
	// timeout, and an attempt can wait up to three order timeouts for the CA.
	issuanceAttemptLeases = 3
	// dnsOperationTimeout limits one record change at a DNS provider, with all
	// its requests and retries.
	dnsOperationTimeout = 5 * time.Minute
	// acmeClockSkew is how far the clock of a CA can be ahead. Certhub serves
	// a version only after its not_before, so an early leaf does no harm.
	acmeClockSkew                = 5 * time.Minute
	maxChainRSAKeyBits           = 8192
	defaultDNSChallengeTTL       = 120
	defaultIssuanceMaxAttempts   = 5
	defaultIssuanceRetryBackoff  = 30 * time.Second
	versionOverlapFailureMessage = "too many active valid certificate versions; revoke or wait for an older valid version before retrying renewal or key rotation"
)

type CertificateIssuanceStore interface {
	ClaimNextIssuanceJob(context.Context, certificates.ClaimIssuanceJobParams) (certificates.IssuanceJob, error)
	RenewIssuanceJobLease(context.Context, certificates.RenewIssuanceJobLeaseParams) (certificates.IssuanceJob, error)
	Get(context.Context, string) (certificates.Certificate, error)
	GetVersion(context.Context, string) (certificates.CertificateVersion, error)
	ListVersions(context.Context, certificates.ListVersionsParams) ([]certificates.CertificateVersion, error)
	CreateIssuingVersion(context.Context, certificates.CreateIssuingVersionParams) (certificates.CertificateVersion, error)
	AttachIssuingVersionToJob(context.Context, certificates.AttachIssuingVersionToJobParams) (certificates.IssuanceJob, error)
	PrepareIssuingVersion(context.Context, certificates.PrepareIssuingVersionParams) (certificates.CertificateVersion, error)
	UpdateCertificateIssuanceStatus(context.Context, certificates.UpdateCertificateIssuanceStatusParams) (certificates.Certificate, error)
	StoreMaterial(context.Context, certificates.StoreMaterialParams) (certificates.CertificateVersion, error)
	EnsureIssuanceJob(context.Context, certificates.EnsureIssuanceJobParams) (certificates.IssuanceJob, error)
	SucceedIssuanceJob(context.Context, certificates.SucceedIssuanceJobParams) (certificates.IssuanceJob, error)
	FailIssuanceJob(context.Context, certificates.FailIssuanceJobParams) (certificates.IssuanceJob, error)
	RecordDNSChallenge(context.Context, certificates.RecordDNSChallengeParams) (certificates.DNSChallengeRecord, error)
	MarkDNSChallengePresented(context.Context, certificates.MarkDNSChallengePresentedParams) (certificates.DNSChallengeRecord, error)
	MarkDNSChallengeCleanup(context.Context, certificates.MarkDNSChallengeCleanupParams) (certificates.DNSChallengeRecord, error)
	ListDNSChallenges(context.Context, certificates.ListDNSChallengesParams) ([]certificates.DNSChallengeRecord, error)
	MarkIssuerRevocationSucceeded(context.Context, certificates.MarkIssuerRevocationParams) (certificates.CertificateVersion, error)
	MarkIssuerRevocationFailed(context.Context, certificates.MarkIssuerRevocationParams) (certificates.CertificateVersion, error)
	RecordEvent(context.Context, certificates.RecordEventParams) (certificates.Event, error)
}

type IssuanceIssuerStore interface {
	Get(context.Context, string) (issuerdomain.Issuer, error)
	GetActiveACMEAccount(context.Context, string) (issuerdomain.ACMEAccount, error)
	GetVaultAuthEncrypted(context.Context, string) (string, error)
}

// IssuanceApplicationStore reads the current permissions of an Application.
type IssuanceApplicationStore interface {
	Get(context.Context, string) (appdomain.Application, error)
	ListDomainScopes(context.Context, string, storage.ListOptions) ([]appdomain.DomainScope, error)
	ApplicationIssuerAllowed(context.Context, string, string) (bool, error)
}

// VaultPKI is the Vault PKI client of vault issuers. vaultpki.Client
// implements it.
type VaultPKI interface {
	Login(ctx context.Context, address, authMount string, creds vaultpki.Credentials) (vaultpki.Token, error)
	Sign(ctx context.Context, req vaultpki.SignRequest) (vaultpki.SignResult, error)
	Revoke(ctx context.Context, address string, token vaultpki.Token, mount, serial string) error
	RevokeSelf(ctx context.Context, address string, token vaultpki.Token) error
}

type IssuanceDNSStore interface {
	FindZoneForDNSName(context.Context, string) (dnsdomain.ZoneMatch, error)
	Get(context.Context, string) (dnsdomain.Provider, error)
	GetCredentialsEncrypted(context.Context, string) (string, error)
	ListZones(context.Context, string, storage.ListOptions) ([]dnsdomain.Zone, error)
}

type CertificateIssuanceService struct {
	Certificates         CertificateIssuanceStore
	Applications         IssuanceApplicationStore
	Issuers              IssuanceIssuerStore
	DNSProviders         IssuanceDNSStore
	OrderManager         acmedomain.OrderManager
	Vault                VaultPKI
	Cloudflare           dnsdomain.CloudflareChallengeOperator
	ArvanCloud           dnsdomain.ArvanCloudChallengeOperator
	KeySet               *security.KeySet
	LeaseDuration        time.Duration
	OrderTimeout         time.Duration
	PropagationTimeout   time.Duration
	PropagationPoll      time.Duration
	DNSChallengeTTL      int
	TXTVisible           func(context.Context, string, string) (bool, error)
	PropagationResolvers map[dnsdomain.ProviderType]TXTVisibilityChecker
	MaxAttempts          int
	RetryBackoff         time.Duration
}

type TXTVisibilityChecker interface {
	TXTVisible(context.Context, string, string) (bool, error)
	Metadata() map[string]any
}

type CertificateIssuanceConfig struct {
	Service      *CertificateIssuanceService
	Concurrency  int
	PollInterval time.Duration
	LogWriter    io.Writer
	WorkerPrefix string
	// InstanceID identifies the server process in every worker ID. When it is
	// empty, a new random instance ID is generated.
	InstanceID string
}

type CertificateIssuanceRunner struct {
	cancel context.CancelFunc
	done   chan struct{}
}

type issuanceFailure struct {
	code       string
	err        error
	redactions []string
	metadata   map[string]any
}

func (e issuanceFailure) Error() string { return e.err.Error() }
func (e issuanceFailure) Unwrap() error { return e.err }

type issuanceLeaseHeartbeat struct {
	cancelHeartbeat context.CancelFunc
	cancelWork      context.CancelFunc
	done            chan struct{}

	mu  sync.Mutex
	err error
}

func StartCertificateIssuanceWorkers(ctx context.Context, cfg CertificateIssuanceConfig) (*CertificateIssuanceRunner, error) {
	if cfg.Service == nil {
		return nil, fmt.Errorf("certificate issuance service is required")
	}
	if cfg.Concurrency <= 0 {
		return nil, fmt.Errorf("certificate issuance worker concurrency must be positive")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.LogWriter == nil {
		cfg.LogWriter = io.Discard
	}
	if cfg.WorkerPrefix == "" {
		cfg.WorkerPrefix = "cert-issuer"
	}
	ids, err := workerIDs(cfg.WorkerPrefix, cfg.InstanceID, cfg.Concurrency)
	if err != nil {
		return nil, fmt.Errorf("certificate issuance worker IDs: %w", err)
	}
	workerCtx, cancel := context.WithCancel(ctx)
	runner := &CertificateIssuanceRunner{cancel: cancel, done: make(chan struct{})}
	var wg sync.WaitGroup
	wg.Add(cfg.Concurrency)
	for _, workerID := range ids {
		go func() {
			defer wg.Done()
			runCertificateIssuanceWorker(workerCtx, cfg.Service, cfg.PollInterval, cfg.LogWriter, workerID)
		}()
	}
	go func() {
		wg.Wait()
		close(runner.done)
	}()
	return runner, nil
}

func (r *CertificateIssuanceRunner) Stop(ctx context.Context) error {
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

func (s *CertificateIssuanceService) CompleteNextIssuanceJob(ctx context.Context, workerID string) (certificates.IssuanceJob, bool, error) {
	if err := s.ready(); err != nil {
		return certificates.IssuanceJob{}, false, err
	}
	lease := s.leaseDuration()
	job, err := s.Certificates.ClaimNextIssuanceJob(ctx, certificates.ClaimIssuanceJobParams{
		WorkerID:    workerID,
		LockedUntil: time.Now().UTC().Add(lease),
	})
	if err != nil {
		if errors.Is(err, storage.ErrNoRows) {
			return certificates.IssuanceJob{}, false, nil
		}
		return certificates.IssuanceJob{}, false, err
	}
	delay := &upstreamDelay{}
	leaseCtx, heartbeat := s.startIssuanceLeaseHeartbeat(context.WithValue(ctx, upstreamDelayKey{}, delay), job.ID, workerID, lease)
	workCtx, cancelWork := context.WithTimeout(leaseCtx, issuanceAttemptLeases*lease)
	defer cancelWork()
	_ = s.recordEvent(workCtx, job, "certificate_issuance_started", certificates.EventResultSuccess, nil)
	if err := s.completeClaimedJob(workCtx, workerID, job); err != nil {
		if leaseErr := heartbeat.Err(); leaseErr != nil {
			_ = heartbeat.Stop()
			return job, true, leaseErr
		}
		if errors.Is(workCtx.Err(), context.DeadlineExceeded) {
			err = issuanceFailure{code: "issuance_timeout", err: fmt.Errorf("the job attempt did not finish within %s: %w", issuanceAttemptLeases*lease, err)}
		}
		// The cleanup has its own time: workCtx can be over already.
		cleanupCtx, cancelCleanup := context.WithTimeout(leaseCtx, lease)
		_ = s.cleanupRecordedChallenges(cleanupCtx, job)
		cancelCleanup()
		if leaseErr := heartbeat.Stop(); leaseErr != nil {
			return job, true, leaseErr
		}
		code, message := sanitizedFailure(err)
		failureMetadata := issuanceFailureMetadata(err)
		retryable := retryableIssuanceFailure(code)
		failed, failErr := s.Certificates.FailIssuanceJob(ctx, certificates.FailIssuanceJobParams{
			JobID:          job.ID,
			WorkerID:       workerID,
			FailureCode:    code,
			FailureMessage: &message,
			Retryable:      retryable,
			MaxAttempts:    s.maxAttempts(),
			RetryAfter:     max(s.retryBackoff(job.Attempt), delay.remaining()),
		})
		eventMetadata := map[string]any{
			"failure_code":             code,
			"failure_message":          message,
			"retryable":                retryable,
			"job_status_after_failure": string(failed.Status),
			"next_run_at":              failed.NextRunAt,
		}
		for key, value := range failureMetadata {
			eventMetadata[key] = value
		}
		_ = s.recordEventWithMessage(ctx, job, "certificate_issuance_failed", certificates.EventResultFailure, message, eventMetadata)
		if failErr != nil {
			return failed, true, failErr
		}
		return failed, true, err
	}
	if leaseErr := heartbeat.Stop(); leaseErr != nil {
		return job, true, leaseErr
	}
	succeeded, err := s.Certificates.SucceedIssuanceJob(ctx, certificates.SucceedIssuanceJobParams{JobID: job.ID, WorkerID: workerID})
	if err != nil {
		return succeeded, true, err
	}
	_ = s.recordEvent(ctx, job, "certificate_issuance_succeeded", certificates.EventResultSuccess, nil)
	if shouldEnqueueDNSCleanup(job.Reason) {
		s.markJobChallengesCleanupPending(ctx, job)
		if _, err := s.Certificates.EnsureIssuanceJob(ctx, certificates.EnsureIssuanceJobParams{
			CertificateID: job.CertificateID,
			Reason:        certificates.JobReasonDNSCleanup,
			NextRunAt:     time.Now().UTC(),
		}); err != nil {
			_ = s.recordEvent(ctx, job, "certificate_dns_cleanup_enqueue_failed", certificates.EventResultFailure, map[string]any{
				"failure_code": "dns_cleanup_enqueue_failed",
			})
		} else if job.CertificateVersionID != nil {
			_ = s.recordVersionEvent(ctx, job, *job.CertificateVersionID, "certificate_dns_cleanup_queued", certificates.EventResultSuccess, nil)
		}
	}
	return succeeded, true, nil
}

func (s *CertificateIssuanceService) leaseDuration() time.Duration {
	if s.LeaseDuration > 0 {
		return s.LeaseDuration
	}
	return defaultIssuanceLeaseDuration
}

// startIssuanceLeaseHeartbeat extends the job lease until Stop. The returned
// context ends when the lease is lost. Both also end after the time for one
// attempt and its cleanup, so work that hangs cannot keep the job.
func (s *CertificateIssuanceService) startIssuanceLeaseHeartbeat(ctx context.Context, jobID, workerID string, lease time.Duration) (context.Context, *issuanceLeaseHeartbeat) {
	workCtx, cancelWork := context.WithTimeout(ctx, (issuanceAttemptLeases+1)*lease)
	heartbeatCtx, cancelHeartbeat := context.WithCancel(workCtx)
	heartbeat := &issuanceLeaseHeartbeat{cancelHeartbeat: cancelHeartbeat, cancelWork: cancelWork, done: make(chan struct{})}
	interval := lease / 3
	if interval <= 0 {
		interval = time.Nanosecond
	}
	go func() {
		defer close(heartbeat.done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-heartbeatCtx.Done():
				return
			case <-ticker.C:
				_, err := s.Certificates.RenewIssuanceJobLease(heartbeatCtx, certificates.RenewIssuanceJobLeaseParams{
					JobID:       jobID,
					WorkerID:    workerID,
					LockedUntil: time.Now().UTC().Add(lease),
				})
				if err == nil {
					continue
				}
				if heartbeatCtx.Err() != nil {
					return
				}
				heartbeat.setError(fmt.Errorf("certificate issuance lease heartbeat failed: %w", err))
				cancelWork()
				return
			}
		}
	}()
	return workCtx, heartbeat
}

func (h *issuanceLeaseHeartbeat) setError(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.err = err
}

func (h *issuanceLeaseHeartbeat) Err() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.err
}

func (h *issuanceLeaseHeartbeat) Stop() error {
	if h == nil {
		return nil
	}
	h.cancelHeartbeat()
	h.cancelWork()
	<-h.done
	return h.Err()
}

func shouldEnqueueDNSCleanup(reason certificates.JobReason) bool {
	switch reason {
	case certificates.JobReasonInitialIssue, certificates.JobReasonRenewal, certificates.JobReasonKeyRotation, certificates.JobReasonReissue:
		return true
	default:
		return false
	}
}

func runCertificateIssuanceWorker(ctx context.Context, service *CertificateIssuanceService, pollInterval time.Duration, logWriter io.Writer, workerID string) {
	for {
		processed, err := completeOneCertificateIssuanceJob(ctx, service, workerID)
		if err != nil {
			// The stored failure message leaves out network details, so this
			// line has the full text.
			fmt.Fprintf(logWriter, "certificate issuance worker failed worker_id=%s error=%s\n", workerID, singleLineMessage(security.RedactString(cutErrorText(err.Error())), maxLoggedErrorBytes))
		}
		if processed && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pollInterval):
		}
	}
}

func completeOneCertificateIssuanceJob(ctx context.Context, service *CertificateIssuanceService, workerID string) (bool, error) {
	_, processed, err := service.CompleteNextIssuanceJob(ctx, workerID)
	if err != nil {
		if ctx.Err() != nil {
			return false, nil
		}
		return processed, err
	}
	return processed, nil
}

func (s *CertificateIssuanceService) ready() error {
	switch {
	case s == nil, s.Certificates == nil, s.Applications == nil, s.Issuers == nil, s.DNSProviders == nil, s.OrderManager == nil, s.KeySet == nil:
		return fmt.Errorf("certificate issuance service dependencies are required")
	case s.Vault == nil:
		return fmt.Errorf("vault pki client is required")
	case s.Cloudflare == nil:
		return fmt.Errorf("cloudflare challenge operator is required")
	case s.ArvanCloud == nil:
		return fmt.Errorf("arvancloud challenge operator is required")
	default:
		return nil
	}
}

func (s *CertificateIssuanceService) completeClaimedJob(ctx context.Context, workerID string, job certificates.IssuanceJob) error {
	if job.Reason == certificates.JobReasonDNSCleanup {
		return s.cleanupFinishedJobChallenges(ctx, job.CertificateID)
	}
	if job.Reason == certificates.JobReasonRevocationRetry {
		return s.completeRevocationRetry(ctx, job)
	}
	cert, err := s.Certificates.Get(ctx, job.CertificateID)
	if err != nil {
		return issuanceFailure{code: "certificate_not_found", err: err}
	}
	version, job, err := s.ensureJobVersion(ctx, workerID, job)
	if err != nil {
		return err
	}
	_ = s.recordVersionEvent(ctx, job, version.ID, "certificate_version_loaded", certificates.EventResultSuccess, map[string]any{
		"version": version.Version,
		"status":  string(version.Status),
		"reason":  string(version.Reason),
	})
	if version.Status == certificates.VersionStatusValid {
		return nil
	}
	if version.Status != certificates.VersionStatusIssuing {
		return issuanceFailure{code: "certificate_version_not_issuing", err: fmt.Errorf("certificate version status is %s", version.Status)}
	}
	// Check the overlap limit before any ACME order work. Otherwise the CA
	// issues a certificate that the material store must then discard.
	if err := s.checkActiveValidVersionLimit(ctx, version, "issuance_precheck"); err != nil {
		return err
	}
	issuer, err := s.Issuers.Get(ctx, cert.IssuerID)
	if err != nil {
		return issuanceFailure{code: "issuer_not_configured", err: err}
	}
	// A job can be queued before an admin disables the issuer. Disabled
	// issuers cannot issue, also when their ACME account is still active.
	if issuer.Status != issuerdomain.StatusActive {
		return issuanceFailure{code: "issuer_not_configured", err: fmt.Errorf("certificate issuer status is %s; only an active issuer can issue", issuer.Status)}
	}
	if err := s.checkApplicationPermission(ctx, job, cert); err != nil {
		return err
	}
	if issuer.Type == issuerdomain.TypeVault {
		return s.completeVaultIssuance(ctx, workerID, job, cert, version, issuer)
	}
	account, err := s.Issuers.GetActiveACMEAccount(ctx, issuer.ID)
	if err != nil {
		return issuanceFailure{code: "issuer_account_not_configured", err: err}
	}
	accountKeyPEM, err := s.KeySet.OpenDatabaseValue(account.PrivateKeyPEMEncrypted, acmeAccountPrivateKeyAAD(account.ID))
	if err != nil {
		return issuanceFailure{code: "issuer_account_unavailable", err: err}
	}
	signer, privateKeyPEM, keyFingerprint, err := s.versionPrivateKey(version, cert.KeyType)
	if err != nil {
		return err
	}
	_ = s.recordVersionEvent(ctx, job, version.ID, "certificate_private_key_ready", certificates.EventResultSuccess, map[string]any{
		"key_type": cert.KeyType,
	})
	orderParams := acmedomain.OrderClientParams{
		DirectoryURL:         issuer.DirectoryURL,
		AccountURL:           account.AccountURL,
		AccountPrivateKeyPEM: accountKeyPEM,
	}
	order, err := s.orderForVersion(ctx, orderParams, version, signer.Public(), cert.NormalizedSANs)
	if err != nil {
		return err
	}
	_ = s.recordVersionEvent(ctx, job, version.ID, "acme_order_loaded", certificates.EventResultSuccess, map[string]any{
		"authorization_count": len(order.AuthorizationURLs),
		"status":              order.Status,
	})
	encryptedKey := deref(version.PrivateKeyPEMEncrypted)
	if encryptedKey == "" {
		encryptedKey, err = s.KeySet.SealDatabaseValue([]byte(privateKeyPEM), certificatePrivateKeyAAD(version.ID))
		if err != nil {
			return issuanceFailure{code: "private_key_encrypt_failed", err: err}
		}
	}
	version, err = s.Certificates.PrepareIssuingVersion(ctx, certificates.PrepareIssuingVersionParams{
		CertificateVersionID:   version.ID,
		PrivateKeyPEMEncrypted: encryptedKey,
		KeyFingerprintSHA256:   keyFingerprint,
		ACMEOrderURL:           order.URL,
	})
	if err != nil {
		return issuanceFailure{code: "certificate_version_prepare_failed", err: err}
	}
	_ = s.recordVersionEvent(ctx, job, version.ID, "certificate_version_prepared", certificates.EventResultSuccess, map[string]any{
		"acme_order_url": order.URL,
	})
	_, _ = s.Certificates.UpdateCertificateIssuanceStatus(ctx, certificates.UpdateCertificateIssuanceStatusParams{CertificateID: cert.ID, Status: certificates.StatusValidatingDNS})
	if err := s.presentAndValidate(ctx, orderParams, job, version, order, cert.NormalizedSANs); err != nil {
		return err
	}
	order, err = s.waitForOrderReady(ctx, orderParams, order)
	if err != nil {
		return err
	}
	_ = s.recordVersionEvent(ctx, job, version.ID, "acme_order_ready", certificates.EventResultSuccess, map[string]any{
		"status": order.Status,
	})
	_, _ = s.Certificates.UpdateCertificateIssuanceStatus(ctx, certificates.UpdateCertificateIssuanceStatusParams{CertificateID: cert.ID, Status: certificates.StatusIssuing})
	csrDER, err := csrForCertificate(signer, cert.NormalizedSANs)
	if err != nil {
		return issuanceFailure{code: "csr_generation_failed", err: err}
	}
	bundle, err := s.finalizeOrder(ctx, orderParams, order, csrDER)
	if err != nil {
		return err
	}
	completionEvent := "acme_order_finalized"
	if strings.EqualFold(order.Status, "valid") {
		completionEvent = "acme_certificate_fetched"
	}
	_ = s.recordVersionEvent(ctx, job, version.ID, completionEvent, certificates.EventResultSuccess, map[string]any{
		"certificate_url": bundle.CertificateURL,
	})
	material, err := materialFromDERChain(bundle.DERChain, privateKeyPEM, keyFingerprint, s.KeySet)
	if err != nil {
		return err
	}
	if err := verifyACMEChain(bundle.DERChain, signer.Public(), cert.NormalizedSANs, time.Now()); err != nil {
		return issuanceFailure{code: "acme_certificate_invalid", err: err}
	}
	if err := s.checkActiveValidVersionLimit(ctx, version, "certificate_material_store"); err != nil {
		return err
	}
	_, err = s.Certificates.StoreMaterial(ctx, certificates.StoreMaterialParams{
		JobID:                  job.ID,
		WorkerID:               workerID,
		CertificateVersionID:   version.ID,
		CertPEM:                material.certPEM,
		ChainPEM:               material.chainPEM,
		FullchainPEM:           material.fullchainPEM,
		PrivateKeyPEMEncrypted: encryptedKey,
		NotBefore:              material.notBefore,
		NotAfter:               material.notAfter,
		SerialNumber:           material.serialNumber,
		FingerprintSHA256:      material.fingerprint,
		KeyFingerprintSHA256:   keyFingerprint,
		MaterialETag:           material.etag,
		ACMEOrderURL:           &order.URL,
		CertificateURL:         optionalString(bundle.CertificateURL),
	})
	if err != nil {
		if isPostgresP0001(err) {
			return certificateVersionOverlapFailure(certificates.MaxActiveValidVersions, "certificate_material_store")
		}
		return issuanceFailure{code: "certificate_material_store_failed", err: err}
	}
	_ = s.recordVersionEvent(ctx, job, version.ID, "certificate_material_stored", certificates.EventResultSuccess, map[string]any{
		"not_before":      material.notBefore,
		"not_after":       material.notAfter,
		"serial_number":   material.serialNumber,
		"material_etag":   material.etag,
		"certificate_url": bundle.CertificateURL,
	})
	return nil
}

func (s *CertificateIssuanceService) checkActiveValidVersionLimit(ctx context.Context, version certificates.CertificateVersion, phase string) error {
	activeValidCount, err := s.activeValidVersionCount(ctx, version.CertificateID, version.ID)
	if err != nil {
		return issuanceFailure{code: "certificate_version_overlap_check_failed", err: err, metadata: map[string]any{"phase": phase}}
	}
	if activeValidCount >= certificates.MaxActiveValidVersions {
		return certificateVersionOverlapFailure(activeValidCount, phase)
	}
	return nil
}

// checkApplicationPermission checks what the Application may issue now. An
// admin can disable it, delete a domain scope, or remove the issuer from its
// allowlist while the job waits in the queue.
func (s *CertificateIssuanceService) checkApplicationPermission(ctx context.Context, job certificates.IssuanceJob, cert certificates.Certificate) error {
	app, err := s.Applications.Get(ctx, cert.ApplicationID)
	if err != nil {
		return issuanceFailure{code: "application_check_failed", err: err}
	}
	// A renewal goes on, because the certificates of a disabled Application
	// must not expire without notice.
	if app.Status != appdomain.StatusActive && job.Reason != certificates.JobReasonRenewal {
		return issuanceFailure{code: "application_disabled", err: fmt.Errorf("application status is %s; only an active application can issue", app.Status)}
	}
	scopes, err := s.Applications.ListDomainScopes(ctx, cert.ApplicationID, storage.ListOptions{Limit: storage.MaxListLimit})
	if err != nil {
		return issuanceFailure{code: "application_check_failed", err: err}
	}
	coverage, err := appdomain.ScopesCoverIdentifiers(scopes, cert.NormalizedSANs)
	if err != nil {
		return issuanceFailure{code: "domain_not_authorized", err: err}
	}
	if len(coverage.UncoveredIdentifiers) > 0 {
		return issuanceFailure{code: "domain_not_authorized", err: fmt.Errorf("the domain scopes of the application do not cover %s", strings.Join(coverage.UncoveredIdentifiers, ", "))}
	}
	allowed, err := s.Applications.ApplicationIssuerAllowed(ctx, cert.ApplicationID, cert.IssuerID)
	if err != nil {
		return issuanceFailure{code: "application_check_failed", err: err}
	}
	if !allowed {
		return issuanceFailure{code: "issuer_not_authorized", err: errors.New("the issuer is not on the issuer allowlist of the application")}
	}
	return nil
}

func (s *CertificateIssuanceService) activeValidVersionCount(ctx context.Context, certificateID, currentVersionID string) (int, error) {
	versions, err := s.Certificates.ListVersions(ctx, certificates.ListVersionsParams{
		CertificateID: certificateID,
		ListOptions:   storage.ListOptions{Limit: storage.MaxListLimit},
	})
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	count := 0
	for _, version := range versions {
		if version.ID == currentVersionID || version.Status != certificates.VersionStatusValid || version.NotAfter == nil || !version.NotAfter.After(now) {
			continue
		}
		count++
	}
	return count, nil
}

func certificateVersionOverlapFailure(activeValidCount int, phase string) issuanceFailure {
	return issuanceFailure{
		code: "certificate_version_overlap",
		err:  errors.New(versionOverlapFailureMessage),
		metadata: map[string]any{
			"phase":                      phase,
			"active_valid_version_count": activeValidCount,
			"max_active_valid_versions":  certificates.MaxActiveValidVersions,
		},
	}
}

func isPostgresP0001(err error) bool {
	return strings.Contains(err.Error(), "SQLSTATE P0001")
}

func (s *CertificateIssuanceService) ensureJobVersion(ctx context.Context, workerID string, job certificates.IssuanceJob) (certificates.CertificateVersion, certificates.IssuanceJob, error) {
	if job.CertificateVersionID != nil && *job.CertificateVersionID != "" {
		version, err := s.Certificates.GetVersion(ctx, *job.CertificateVersionID)
		if err != nil {
			return certificates.CertificateVersion{}, job, issuanceFailure{code: "certificate_version_not_found", err: err}
		}
		return version, job, nil
	}
	reason := certificates.IssuanceReasonInitialIssue
	switch job.Reason {
	case certificates.JobReasonRenewal:
		reason = certificates.IssuanceReasonRenewal
	case certificates.JobReasonKeyRotation:
		reason = certificates.IssuanceReasonKeyRotation
	case certificates.JobReasonReissue:
		reason = certificates.IssuanceReasonReissue
	}
	version, err := s.Certificates.CreateIssuingVersion(ctx, certificates.CreateIssuingVersionParams{
		CertificateID: job.CertificateID,
		Reason:        reason,
	})
	if err != nil {
		return certificates.CertificateVersion{}, job, issuanceFailure{code: "certificate_version_create_failed", err: err}
	}
	_ = s.recordVersionEvent(ctx, job, version.ID, "certificate_version_created", certificates.EventResultSuccess, map[string]any{
		"version": version.Version,
		"reason":  string(version.Reason),
	})
	attached, err := s.Certificates.AttachIssuingVersionToJob(ctx, certificates.AttachIssuingVersionToJobParams{
		JobID:                job.ID,
		WorkerID:             workerID,
		CertificateVersionID: version.ID,
	})
	if err != nil {
		return certificates.CertificateVersion{}, job, issuanceFailure{code: "issuance_job_update_failed", err: err}
	}
	job = attached
	_ = s.recordVersionEvent(ctx, job, version.ID, "issuance_job_attached", certificates.EventResultSuccess, map[string]any{
		"job_id":     job.ID,
		"job_reason": string(job.Reason),
	})
	return version, job, nil
}

func (s *CertificateIssuanceService) completeRevocationRetry(ctx context.Context, job certificates.IssuanceJob) error {
	cert, err := s.Certificates.Get(ctx, job.CertificateID)
	if err != nil {
		return issuanceFailure{code: "certificate_not_found", err: err}
	}
	issuer, err := s.Issuers.Get(ctx, cert.IssuerID)
	if err != nil {
		return issuanceFailure{code: "issuer_not_configured", err: err}
	}
	if issuer.Type == issuerdomain.TypeVault {
		return s.completeVaultRevocation(ctx, cert, issuer)
	}
	account, err := s.Issuers.GetActiveACMEAccount(ctx, issuer.ID)
	if err != nil {
		return issuanceFailure{code: "issuer_account_not_configured", err: err}
	}
	accountKeyPEM, err := s.KeySet.OpenDatabaseValue(account.PrivateKeyPEMEncrypted, acmeAccountPrivateKeyAAD(account.ID))
	if err != nil {
		return issuanceFailure{code: "issuer_account_unavailable", err: err}
	}
	versions, err := s.Certificates.ListVersions(ctx, certificates.ListVersionsParams{
		CertificateID: cert.ID,
		ListOptions:   storage.ListOptions{Limit: storage.MaxListLimit},
	})
	if err != nil {
		return issuanceFailure{code: "certificate_versions_unavailable", err: err}
	}
	params := acmedomain.OrderClientParams{
		DirectoryURL:         issuer.DirectoryURL,
		AccountURL:           account.AccountURL,
		AccountPrivateKeyPEM: accountKeyPEM,
	}
	var retryErr error
	for _, version := range versions {
		if version.Status != certificates.VersionStatusRevoked || version.CertPEM == nil {
			continue
		}
		if version.IssuerRevocationStatus != nil && *version.IssuerRevocationStatus == certificates.IssuerRevocationSucceeded {
			continue
		}
		certDER, err := firstCertificateDER(*version.CertPEM)
		if err != nil {
			msg := optionalMessage(err)
			_, _ = s.Certificates.MarkIssuerRevocationFailed(ctx, certificates.MarkIssuerRevocationParams{CertificateVersionID: version.ID, FailureCode: "issuer_revocation_certificate_invalid", FailureMessage: msg})
			retryErr = errors.Join(retryErr, issuanceFailure{code: "issuer_revocation_certificate_invalid", err: err})
			continue
		}
		orderCtx, cancel := s.orderContext(ctx)
		err = s.OrderManager.RevokeCertificate(orderCtx, acmedomain.RevokeCertificateParams{
			OrderClientParams: params,
			CertificateDER:    certDER,
			Reason:            0,
		})
		cancel()
		if err != nil {
			msg := optionalMessage(err)
			_, _ = s.Certificates.MarkIssuerRevocationFailed(ctx, certificates.MarkIssuerRevocationParams{CertificateVersionID: version.ID, FailureCode: "acme_revocation_failed", FailureMessage: msg})
			retryErr = errors.Join(retryErr, issuanceFailure{code: "acme_revocation_failed", err: err})
			continue
		}
		if _, err := s.Certificates.MarkIssuerRevocationSucceeded(ctx, certificates.MarkIssuerRevocationParams{CertificateVersionID: version.ID}); err != nil {
			retryErr = errors.Join(retryErr, issuanceFailure{code: "issuer_revocation_record_failed", err: err})
		}
	}
	return retryErr
}

func (s *CertificateIssuanceService) orderForVersion(ctx context.Context, params acmedomain.OrderClientParams, version certificates.CertificateVersion, publicKey crypto.PublicKey, sans []string) (acmedomain.Order, error) {
	orderCtx, cancel := s.orderContext(ctx)
	defer cancel()
	if version.ACMEOrderURL != nil && *version.ACMEOrderURL != "" {
		order, err := s.OrderManager.FetchOrder(orderCtx, acmedomain.FetchOrderParams{OrderClientParams: params, OrderURL: *version.ACMEOrderURL})
		if err != nil {
			return acmedomain.Order{}, issuanceFailure{code: "acme_order_fetch_failed", err: err}
		}
		usable, err := s.storedOrderUsable(orderCtx, params, order, publicKey, sans)
		if err != nil {
			return acmedomain.Order{}, err
		}
		if usable {
			return order, nil
		}
	}
	order, err := s.OrderManager.CreateOrder(orderCtx, acmedomain.CreateOrderParams{OrderClientParams: params, Identifiers: sans})
	if err != nil {
		return acmedomain.Order{}, issuanceFailure{code: "acme_order_create_failed", err: err}
	}
	if order.URL == "" || order.FinalizeURL == "" {
		return acmedomain.Order{}, issuanceFailure{code: "acme_order_invalid", err: errors.New("acme order is missing required URLs")}
	}
	return order, nil
}

// storedOrderUsable reports whether a retry can go on with the order of the
// version. A CA can give one pending order to two versions with the same names.
// The certificate then belongs to the version that finalized the order, and the
// other version must create a new order.
func (s *CertificateIssuanceService) storedOrderUsable(ctx context.Context, params acmedomain.OrderClientParams, order acmedomain.Order, publicKey crypto.PublicKey, sans []string) (bool, error) {
	if !strings.EqualFold(order.Status, "valid") || order.CertificateURL == "" {
		return true, nil
	}
	chain, err := s.OrderManager.FetchCertificate(ctx, acmedomain.FetchCertificateParams{OrderClientParams: params, CertificateURL: order.CertificateURL, Bundle: true})
	if err != nil {
		return false, issuanceFailure{code: "acme_certificate_fetch_failed", err: err}
	}
	return verifyACMEChain(chain, publicKey, sans, time.Now()) == nil, nil
}

func (s *CertificateIssuanceService) waitForOrderReady(ctx context.Context, params acmedomain.OrderClientParams, order acmedomain.Order) (acmedomain.Order, error) {
	orderCtx, cancel := s.orderContext(ctx)
	defer cancel()
	readyOrder, err := s.OrderManager.WaitOrder(orderCtx, acmedomain.WaitOrderParams{OrderClientParams: params, OrderURL: order.URL})
	if err != nil {
		if errors.Is(err, acmedomain.ErrOrderInvalid) {
			return acmedomain.Order{}, issuanceFailure{code: "acme_order_invalid", err: err}
		}
		return acmedomain.Order{}, issuanceFailure{code: "acme_order_wait_failed", err: err}
	}
	switch {
	case strings.EqualFold(readyOrder.Status, "ready"):
		if readyOrder.FinalizeURL == "" {
			return acmedomain.Order{}, issuanceFailure{code: "acme_order_invalid", err: errors.New("ready acme order is missing finalize URL")}
		}
	case strings.EqualFold(readyOrder.Status, "valid"):
		if readyOrder.CertificateURL == "" {
			return acmedomain.Order{}, issuanceFailure{code: "acme_order_invalid", err: errors.New("valid acme order is missing certificate URL")}
		}
	default:
		return acmedomain.Order{}, issuanceFailure{code: "acme_order_invalid", err: errors.New("acme order did not become ready")}
	}
	return readyOrder, nil
}

func (s *CertificateIssuanceService) presentAndValidate(ctx context.Context, params acmedomain.OrderClientParams, job certificates.IssuanceJob, version certificates.CertificateVersion, order acmedomain.Order, sans []string) error {
	authorizations, err := s.orderAuthorizations(ctx, params, job, version, order, sans)
	if err != nil {
		return err
	}
	challenges := make([]dnsAuthorizationChallenge, 0, len(authorizations))
	for _, authz := range authorizations {
		if strings.EqualFold(authz.Status, "valid") {
			continue
		}
		if authz.DNSChallenge == nil {
			return issuanceFailure{code: "dns_challenge_missing", err: errors.New("acme authorization has no dns-01 challenge")}
		}
		challenge, err := s.ensureChallengeRecord(ctx, job, version, authz)
		if err != nil {
			return err
		}
		challenges = append(challenges, challenge)
	}
	for i := range challenges {
		if !challengeNeedsPresent(challenges[i].record.Status) {
			continue
		}
		if err := s.presentDNSChallenge(ctx, challenges[i].provider, challenges[i].op); err != nil {
			_ = s.recordVersionEvent(ctx, job, version.ID, "dns_challenge_present_failed", certificates.EventResultFailure, dnsChallengeEventMetadata(challenges[i]))
			return err
		}
		record, err := s.Certificates.MarkDNSChallengePresented(ctx, certificates.MarkDNSChallengePresentedParams{ID: challenges[i].record.ID})
		if err != nil {
			return issuanceFailure{code: "dns_challenge_record_update_failed", err: err}
		}
		challenges[i].record = record
		_ = s.recordVersionEvent(ctx, job, version.ID, "dns_challenge_presented", certificates.EventResultSuccess, dnsChallengeEventMetadata(challenges[i]))
	}
	for _, challenge := range challenges {
		checker := s.propagationChecker(challenge.provider.Type)
		if err := s.waitForPropagation(ctx, challenge, checker); err != nil {
			_ = s.recordVersionEvent(ctx, job, version.ID, "dns_challenge_propagation_failed", certificates.EventResultFailure, dnsChallengePropagationEventMetadata(challenge, checker, err))
			return err
		}
		_ = s.recordVersionEvent(ctx, job, version.ID, "dns_challenge_propagated", certificates.EventResultSuccess, dnsChallengePropagationEventMetadata(challenge, checker, nil))
	}
	for _, challenge := range challenges {
		acceptCtx, cancel := s.orderContext(ctx)
		err := s.OrderManager.AcceptChallenge(acceptCtx, acmedomain.AcceptChallengeParams{
			OrderClientParams: params,
			ChallengeURL:      challenge.authz.DNSChallenge.URL,
			Token:             challenge.authz.DNSChallenge.Token,
		})
		cancel()
		if err != nil {
			_ = s.recordVersionEvent(ctx, job, version.ID, "acme_challenge_accept_failed", certificates.EventResultFailure, dnsChallengeEventMetadata(challenge))
			return issuanceFailure{code: "dns_validation_failed", err: err, redactions: []string{challenge.authz.DNSChallenge.Token, challenge.op.TXTValue}}
		}
		_ = s.recordVersionEvent(ctx, job, version.ID, "acme_challenge_accepted", certificates.EventResultSuccess, dnsChallengeEventMetadata(challenge))
	}
	return nil
}

// orderAuthorizations fetches the authorizations of an order. The CA chooses
// the list, and Certhub writes a DNS record for each entry. So it refuses an
// authorization that is not for a name of the certificate, or that repeats one,
// before the first record is written.
func (s *CertificateIssuanceService) orderAuthorizations(ctx context.Context, params acmedomain.OrderClientParams, job certificates.IssuanceJob, version certificates.CertificateVersion, order acmedomain.Order, sans []string) ([]acmedomain.Authorization, error) {
	if len(order.AuthorizationURLs) == 0 {
		return nil, issuanceFailure{code: "acme_authorization_missing", err: errors.New("acme order has no authorizations")}
	}
	if len(order.AuthorizationURLs) > len(sans) {
		return nil, issuanceFailure{code: "acme_authorization_invalid", err: fmt.Errorf("acme order has %d authorizations for %d certificate names", len(order.AuthorizationURLs), len(sans))}
	}
	expected := make(map[string]bool, len(sans))
	for _, name := range sans {
		expected[name] = true
	}
	authorizations := make([]acmedomain.Authorization, 0, len(order.AuthorizationURLs))
	for _, authzURL := range order.AuthorizationURLs {
		authzCtx, cancel := s.orderContext(ctx)
		authz, err := s.OrderManager.FetchAuthorization(authzCtx, acmedomain.FetchAuthorizationParams{OrderClientParams: params, AuthorizationURL: authzURL})
		cancel()
		if err != nil {
			_ = s.recordVersionEvent(ctx, job, version.ID, "acme_authorization_fetch_failed", certificates.EventResultFailure, map[string]any{
				"authorization_url": authzURL,
			})
			return nil, issuanceFailure{code: "acme_authorization_fetch_failed", err: err}
		}
		_ = s.recordVersionEvent(ctx, job, version.ID, "acme_authorization_fetched", certificates.EventResultSuccess, map[string]any{
			"authorization_url": authzURL,
			"identifier":        authz.Identifier,
			"status":            authz.Status,
		})
		name, err := authorizationCertificateName(authz)
		if err != nil {
			return nil, issuanceFailure{code: "acme_authorization_invalid", err: err}
		}
		if !expected[name] {
			return nil, issuanceFailure{code: "acme_authorization_invalid", err: fmt.Errorf("acme order has an unexpected or repeated authorization for %s", name)}
		}
		delete(expected, name)
		authorizations = append(authorizations, authz)
	}
	return authorizations, nil
}

type dnsAuthorizationChallenge struct {
	authz    acmedomain.Authorization
	record   certificates.DNSChallengeRecord
	op       dnsdomain.DNS01ChallengeOperation
	provider dnsdomain.Provider
}

func (s *CertificateIssuanceService) ensureChallengeRecord(ctx context.Context, job certificates.IssuanceJob, version certificates.CertificateVersion, authz acmedomain.Authorization) (dnsAuthorizationChallenge, error) {
	dnsName, err := authorizationDNSName(authz)
	if err != nil {
		return dnsAuthorizationChallenge{}, issuanceFailure{code: "acme_authorization_invalid", err: err}
	}
	recordName := "_acme-challenge." + dnsName
	txtValue := authz.DNSChallenge.TXTValue
	match, err := s.DNSProviders.FindZoneForDNSName(ctx, dnsName)
	if err != nil {
		return dnsAuthorizationChallenge{}, issuanceFailure{code: "dns_provider_not_found", err: err}
	}
	op := dnsdomain.DNS01ChallengeOperation{
		ZoneName:   match.Zone.ZoneName,
		RecordName: recordName,
		TXTValue:   txtValue,
		TTL:        s.dnsChallengeTTL(),
	}
	record, err := s.findExistingChallenge(ctx, job.ID, recordName, txtValue)
	if err != nil {
		return dnsAuthorizationChallenge{}, err
	}
	if record.ID == "" {
		id, err := storage.NewUUID()
		if err != nil {
			return dnsAuthorizationChallenge{}, issuanceFailure{code: "dns_challenge_record_create_failed", err: err}
		}
		encrypted, err := s.KeySet.SealDatabaseValue([]byte(txtValue), dnsChallengeTXTValueAAD(id))
		if err != nil {
			return dnsAuthorizationChallenge{}, issuanceFailure{code: "dns_challenge_encrypt_failed", err: err}
		}
		record, err = s.Certificates.RecordDNSChallenge(ctx, certificates.RecordDNSChallengeParams{
			ID:                      id,
			IssuanceJobID:           job.ID,
			CertificateID:           job.CertificateID,
			CertificateVersionID:    version.ID,
			DNSProviderID:           match.Provider.ID,
			DNSProviderZoneID:       match.Zone.ID,
			AuthorizationIdentifier: authz.Identifier,
			RecordName:              recordName,
			TXTValueEncrypted:       encrypted,
			Status:                  certificates.DNSChallengeStatusPending,
		})
		if err != nil {
			return dnsAuthorizationChallenge{}, issuanceFailure{code: "dns_challenge_record_create_failed", err: err}
		}
		challenge := dnsAuthorizationChallenge{authz: authz, record: record, op: op, provider: match.Provider}
		_ = s.recordVersionEvent(ctx, job, version.ID, "dns_challenge_record_created", certificates.EventResultSuccess, dnsChallengeEventMetadata(challenge))
		return challenge, nil
	}
	challenge := dnsAuthorizationChallenge{authz: authz, record: record, op: op, provider: match.Provider}
	_ = s.recordVersionEvent(ctx, job, version.ID, "dns_challenge_record_reused", certificates.EventResultSuccess, dnsChallengeEventMetadata(challenge))
	return challenge, nil
}

func challengeNeedsPresent(status certificates.DNSChallengeStatus) bool {
	switch status {
	case certificates.DNSChallengeStatusPresented, certificates.DNSChallengeStatusValidated, certificates.DNSChallengeStatusCleanupPending:
		return false
	default:
		return true
	}
}

func (s *CertificateIssuanceService) findExistingChallenge(ctx context.Context, jobID, recordName, txtValue string) (certificates.DNSChallengeRecord, error) {
	records, err := s.Certificates.ListDNSChallenges(ctx, certificates.ListDNSChallengesParams{IssuanceJobID: &jobID, ListOptions: storage.ListOptions{Limit: storage.MaxListLimit}})
	if err != nil {
		return certificates.DNSChallengeRecord{}, issuanceFailure{code: "dns_challenge_record_read_failed", err: err}
	}
	for _, record := range records {
		if record.RecordName != recordName {
			continue
		}
		plaintext, err := s.KeySet.OpenDatabaseValue(record.TXTValueEncrypted, dnsChallengeTXTValueAAD(record.ID))
		if err != nil {
			return certificates.DNSChallengeRecord{}, issuanceFailure{code: "dns_challenge_decrypt_failed", err: err}
		}
		if string(plaintext) == txtValue {
			return record, nil
		}
	}
	return certificates.DNSChallengeRecord{}, nil
}

func (s *CertificateIssuanceService) presentDNSChallenge(ctx context.Context, provider dnsdomain.Provider, op dnsdomain.DNS01ChallengeOperation) error {
	credentials, err := s.providerCredentials(ctx, provider)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, dnsOperationTimeout)
	defer cancel()
	switch provider.Type {
	case dnsdomain.ProviderTypeCloudflare:
		var creds dnsdomain.CloudflareCredentials
		if err := json.Unmarshal(credentials, &creds); err != nil {
			return issuanceFailure{code: "dns_provider_credentials_invalid", err: err}
		}
		if err := s.Cloudflare.Present(ctx, creds, op); err != nil {
			return issuanceFailure{code: "dns_challenge_present_failed", err: err, redactions: []string{op.TXTValue}}
		}
	case dnsdomain.ProviderTypeArvanCloud:
		var creds dnsdomain.ArvanCloudCredentials
		if err := json.Unmarshal(credentials, &creds); err != nil {
			return issuanceFailure{code: "dns_provider_credentials_invalid", err: err}
		}
		if err := s.ArvanCloud.Present(ctx, creds, op); err != nil {
			return issuanceFailure{code: "dns_challenge_present_failed", err: err, redactions: []string{op.TXTValue}}
		}
	default:
		return issuanceFailure{code: "dns_provider_unsupported", err: fmt.Errorf("unsupported dns provider type %s", provider.Type)}
	}
	return nil
}

func (s *CertificateIssuanceService) cleanupRecordedChallenges(ctx context.Context, job certificates.IssuanceJob) error {
	records, err := s.Certificates.ListDNSChallenges(ctx, certificates.ListDNSChallengesParams{IssuanceJobID: &job.ID, ListOptions: storage.ListOptions{Limit: storage.MaxListLimit}})
	if err != nil {
		return err
	}
	return s.cleanupChallenges(ctx, records)
}

// markJobChallengesCleanupPending marks the TXT records of a succeeded job as
// cleanup_pending. Records stay presented while the job (or a retry of it) is
// active, because the CA can still look them up until the order is finalized.
func (s *CertificateIssuanceService) markJobChallengesCleanupPending(ctx context.Context, job certificates.IssuanceJob) {
	records, err := s.Certificates.ListDNSChallenges(ctx, certificates.ListDNSChallengesParams{IssuanceJobID: &job.ID, ListOptions: storage.ListOptions{Limit: storage.MaxListLimit}})
	if err != nil {
		return
	}
	for _, record := range records {
		if record.Status != certificates.DNSChallengeStatusPresented && record.Status != certificates.DNSChallengeStatusValidated {
			continue
		}
		if _, err := s.Certificates.MarkDNSChallengeCleanup(ctx, certificates.MarkDNSChallengeCleanupParams{
			ID:     record.ID,
			Status: certificates.DNSChallengeStatusCleanupPending,
		}); err != nil {
			continue
		}
		_ = s.recordVersionEvent(ctx, job, record.CertificateVersionID, "dns_challenge_cleanup_pending", certificates.EventResultSuccess, map[string]any{
			"authorization_identifier": record.AuthorizationIdentifier,
			"record_name":              record.RecordName,
			"dns_provider_id":          record.DNSProviderID,
			"dns_provider_zone_id":     record.DNSProviderZoneID,
			"dns_challenge_record_id":  record.ID,
		})
	}
}

// cleanupFinishedJobChallenges removes the TXT records of one certificate whose
// issuance job is no longer pending or running. Records of active jobs, including
// jobs that wait for a retry, are never touched.
func (s *CertificateIssuanceService) cleanupFinishedJobChallenges(ctx context.Context, certificateID string) error {
	var cleanupErr error
	// List all records first, then clean each record once. A record that
	// fails changes to cleanup_failed; cleaning while listing used to find it
	// again in the cleanup_failed pass and clean it twice in one run.
	var records []certificates.DNSChallengeRecord
	seen := map[string]bool{}
	for _, status := range []certificates.DNSChallengeStatus{
		certificates.DNSChallengeStatusPresented,
		certificates.DNSChallengeStatusValidated,
		certificates.DNSChallengeStatusCleanupPending,
		certificates.DNSChallengeStatusCleanupFailed,
	} {
		status := status
		listed, err := s.Certificates.ListDNSChallenges(ctx, certificates.ListDNSChallengesParams{
			CertificateID:             &certificateID,
			Status:                    &status,
			ExcludeActiveIssuanceJobs: true,
			ListOptions:               storage.ListOptions{Limit: storage.MaxListLimit},
		})
		if err != nil {
			cleanupErr = errors.Join(cleanupErr, issuanceFailure{code: "dns_challenge_record_read_failed", err: err})
			continue
		}
		for _, record := range listed {
			if !seen[record.ID] {
				seen[record.ID] = true
				records = append(records, record)
			}
		}
	}
	return errors.Join(cleanupErr, s.cleanupChallenges(ctx, records))
}

func (s *CertificateIssuanceService) cleanupChallenges(ctx context.Context, records []certificates.DNSChallengeRecord) error {
	var cleanupErr error
	for _, record := range records {
		if record.Status == certificates.DNSChallengeStatusCleaned {
			continue
		}
		txt, err := s.KeySet.OpenDatabaseValue(record.TXTValueEncrypted, dnsChallengeTXTValueAAD(record.ID))
		if err != nil {
			cleanupErr = errors.Join(cleanupErr, issuanceFailure{code: "dns_challenge_decrypt_failed", err: err})
			_, _ = s.Certificates.MarkDNSChallengeCleanup(ctx, certificates.MarkDNSChallengeCleanupParams{ID: record.ID, Status: certificates.DNSChallengeStatusCleanupFailed, FailureCode: "dns_challenge_decrypt_failed", FailureMessage: optionalMessage(err)})
			continue
		}
		provider, err := s.DNSProviders.Get(ctx, record.DNSProviderID)
		if err != nil {
			cleanupErr = errors.Join(cleanupErr, issuanceFailure{code: "dns_provider_not_found", err: err})
			_, _ = s.Certificates.MarkDNSChallengeCleanup(ctx, certificates.MarkDNSChallengeCleanupParams{ID: record.ID, Status: certificates.DNSChallengeStatusCleanupFailed, FailureCode: "dns_provider_not_found", FailureMessage: optionalMessage(err)})
			continue
		}
		zone, err := s.recordedZone(ctx, record)
		if err != nil {
			cleanupErr = errors.Join(cleanupErr, issuanceFailure{code: "dns_provider_zone_not_found", err: err})
			_, _ = s.Certificates.MarkDNSChallengeCleanup(ctx, certificates.MarkDNSChallengeCleanupParams{ID: record.ID, Status: certificates.DNSChallengeStatusCleanupFailed, FailureCode: "dns_provider_zone_not_found", FailureMessage: optionalMessage(err)})
			continue
		}
		op := dnsdomain.DNS01ChallengeOperation{ZoneName: zone.ZoneName, RecordName: record.RecordName, TXTValue: string(txt), TTL: s.dnsChallengeTTL()}
		if err := s.cleanupDNSChallenge(ctx, provider, op); err != nil {
			failure := issuanceFailure{code: "dns_challenge_cleanup_failed", err: err, redactions: []string{op.TXTValue}}
			cleanupErr = errors.Join(cleanupErr, failure)
			_, _ = s.Certificates.MarkDNSChallengeCleanup(ctx, certificates.MarkDNSChallengeCleanupParams{ID: record.ID, Status: certificates.DNSChallengeStatusCleanupFailed, FailureCode: "dns_challenge_cleanup_failed", FailureMessage: optionalMessage(failure)})
			continue
		}
		_, _ = s.Certificates.MarkDNSChallengeCleanup(ctx, certificates.MarkDNSChallengeCleanupParams{ID: record.ID, Status: certificates.DNSChallengeStatusCleaned})
	}
	return cleanupErr
}

func (s *CertificateIssuanceService) cleanupDNSChallenge(ctx context.Context, provider dnsdomain.Provider, op dnsdomain.DNS01ChallengeOperation) error {
	credentials, err := s.providerCredentials(ctx, provider)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, dnsOperationTimeout)
	defer cancel()
	switch provider.Type {
	case dnsdomain.ProviderTypeCloudflare:
		var creds dnsdomain.CloudflareCredentials
		if err := json.Unmarshal(credentials, &creds); err != nil {
			return err
		}
		return s.Cloudflare.CleanUp(ctx, creds, op)
	case dnsdomain.ProviderTypeArvanCloud:
		var creds dnsdomain.ArvanCloudCredentials
		if err := json.Unmarshal(credentials, &creds); err != nil {
			return err
		}
		return s.ArvanCloud.CleanUp(ctx, creds, op)
	default:
		return fmt.Errorf("unsupported dns provider type %s", provider.Type)
	}
}

func (s *CertificateIssuanceService) recordEvent(ctx context.Context, job certificates.IssuanceJob, eventType string, result certificates.EventResult, metadata map[string]any) error {
	return s.recordEventWithMessage(ctx, job, eventType, result, "", metadata)
}

func (s *CertificateIssuanceService) recordEventWithMessage(ctx context.Context, job certificates.IssuanceJob, eventType string, result certificates.EventResult, message string, metadata map[string]any) error {
	if s == nil || s.Certificates == nil {
		return nil
	}
	var messagePtr *string
	if message != "" {
		messagePtr = &message
	}
	_, err := s.Certificates.RecordEvent(ctx, certificates.RecordEventParams{
		CertificateID:        job.CertificateID,
		CertificateVersionID: job.CertificateVersionID,
		IssuanceJobID:        &job.ID,
		EventType:            eventType,
		Result:               result,
		Message:              messagePtr,
		Metadata:             eventMetadataJSON(job, metadata),
	})
	return err
}

func (s *CertificateIssuanceService) recordVersionEvent(ctx context.Context, job certificates.IssuanceJob, versionID string, eventType string, result certificates.EventResult, metadata map[string]any) error {
	if s == nil || s.Certificates == nil || versionID == "" {
		return nil
	}
	_, err := s.Certificates.RecordEvent(ctx, certificates.RecordEventParams{
		CertificateID:        job.CertificateID,
		CertificateVersionID: &versionID,
		IssuanceJobID:        &job.ID,
		EventType:            eventType,
		Result:               result,
		Metadata:             eventMetadataJSON(job, metadata),
	})
	return err
}

// eventMetadataJSON adds the job fields and limits each text, because a CA, a
// DNS server, or a proxy can choose the text and its length.
func eventMetadataJSON(job certificates.IssuanceJob, metadata map[string]any) json.RawMessage {
	out := make(map[string]any, len(metadata)+2)
	for key, value := range metadata {
		if text, ok := value.(string); ok {
			value = singleLineMessage(text, maxFailureMessageBytes)
		}
		out[key] = value
	}
	out["job_reason"] = string(job.Reason)
	out["job_attempt"] = job.Attempt
	raw, err := json.Marshal(out)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return raw
}

func dnsChallengeEventMetadata(challenge dnsAuthorizationChallenge) map[string]any {
	return map[string]any{
		"authorization_identifier": challenge.authz.Identifier,
		"authorization_status":     challenge.authz.Status,
		"record_name":              challenge.op.RecordName,
		"dns_provider_id":          challenge.provider.ID,
		"dns_provider_name":        challenge.provider.Name,
		"dns_provider_type":        string(challenge.provider.Type),
		"dns_provider_zone_id":     challenge.record.DNSProviderZoneID,
		"dns_provider_zone_name":   challenge.op.ZoneName,
		"dns_challenge_record_id":  challenge.record.ID,
	}
}

func dnsChallengePropagationEventMetadata(challenge dnsAuthorizationChallenge, checker TXTVisibilityChecker, err error) map[string]any {
	metadata := dnsChallengeEventMetadata(challenge)
	for key, value := range resolverEventMetadata(checker) {
		metadata[key] = value
	}
	for key, value := range issuanceFailureMetadata(err) {
		metadata[key] = value
	}
	return metadata
}

// resolverEventMetadata is the resolver metadata without the address of the
// resolver. Every User who can view the certificate can read its events.
func resolverEventMetadata(checker TXTVisibilityChecker) map[string]any {
	out := map[string]any{}
	if checker == nil {
		return out
	}
	for key, value := range checker.Metadata() {
		if key != "dns_propagation_resolver_endpoint" && key != "dns_propagation_resolver_tls_server_name" {
			out[key] = value
		}
	}
	return out
}

func (s *CertificateIssuanceService) providerCredentials(ctx context.Context, provider dnsdomain.Provider) ([]byte, error) {
	encrypted, err := s.DNSProviders.GetCredentialsEncrypted(ctx, provider.ID)
	if err != nil {
		return nil, issuanceFailure{code: "dns_provider_credentials_unavailable", err: err}
	}
	plaintext, err := s.KeySet.OpenDatabaseValue(encrypted, dnsProviderCredentialsAAD(provider.ID))
	if err != nil {
		return nil, issuanceFailure{code: "dns_provider_credentials_unavailable", err: err}
	}
	return plaintext, nil
}

func (s *CertificateIssuanceService) recordedZone(ctx context.Context, record certificates.DNSChallengeRecord) (dnsdomain.Zone, error) {
	zones, err := s.DNSProviders.ListZones(ctx, record.DNSProviderID, storage.ListOptions{Limit: storage.MaxListLimit})
	if err != nil {
		return dnsdomain.Zone{}, err
	}
	for _, zone := range zones {
		if zone.ID == record.DNSProviderZoneID {
			return zone, nil
		}
	}
	return dnsdomain.Zone{}, storage.ErrNoRows
}

func (s *CertificateIssuanceService) finalizeOrder(ctx context.Context, params acmedomain.OrderClientParams, order acmedomain.Order, csrDER []byte) (acmedomain.CertificateBundle, error) {
	orderCtx, cancel := s.orderContext(ctx)
	defer cancel()
	if strings.EqualFold(order.Status, "valid") {
		chain, err := s.OrderManager.FetchCertificate(orderCtx, acmedomain.FetchCertificateParams{OrderClientParams: params, CertificateURL: order.CertificateURL, Bundle: true})
		if err != nil {
			return acmedomain.CertificateBundle{}, issuanceFailure{code: "acme_certificate_fetch_failed", err: err}
		}
		return acmedomain.CertificateBundle{CertificateURL: order.CertificateURL, DERChain: chain}, nil
	}
	bundle, err := s.OrderManager.FinalizeOrder(orderCtx, acmedomain.FinalizeOrderParams{OrderClientParams: params, OrderURL: order.URL, FinalizeURL: order.FinalizeURL, CSRDER: csrDER, Bundle: true})
	if err != nil {
		return acmedomain.CertificateBundle{}, issuanceFailure{code: "acme_finalize_failed", err: err}
	}
	if len(bundle.DERChain) == 0 && bundle.CertificateURL != "" {
		chain, err := s.OrderManager.FetchCertificate(orderCtx, acmedomain.FetchCertificateParams{OrderClientParams: params, CertificateURL: bundle.CertificateURL, Bundle: true})
		if err != nil {
			return acmedomain.CertificateBundle{}, issuanceFailure{code: "acme_certificate_fetch_failed", err: err}
		}
		bundle.DERChain = chain
	}
	return bundle, nil
}

func (s *CertificateIssuanceService) orderContext(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := s.OrderTimeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	return context.WithTimeout(ctx, timeout)
}

func (s *CertificateIssuanceService) waitForPropagation(ctx context.Context, challenge dnsAuthorizationChallenge, checker TXTVisibilityChecker) error {
	poll := s.PropagationPoll
	timeout := s.PropagationTimeout
	if poll <= 0 {
		poll = 5 * time.Second
	}
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	if timeout > 0 && poll > timeout {
		poll = timeout
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	var lastErr error
	for {
		ok, err := checker.TXTVisible(waitCtx, challenge.op.RecordName, challenge.op.TXTValue)
		if err == nil && ok {
			return nil
		}
		// The end of the wait also stops the current lookup. That error must
		// not hide the error of an earlier lookup.
		if err != nil && (lastErr == nil || waitCtx.Err() == nil) {
			lastErr = err
		}
		select {
		case <-waitCtx.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			message := "dns challenge TXT record did not propagate before timeout"
			failureErr := errors.New(message)
			metadata := resolverEventMetadata(checker)
			if lastErr != nil {
				failureErr = fmt.Errorf("%s: last lookup error: %w", message, lastErr)
				metadata["last_lookup_error"] = security.RedactValues(publicErrorText(lastErr), challenge.op.TXTValue)
			}
			return issuanceFailure{code: "dns_propagation_timeout", err: failureErr, redactions: []string{challenge.op.TXTValue}, metadata: metadata}
		case <-ticker.C:
		}
	}
}

func (s *CertificateIssuanceService) propagationChecker(providerType dnsdomain.ProviderType) TXTVisibilityChecker {
	if s.PropagationResolvers != nil {
		if checker := s.PropagationResolvers[providerType]; checker != nil {
			return checker
		}
	}
	if s.TXTVisible != nil {
		return txtVisibleFunc{s.TXTVisible}
	}
	checker, err := dnspropagation.NewChecker(dnspropagation.Config{Type: dnspropagation.TypeSystem})
	if err != nil {
		return txtVisibleFunc{dnsTXTVisible}
	}
	return checker
}

type txtVisibleFunc struct {
	fn func(context.Context, string, string) (bool, error)
}

func (f txtVisibleFunc) TXTVisible(ctx context.Context, recordName, txtValue string) (bool, error) {
	return f.fn(ctx, recordName, txtValue)
}

func (f txtVisibleFunc) Metadata() map[string]any {
	return map[string]any{"dns_propagation_resolver_type": "system"}
}

func (s *CertificateIssuanceService) dnsChallengeTTL() int {
	if s.DNSChallengeTTL > 0 {
		return s.DNSChallengeTTL
	}
	return defaultDNSChallengeTTL
}

func (s *CertificateIssuanceService) versionPrivateKey(version certificates.CertificateVersion, keyType certificates.KeyType) (crypto.Signer, string, string, error) {
	if version.PrivateKeyPEMEncrypted != nil && *version.PrivateKeyPEMEncrypted != "" {
		plaintext, err := s.KeySet.OpenDatabaseValue(*version.PrivateKeyPEMEncrypted, certificatePrivateKeyAAD(version.ID))
		if err != nil {
			return nil, "", "", issuanceFailure{code: "private_key_decrypt_failed", err: err}
		}
		signer, err := parsePrivateKeyPEM(plaintext)
		if err != nil {
			return nil, "", "", issuanceFailure{code: "private_key_parse_failed", err: err}
		}
		fingerprint, err := keyFingerprint(signer.Public())
		if err != nil {
			return nil, "", "", issuanceFailure{code: "private_key_parse_failed", err: err}
		}
		return signer, string(plaintext), fingerprint, nil
	}
	signer, privateKeyPEM, err := generatePrivateKey(keyType)
	if err != nil {
		return nil, "", "", err
	}
	fingerprint, err := keyFingerprint(signer.Public())
	if err != nil {
		return nil, "", "", issuanceFailure{code: "private_key_generation_failed", err: err}
	}
	return signer, privateKeyPEM, fingerprint, nil
}

func generatePrivateKey(keyType certificates.KeyType) (crypto.Signer, string, error) {
	var key any
	var err error
	switch keyType {
	case certificates.KeyTypeRSA2048:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case certificates.KeyTypeRSA3072:
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	case certificates.KeyTypeRSA4096:
		key, err = rsa.GenerateKey(rand.Reader, 4096)
	case certificates.KeyTypeECDSAP384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	default:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return nil, "", issuanceFailure{code: "private_key_generation_failed", err: err}
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", issuanceFailure{code: "private_key_generation_failed", err: err}
	}
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, "", issuanceFailure{code: "private_key_generation_failed", err: errors.New("generated key is not a signer")}
	}
	return signer, string(pem.EncodeToMemory(block)), nil
}

func parsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("private key PEM is invalid")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		if ec, ecErr := x509.ParseECPrivateKey(block.Bytes); ecErr == nil {
			return ec, nil
		}
		if rsaKey, rsaErr := x509.ParsePKCS1PrivateKey(block.Bytes); rsaErr == nil {
			return rsaKey, nil
		}
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("private key type is unsupported")
	}
	return signer, nil
}

func firstCertificateDER(certPEM string) ([]byte, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
		return nil, errors.New("certificate PEM is invalid")
	}
	return block.Bytes, nil
}

func keyFingerprint(publicKey crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

func csrForCertificate(signer crypto.Signer, sans []string) ([]byte, error) {
	if signer == nil || len(sans) == 0 {
		return nil, errors.New("csr input is invalid")
	}
	template := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: sans[0]},
		DNSNames: sans,
	}
	return x509.CreateCertificateRequest(rand.Reader, template, signer)
}

type parsedMaterial struct {
	certPEM      string
	chainPEM     string
	fullchainPEM string
	notBefore    time.Time
	notAfter     time.Time
	serialNumber string
	fingerprint  string
	etag         string
}

// materialFromDERChain builds the stored material from a DER chain: the
// leaf first, then the CA certificates. ACME and vault issuers share it.
func materialFromDERChain(derChain [][]byte, privateKeyPEM, keyFingerprint string, keys *security.KeySet) (parsedMaterial, error) {
	if len(derChain) == 0 {
		return parsedMaterial{}, issuanceFailure{code: "acme_certificate_empty", err: errors.New("acme returned no certificate chain")}
	}
	leaf, err := x509.ParseCertificate(derChain[0])
	if err != nil {
		return parsedMaterial{}, issuanceFailure{code: "acme_certificate_invalid", err: err}
	}
	var certPEM, chainPEM, fullchainPEM strings.Builder
	for i, der := range derChain {
		encoded := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		if i == 0 {
			certPEM.WriteString(encoded)
		} else {
			chainPEM.WriteString(encoded)
		}
		fullchainPEM.WriteString(encoded)
	}
	sum := sha256.Sum256(leaf.Raw)
	fingerprint := hex.EncodeToString(sum[:])
	if privateKeyPEM == "" {
		return parsedMaterial{}, issuanceFailure{code: "private_key_unavailable", err: errors.New("private key is unavailable")}
	}
	etag := keys.MaterialETag(materialDescriptor(certPEM.String(), chainPEM.String(), fullchainPEM.String(), privateKeyPEM))
	return parsedMaterial{
		certPEM:      certPEM.String(),
		chainPEM:     chainPEM.String(),
		fullchainPEM: fullchainPEM.String(),
		notBefore:    leaf.NotBefore,
		notAfter:     leaf.NotAfter,
		serialNumber: leaf.SerialNumber.String(),
		fingerprint:  fingerprint,
		etag:         etag,
	}, nil
}

// verifyACMEChain checks the chain of an ACME order before Certhub stores it.
// The leaf must have the key and the names of the version, must be valid now,
// and must have the signature of one of the other certificates. Their order can
// differ: a private CA with a renewed intermediate sends the new and the old one,
// and RFC 8555 only recommends that each certificate signs the one before it. The
// rules of vaultpki.VerifySignedLeaf are for a private PKI; a public CA breaks
// them.
func verifyACMEChain(derChain [][]byte, publicKey crypto.PublicKey, sans []string, now time.Time) error {
	chain := make([]*x509.Certificate, 0, len(derChain))
	for i, der := range derChain {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("certificate %d of the acme chain is not a valid certificate", i+1)
		}
		// A signature check with a huge RSA key takes minutes of CPU time.
		if key, ok := cert.PublicKey.(*rsa.PublicKey); ok && key.N.BitLen() > maxChainRSAKeyBits {
			return fmt.Errorf("certificate %d of the acme chain has an RSA key with more than %d bits", i+1, maxChainRSAKeyBits)
		}
		chain = append(chain, cert)
	}
	if len(chain) < 2 {
		return errors.New("the acme chain has no certificate of the issuing CA")
	}
	leaf := chain[0]
	leafKey, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !leafKey.Equal(publicKey) {
		return errors.New("the acme leaf has another public key than this certificate version")
	}
	if !sameDNSNames(leaf.DNSNames, sans) {
		return errors.New("the acme leaf has other DNS names than the certificate")
	}
	if now.Add(acmeClockSkew).Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return errors.New("the acme leaf is not valid now")
	}
	for _, issuer := range chain[1:] {
		if leaf.CheckSignatureFrom(issuer) == nil {
			return nil
		}
	}
	return errors.New("no certificate of the acme chain signed the leaf")
}

func sameDNSNames(got, want []string) bool {
	names := make(map[string]bool, len(want))
	for _, name := range want {
		names[strings.ToLower(name)] = false
	}
	for _, name := range got {
		name = strings.ToLower(name)
		if _, ok := names[name]; !ok {
			return false
		}
		names[name] = true
	}
	for _, found := range names {
		if !found {
			return false
		}
	}
	return true
}

func materialDescriptor(certPEM, chainPEM, fullchainPEM, privateKeyPEM string) string {
	return strings.Join([]string{
		"cth-material-v1",
		"cert_pem_sha256=" + sha256String(certPEM),
		"chain_pem_sha256=" + sha256String(chainPEM),
		"fullchain_pem_sha256=" + sha256String(fullchainPEM),
		"private_key_pem_sha256=" + sha256String(privateKeyPEM),
	}, "\n")
}

func sha256String(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func dnsTXTVisible(ctx context.Context, recordName, txtValue string) (bool, error) {
	resolver := net.DefaultResolver
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	values, err := resolver.LookupTXT(lookupCtx, recordName)
	if err != nil {
		return false, err
	}
	for _, value := range values {
		if value == txtValue {
			return true, nil
		}
	}
	return false, nil
}

func retryableIssuanceFailure(code string) bool {
	switch code {
	case "dns_validation_failed", "dns_provider_not_found", "dns_challenge_present_failed", "dns_challenge_record_read_failed",
		"dns_provider_credentials_unavailable", "dns_provider_zone_not_found", "dns_propagation_timeout",
		"acme_order_fetch_failed", "acme_order_create_failed", "acme_order_wait_failed", "acme_authorization_fetch_failed",
		"acme_finalize_failed", "acme_certificate_fetch_failed", "acme_certificate_invalid", "issuer_account_unavailable",
		"application_check_failed", "issuance_timeout",
		"acme_revocation_failed", "issuer_revocation_record_failed", "dns_challenge_cleanup_failed",
		"vault_login_failed", "vault_sign_failed", "vault_revocation_failed":
		return true
	default:
		return false
	}
}

func (s *CertificateIssuanceService) maxAttempts() int {
	if s.MaxAttempts > 0 {
		return s.MaxAttempts
	}
	return defaultIssuanceMaxAttempts
}

func (s *CertificateIssuanceService) retryBackoff(attempt int) time.Duration {
	base := s.RetryBackoff
	if base <= 0 {
		base = defaultIssuanceRetryBackoff
	}
	if attempt <= 1 {
		return base
	}
	if attempt > 6 {
		attempt = 6
	}
	return base * time.Duration(1<<(attempt-1))
}

func authorizationDNSName(authz acmedomain.Authorization) (string, error) {
	identifier := strings.TrimPrefix(authz.Identifier, "*.")
	return storage.NormalizeDNSName(identifier)
}

// authorizationCertificateName is the certificate name of an authorization. The
// identifier of a wildcard authorization is the name without "*.".
func authorizationCertificateName(authz acmedomain.Authorization) (string, error) {
	name, err := authorizationDNSName(authz)
	if err != nil {
		return "", err
	}
	if authz.Wildcard || strings.HasPrefix(authz.Identifier, "*.") {
		return "*." + name, nil
	}
	return name, nil
}

func sanitizedFailure(err error) (string, string) {
	code := "issuance_failed"
	var failure issuanceFailure
	if errors.As(err, &failure) && failure.code != "" {
		code = failure.code
	}
	message := failureMessage(err)
	if message == "" {
		message = code
	}
	return code, message
}

const (
	// maxFailureMessageBytes is the limit of the stored failure messages and
	// of each text in the event metadata.
	maxFailureMessageBytes = 2048
	// maxLoggedErrorBytes is the limit of an error in the server log.
	maxLoggedErrorBytes = 8192
)

// singleLineMessage makes an error text safe to store. errors.Join puts each
// error on its own line, and the repository and the database refuse control
// characters, so a multi-line message used to fail FailIssuanceJob and left
// the job running until its lease ended. It joins the lines with "; ",
// replaces other control characters with spaces, and cuts the text at a
// character boundary, so the result is valid UTF-8 and at most maxBytes long.
func singleLineMessage(value string, maxBytes int) string {
	lines := strings.Split(value, "\n")
	parts := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, line)
		if line = strings.Join(strings.Fields(line), " "); line != "" {
			parts = append(parts, line)
		}
	}
	out := strings.Join(parts, "; ")
	if len(out) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut]
	}
	return out
}

func issuanceFailureMetadata(err error) map[string]any {
	var failure issuanceFailure
	if !errors.As(err, &failure) || len(failure.metadata) == 0 {
		return nil
	}
	out := make(map[string]any, len(failure.metadata))
	for key, value := range failure.metadata {
		out[key] = value
	}
	return out
}

func optionalMessage(err error) *string {
	if err == nil {
		return nil
	}
	_, message := sanitizedFailure(err)
	return &message
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func deref(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func certificatePrivateKeyAAD(versionID string) string {
	return "v1:table=certificate_versions:column=private_key_pem:row_id=" + versionID
}

func acmeAccountPrivateKeyAAD(accountID string) string {
	return "v1:table=acme_accounts:column=private_key_pem:row_id=" + accountID
}

func dnsProviderCredentialsAAD(providerID string) string {
	return "v1:table=dns_providers:column=credentials_encrypted:row_id=" + providerID
}

func dnsChallengeTXTValueAAD(recordID string) string {
	return "v1:table=dns_challenge_records:column=txt_value_encrypted:row_id=" + recordID
}

func selfSignedCertificateDER(csrDER []byte, signer crypto.Signer, notBefore, notAfter time.Time) ([]byte, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      csr.Subject,
		DNSNames:     csr.DNSNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	return x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
}
