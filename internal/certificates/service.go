package certificates

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
	auditdomain "github.com/torob/certhub/internal/audit"
	security "github.com/torob/certhub/internal/crypto"
	issuerdomain "github.com/torob/certhub/internal/issuers"
	"github.com/torob/certhub/internal/storage"
	userdomain "github.com/torob/certhub/internal/users"
	"github.com/torob/certhub/pkg/certcriteria"
	tlsmaterial "github.com/torob/certhub/pkg/material"
)

var (
	ErrCertificateServiceUnavailable = errors.New("certificate service unavailable")
	ErrInvalidRequest                = errors.New("invalid request")
	ErrForbidden                     = errors.New("forbidden")
	ErrNotFound                      = errors.New("not found")
	ErrConflict                      = errors.New("conflict")
	ErrRenewalNotDue                 = errors.New("renewal not due")
	ErrRenewalOverlapExists          = errors.New("renewal overlap exists")
	ErrIssuerNotConfigured           = errors.New("issuer not configured")
	ErrIssuerDisabled                = errors.New("issuer disabled")
	ErrDomainNotAuthorized           = errors.New("domain not authorized")
	// ErrIssuerNotAuthorized means that the issuer is not on the
	// application's issuer allowlist.
	ErrIssuerNotAuthorized = errors.New("issuer not authorized")
	// ErrInvalidToken means that the application token lost its access after
	// the request was authenticated.
	ErrInvalidToken = errors.New("invalid application token")
	// ErrApplicationDisabled means that a user cannot start new issuance for
	// the certificates of a disabled application.
	ErrApplicationDisabled = errors.New("application disabled")
	// ErrTooManyNewCertificates means that the application created too many
	// certificates in the last 24 hours.
	ErrTooManyNewCertificates      = errors.New("too many new certificates")
	ErrSystemManagedResource       = errors.New("system managed resource")
	ErrCertificateNotReady         = errors.New("certificate not ready")
	ErrCertificateExpired          = errors.New("certificate expired")
	ErrCertificateIssuanceFailed   = errors.New("certificate issuance failed")
	ErrCertificateRevoked          = errors.New("certificate revoked")
	ErrCertificateNoActiveVersion  = errors.New("certificate has no active valid version")
	ErrCertificateDisabled         = errors.New("certificate is disabled")
	ErrCertificateBusy             = errors.New("certificate has active work or unclean DNS challenges")
	ErrCertificateHasValidVersions = errors.New("certificate has valid versions")
)

type CertificateBusyError struct {
	ActiveJobs        int64
	IssuingVersions   int64
	UncleanChallenges int64
}

func (e CertificateBusyError) Error() string { return ErrCertificateBusy.Error() }
func (e CertificateBusyError) Unwrap() error { return ErrCertificateBusy }

type CertificateHasValidVersionsError struct{ Count int64 }

func (e CertificateHasValidVersionsError) Error() string {
	return ErrCertificateHasValidVersions.Error()
}
func (e CertificateHasValidVersionsError) Unwrap() error { return ErrCertificateHasValidVersions }

type Store interface {
	CreateOrReuse(context.Context, CreateOrReuseCertificateParams) (Certificate, error)
	Get(context.Context, string) (Certificate, error)
	UpdateEnabled(context.Context, UpdateCertificateEnabledParams) (Certificate, bool, error)
	List(context.Context, ListCertificatesParams) ([]Certificate, error)
	Count(context.Context, ListCertificatesParams) (int64, error)
	Summary(context.Context, ListCertificatesParams) (Summary, error)
	LatestValidVersion(context.Context, string) (CertificateVersion, error)
	ListVersions(context.Context, ListVersionsParams) ([]CertificateVersion, error)
	CountVersions(context.Context, string) (int64, error)
	GetVersion(context.Context, string) (CertificateVersion, error)
	ListEvents(context.Context, ListEventsParams) ([]Event, error)
	CountEvents(context.Context, ListEventsParams) (int64, error)
	GetLatestValidMaterial(context.Context, string) (CertificateVersion, error)
	GetLatestValidMaterialForToken(context.Context, string, ApplicationActor) (CertificateVersion, error)
	ApplicationTokenActive(context.Context, ApplicationActor) (bool, error)
	LockApplication(context.Context, string) error
	CountNewCertificates(ctx context.Context, applicationID string, limit int) (int, error)
	CreateIssuingVersion(context.Context, CreateIssuingVersionParams) (CertificateVersion, error)
	EnsureIssuanceJob(context.Context, EnsureIssuanceJobParams) (IssuanceJob, error)
	RevokeCertificateVersion(context.Context, RevokeCertificateVersionParams) (CertificateVersion, bool, error)
	DeleteCertificate(context.Context, DeleteCertificateParams) (Certificate, error)
}

type ApplicationReader interface {
	Get(context.Context, string) (appdomain.Application, error)
	GetByName(context.Context, string) (appdomain.Application, error)
	GetGrant(context.Context, string, string) (appdomain.UserGrant, error)
	ListAccessibleApplicationIDs(context.Context, string) ([]string, error)
	ListVisible(context.Context, string, appdomain.ListApplicationsParams) ([]appdomain.Application, error)
	ListDomainScopes(context.Context, string, storage.ListOptions) ([]appdomain.DomainScope, error)
	ApplicationIssuerAllowed(context.Context, string, string) (bool, error)
}

type IssuerReader interface {
	Get(context.Context, string) (issuerdomain.Issuer, error)
	GetByName(context.Context, string) (issuerdomain.Issuer, error)
	GetActiveDefault(context.Context) (issuerdomain.Issuer, error)
}

type AuditRepository interface {
	Append(context.Context, auditdomain.AppendEventParams) (auditdomain.Event, error)
}

type ServiceConfig struct {
	Repository        Store
	ApplicationReader ApplicationReader
	IssuerReader      IssuerReader
	AuditRepository   AuditRepository
	KeySet            *security.KeySet
	Storage           storage.Beginner
	// MaxNewCertificatesPerDay is the number of certificates that one
	// application may create in 24 hours. 0 means no limit.
	MaxNewCertificatesPerDay int
}

type Service struct {
	repo                     Store
	apps                     ApplicationReader
	issuers                  IssuerReader
	audit                    AuditRepository
	keys                     *security.KeySet
	tx                       storage.Beginner
	maxNewCertificatesPerDay int
	creations                *creationGate
	// db is the open write transaction. It is nil outside withWriteTx.
	db storage.DBTX
}

type Actor struct {
	ID string
	// SessionID is the session that authenticated the user. It is optional.
	SessionID  string
	GlobalRole userdomain.GlobalRole
}

// ApplicationActor is an application that a token authenticated. The service
// checks TokenID and TokenHash again when it writes or reads key material; a
// rotated token keeps its ID but gets a new hash. An empty TokenID skips the
// check.
type ApplicationActor struct {
	ApplicationID string
	TokenID       string
	TokenHash     string
}

type AuditContext struct {
	CorrelationID string
	SourceIP      string
}

// auditIdentity is the identity that a lifecycle mutation records in its
// audit event.
type auditIdentity struct {
	Type    auditdomain.IdentityType
	ID      string
	TokenID string
	Context AuditContext
}

type Criteria struct {
	Domains []string
	KeyType string
	Issuer  string
}

type ListParams struct {
	storage.ListOptions
	ApplicationID  *string
	Application    string
	Domain         string
	Search         string
	Statuses       []Status
	Enabled        *bool
	KeyType        *KeyType
	Issuer         string
	IssuerID       *string
	ExpiresBefore  *time.Time
	NeedsAttention *bool
	Sort           ListSort
}

// SummaryParams selects the certificates of a summary. Application is an
// application ID or name, the same as the list filter.
type SummaryParams struct {
	Application string
}

type EnsureResult struct {
	Certificate Certificate
	Accepted    bool
}

type ListResult struct {
	Certificates []Certificate
	Limit        int
	Offset       int
	Total        int64
}

type VersionListResult struct {
	Versions []CertificateVersion
	Limit    int
	Offset   int
	Total    int64
}

type EventListResult struct {
	Events []Event
	Limit  int
	Offset int
	Total  int64
}

type MaterialResult struct {
	Certificate Certificate
	Version     CertificateVersion
	Material    tlsmaterial.TLSMaterial
}

type MaterialMetadataResult struct {
	Certificate  Certificate
	Version      CertificateVersion
	MaterialETag string
}

type StateError struct {
	Err         error
	Certificate Certificate
	Version     *CertificateVersion
}

type RenewalNotDueError struct {
	Certificate      Certificate
	Version          CertificateVersion
	RenewalNotBefore time.Time
}

func (e RenewalNotDueError) Error() string {
	return ErrRenewalNotDue.Error()
}

func (e RenewalNotDueError) Unwrap() error {
	return ErrRenewalNotDue
}

// RenewalOverlapError reports that a renewal or key rotation would exceed the
// limit of MaxActiveValidVersions valid, not-expired CertificateVersions.
type RenewalOverlapError struct {
	Certificate   Certificate
	ValidVersions []CertificateVersion
}

func (e RenewalOverlapError) Error() string {
	return ErrRenewalOverlapExists.Error()
}

func (e RenewalOverlapError) Unwrap() error {
	return ErrRenewalOverlapExists
}

func (e StateError) Error() string {
	return e.Err.Error()
}

func (e StateError) Unwrap() error {
	return e.Err
}

func NewService(cfg ServiceConfig) *Service {
	return &Service{repo: cfg.Repository, apps: cfg.ApplicationReader, issuers: cfg.IssuerReader, audit: cfg.AuditRepository, keys: cfg.KeySet, tx: cfg.Storage, maxNewCertificatesPerDay: cfg.MaxNewCertificatesPerDay, creations: newCreationGate()}
}

func (s *Service) EnsureForApplicationToken(ctx context.Context, actor ApplicationActor, criteria Criteria, auditCtx AuditContext) (EnsureResult, error) {
	identity := auditIdentity{
		Type:    auditdomain.IdentityTypeApplication,
		ID:      actor.ApplicationID,
		TokenID: actor.TokenID,
		Context: auditCtx,
	}
	return s.ensure(ctx, actor.ApplicationID, criteria, identity, func(txsvc *Service) error {
		app, err := txsvc.lockApplication(ctx, actor.ApplicationID)
		if err != nil {
			return err
		}
		if err := txsvc.requireActiveToken(ctx, actor); err != nil {
			return err
		}
		if systemManagedApplication(app) {
			return ErrSystemManagedResource
		}
		return nil
	})
}

func (s *Service) EnsureForUser(ctx context.Context, actor Actor, applicationID string, criteria Criteria, auditCtx AuditContext) (EnsureResult, error) {
	identity := auditIdentity{Type: auditdomain.IdentityTypeUser, ID: actor.ID, Context: auditCtx}
	return s.ensure(ctx, applicationID, criteria, identity, func(txsvc *Service) error {
		actor, err := txsvc.reloadActor(ctx, actor)
		if err != nil {
			return err
		}
		_, err = txsvc.requireApplicationRole(ctx, actor, applicationID, appdomain.GrantRoleManager, false)
		return err
	})
}

func (s *Service) ListCertificates(ctx context.Context, actor Actor, params ListParams) (ListResult, error) {
	if err := s.ready(); err != nil {
		return ListResult{}, err
	}
	opts, err := storage.NormalizeListOptions(params.ListOptions)
	if err != nil {
		return ListResult{}, ErrInvalidRequest
	}
	base, visible, err := s.listParams(ctx, actor, params)
	if err != nil {
		return ListResult{}, err
	}
	if !visible {
		return ListResult{Limit: opts.Limit, Offset: opts.Offset, Total: 0}, nil
	}
	certs, err := s.repo.List(ctx, base)
	if err != nil {
		return ListResult{}, classifyReadError(err)
	}
	total, err := s.repo.Count(ctx, base)
	if err != nil {
		return ListResult{}, classifyReadError(err)
	}
	if err := s.attachLatestVersions(ctx, certs); err != nil {
		return ListResult{}, err
	}
	return ListResult{Certificates: certs, Limit: opts.Limit, Offset: opts.Offset, Total: total}, nil
}

// CertificateSummary counts the certificates that the actor can see, with the
// same visibility as ListCertificates.
func (s *Service) CertificateSummary(ctx context.Context, actor Actor, params SummaryParams) (Summary, error) {
	if err := s.ready(); err != nil {
		return Summary{}, err
	}
	base, visible, err := s.listParams(ctx, actor, ListParams{Application: params.Application})
	if err != nil {
		return Summary{}, err
	}
	if !visible {
		return emptySummary(), nil
	}
	summary, err := s.repo.Summary(ctx, base)
	if err != nil {
		return Summary{}, classifyReadError(err)
	}
	return summary, nil
}

// emptySummary is the summary of no certificates.
func emptySummary() Summary {
	out := Summary{ByStatus: map[Status]int64{}, ExpiryWeeks: make([]SummaryWeek, SummaryExpiryWeeks)}
	for _, status := range summaryStatuses() {
		out.ByStatus[status] = 0
	}
	now := time.Now().UTC()
	for i := range out.ExpiryWeeks {
		out.ExpiryWeeks[i] = SummaryWeek{StartsAt: now.Add(time.Duration(i) * 7 * 24 * time.Hour)}
	}
	return out
}

func (s *Service) GetCertificate(ctx context.Context, actor Actor, id string) (Certificate, error) {
	cert, err := s.visibleCertificate(ctx, actor, id, roleViewer, false)
	if err != nil {
		return Certificate{}, err
	}
	if cert.DeletedAt != nil || cert.Status == StatusDeleted {
		return Certificate{}, ErrNotFound
	}
	certs := []Certificate{cert}
	if err := s.attachLatestVersions(ctx, certs); err != nil {
		return Certificate{}, err
	}
	return certs[0], nil
}

func (s *Service) GetCertificateForEvents(ctx context.Context, actor Actor, id string) (Certificate, error) {
	return s.visibleCertificate(ctx, actor, id, roleViewer, true)
}

func (s *Service) UpdateCertificateEnabled(ctx context.Context, actor Actor, certificateID string, enabled bool, auditCtx AuditContext) (Certificate, error) {
	var updated Certificate
	err := s.withUserWriteTx(ctx, actor, func(txsvc *Service, actor Actor) error {
		current, err := txsvc.visibleCertificate(ctx, actor, certificateID, roleManager, false)
		if err != nil {
			return err
		}
		app, err := txsvc.apps.Get(ctx, current.ApplicationID)
		if err != nil {
			return ErrNotFound
		}
		if systemManagedApplication(app) {
			return ErrSystemManagedResource
		}
		if current.Enabled == enabled {
			updated = current
			return nil
		}
		var changed bool
		updated, changed, err = txsvc.repo.UpdateEnabled(ctx, UpdateCertificateEnabledParams{ID: certificateID, Enabled: enabled})
		if err != nil {
			return classifyWriteError(err)
		}
		if changed && txsvc.audit != nil {
			action := "certificate_disabled"
			if enabled {
				action = "certificate_enabled"
			}
			_, err = txsvc.audit.Append(ctx, auditdomain.AppendEventParams{
				IdentityType:       auditdomain.IdentityTypeUser,
				IdentityID:         &actor.ID,
				Action:             action,
				TargetType:         "certificate",
				TargetID:           &updated.ID,
				ScopeApplicationID: &updated.ApplicationID,
				ScopeCertificateID: &updated.ID,
				Result:             auditdomain.ResultSuccess,
				CorrelationID:      optionalString(auditCtx.CorrelationID),
				SourceIP:           optionalString(auditCtx.SourceIP),
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	return updated, err
}

func (s *Service) ListVersions(ctx context.Context, actor Actor, certificateID string, opts storage.ListOptions) (VersionListResult, error) {
	cert, err := s.visibleCertificate(ctx, actor, certificateID, roleViewer, false)
	if err != nil {
		return VersionListResult{}, err
	}
	if cert.DeletedAt != nil || cert.Status == StatusDeleted {
		return VersionListResult{}, ErrNotFound
	}
	normalized, err := storage.NormalizeListOptions(opts)
	if err != nil {
		return VersionListResult{}, ErrInvalidRequest
	}
	versions, err := s.repo.ListVersions(ctx, ListVersionsParams{ListOptions: normalized, CertificateID: certificateID})
	if err != nil {
		return VersionListResult{}, classifyReadError(err)
	}
	total, err := s.repo.CountVersions(ctx, certificateID)
	if err != nil {
		return VersionListResult{}, classifyReadError(err)
	}
	return VersionListResult{Versions: versions, Limit: normalized.Limit, Offset: normalized.Offset, Total: total}, nil
}

func (s *Service) ListVersionEvents(ctx context.Context, actor Actor, certificateID, versionID string, opts storage.ListOptions) (EventListResult, error) {
	cert, err := s.visibleCertificate(ctx, actor, certificateID, roleViewer, true)
	if err != nil {
		return EventListResult{}, err
	}
	version, err := s.repo.GetVersion(ctx, versionID)
	if err != nil {
		return EventListResult{}, classifyReadError(err)
	}
	if version.CertificateID != cert.ID {
		return EventListResult{}, ErrNotFound
	}
	normalized, err := storage.NormalizeListOptions(opts)
	if err != nil {
		return EventListResult{}, ErrInvalidRequest
	}
	params := ListEventsParams{ListOptions: normalized, CertificateID: cert.ID, CertificateVersionID: &version.ID}
	events, err := s.repo.ListEvents(ctx, params)
	if err != nil {
		return EventListResult{}, classifyReadError(err)
	}
	total, err := s.repo.CountEvents(ctx, params)
	if err != nil {
		return EventListResult{}, classifyReadError(err)
	}
	return EventListResult{Events: events, Limit: normalized.Limit, Offset: normalized.Offset, Total: total}, nil
}

func (s *Service) MaterialForCriteria(ctx context.Context, actor ApplicationActor, criteria Criteria, _ AuditContext) (MaterialResult, error) {
	normalized, issuer, err := s.normalizeLookupCriteria(ctx, criteria)
	if err != nil {
		return MaterialResult{}, err
	}
	if err := s.requireIssuerAllowed(ctx, actor.ApplicationID, issuer.ID); err != nil {
		return MaterialResult{}, err
	}
	if err := s.requireDomainCoverage(ctx, actor.ApplicationID, normalized.Domains); err != nil {
		return MaterialResult{}, err
	}
	cert, err := s.findCertificate(ctx, actor.ApplicationID, issuer.ID, normalized)
	if err != nil {
		return MaterialResult{}, err
	}
	return s.materialForCertificate(ctx, cert, issuer, actor)
}

func (s *Service) MaterialMetadataForCriteria(ctx context.Context, actor ApplicationActor, criteria Criteria) (MaterialMetadataResult, error) {
	normalized, issuer, err := s.normalizeLookupCriteria(ctx, criteria)
	if err != nil {
		return MaterialMetadataResult{}, err
	}
	if err := s.requireIssuerAllowed(ctx, actor.ApplicationID, issuer.ID); err != nil {
		return MaterialMetadataResult{}, err
	}
	if err := s.requireDomainCoverage(ctx, actor.ApplicationID, normalized.Domains); err != nil {
		return MaterialMetadataResult{}, err
	}
	cert, err := s.findCertificate(ctx, actor.ApplicationID, issuer.ID, normalized)
	if err != nil {
		return MaterialMetadataResult{}, err
	}
	return s.materialMetadataForCertificate(ctx, cert, actor)
}

func (s *Service) MaterialForID(ctx context.Context, actor Actor, certificateID string, _ AuditContext) (MaterialResult, error) {
	cert, err := s.visibleCertificate(ctx, actor, certificateID, roleCertificateReader, false)
	if err != nil {
		return MaterialResult{}, err
	}
	issuer, err := s.issuers.Get(ctx, cert.IssuerID)
	if err != nil {
		return MaterialResult{}, classifyReadError(err)
	}
	return s.materialForCertificate(ctx, cert, issuer, ApplicationActor{})
}

func (s *Service) MaterialForVersionID(ctx context.Context, actor Actor, certificateID, versionID string, _ AuditContext) (MaterialResult, error) {
	cert, err := s.visibleCertificate(ctx, actor, certificateID, roleCertificateReader, false)
	if err != nil {
		return MaterialResult{}, err
	}
	version, err := s.repo.GetVersion(ctx, versionID)
	if err != nil {
		return MaterialResult{}, classifyReadError(err)
	}
	if version.CertificateID != cert.ID {
		return MaterialResult{}, ErrNotFound
	}
	issuer, err := s.issuers.Get(ctx, cert.IssuerID)
	if err != nil {
		return MaterialResult{}, classifyReadError(err)
	}
	privateKey, err := s.decryptPrivateKey(version)
	if err != nil {
		return MaterialResult{}, ErrCertificateServiceUnavailable
	}
	material, ok := buildMaterial(cert, issuer, version, privateKey)
	if !ok || !versionDownloadable(version) {
		return MaterialResult{}, StateError{Err: ErrCertificateNoActiveVersion, Certificate: cert, Version: &version}
	}
	return MaterialResult{Certificate: cert, Version: version, Material: material}, nil
}

func (s *Service) MaterialMetadataForID(ctx context.Context, actor Actor, certificateID string) (MaterialMetadataResult, error) {
	cert, err := s.visibleCertificate(ctx, actor, certificateID, roleCertificateReader, false)
	if err != nil {
		return MaterialMetadataResult{}, err
	}
	return s.materialMetadataForCertificate(ctx, cert, ApplicationActor{})
}

func (s *Service) MaterialMetadataForVersionID(ctx context.Context, actor Actor, certificateID, versionID string) (MaterialMetadataResult, error) {
	cert, err := s.visibleCertificate(ctx, actor, certificateID, roleCertificateReader, false)
	if err != nil {
		return MaterialMetadataResult{}, err
	}
	version, err := s.repo.GetVersion(ctx, versionID)
	if err != nil {
		return MaterialMetadataResult{}, classifyReadError(err)
	}
	if version.CertificateID != cert.ID {
		return MaterialMetadataResult{}, ErrNotFound
	}
	if !versionDownloadable(version) || version.MaterialETag == nil || *version.MaterialETag == "" {
		return MaterialMetadataResult{}, StateError{Err: ErrCertificateNoActiveVersion, Certificate: cert, Version: &version}
	}
	return MaterialMetadataResult{Certificate: cert, Version: version, MaterialETag: *version.MaterialETag}, nil
}

func (s *Service) StartLifecycle(ctx context.Context, actor Actor, certificateID string, reason IssuanceReason, auditCtx AuditContext) (CertificateVersion, error) {
	var version CertificateVersion
	err := s.withUserWriteTx(ctx, actor, func(txsvc *Service, actor Actor) error {
		cert, err := txsvc.visibleCertificate(ctx, actor, certificateID, roleManager, false)
		if err != nil {
			return err
		}
		app, err := txsvc.apps.Get(ctx, cert.ApplicationID)
		if err != nil {
			return ErrNotFound
		}
		if systemManagedApplication(app) {
			return ErrSystemManagedResource
		}
		// A disabled application cannot create certificates, so a user must not
		// get new versions of the existing ones either. The automatic renewal
		// goes on, because it would otherwise stop without notice.
		if app.Status != appdomain.StatusActive {
			return ErrApplicationDisabled
		}
		if cert.Status == StatusDeleted {
			return ErrNotFound
		}
		if !cert.Enabled {
			return StateError{Err: ErrCertificateDisabled, Certificate: cert}
		}
		// Disabled issuers cannot issue. Check before any version or job is
		// created, also when a renewal version already exists.
		issuer, err := txsvc.issuers.Get(ctx, cert.IssuerID)
		if err != nil {
			return classifyReadError(err)
		}
		if issuer.Status != issuerdomain.StatusActive {
			return ErrIssuerDisabled
		}
		if err := txsvc.requireIssuerAllowed(ctx, cert.ApplicationID, issuer.ID); err != nil {
			return err
		}
		if err := txsvc.requireDomainCoverage(ctx, cert.ApplicationID, cert.NormalizedSANs); err != nil {
			return err
		}
		hasActiveVersion := true
		if _, err := txsvc.repo.GetLatestValidMaterial(ctx, cert.ID); err != nil {
			if !errors.Is(err, storage.ErrNoRows) {
				return classifyReadError(err)
			}
			hasActiveVersion = false
		}
		if (reason == IssuanceReasonRenewal || reason == IssuanceReasonKeyRotation) && !hasActiveVersion {
			return StateError{Err: ErrCertificateNoActiveVersion, Certificate: cert}
		}
		if reason == IssuanceReasonReissue && hasActiveVersion {
			return ErrConflict
		}
		if reason == IssuanceReasonReissue && cert.HasIssuingVersion {
			return ErrConflict
		}
		if reason == IssuanceReasonReissue {
			if _, ok, err := txsvc.latestIssuingVersion(ctx, certificateID); err != nil {
				return err
			} else if ok {
				return ErrConflict
			}
		}
		if reason == IssuanceReasonRenewal {
			existing, ok, err := txsvc.latestIssuingVersion(ctx, certificateID)
			if err != nil {
				return err
			}
			if ok {
				if existing.Reason != IssuanceReasonRenewal {
					return ErrConflict
				}
				version = existing
				_, err = txsvc.repo.EnsureIssuanceJob(ctx, EnsureIssuanceJobParams{
					CertificateID:        cert.ID,
					CertificateVersionID: &version.ID,
					Reason:               JobReasonRenewal,
					NextRunAt:            time.Now().UTC(),
				})
				if err != nil {
					return classifyWriteError(err)
				}
				return nil
			}
			if err := txsvc.requireRenewalWindow(ctx, cert, issuer); err != nil {
				return err
			}
		}
		if reason == IssuanceReasonRenewal || reason == IssuanceReasonKeyRotation {
			if err := txsvc.requireOverlapCapacity(ctx, cert); err != nil {
				return err
			}
		}
		versionID, err := storage.NewUUID()
		if err != nil {
			return err
		}
		version, err = txsvc.repo.CreateIssuingVersion(ctx, CreateIssuingVersionParams{ID: versionID, CertificateID: certificateID, Reason: reason})
		if err != nil {
			if errors.Is(err, storage.ErrNoRows) {
				if refreshed, getErr := txsvc.repo.Get(ctx, certificateID); getErr == nil && !refreshed.Enabled {
					return StateError{Err: ErrCertificateDisabled, Certificate: refreshed}
				}
			}
			return classifyWriteError(err)
		}
		if version.Reason != reason {
			return ErrConflict
		}
		jobReason := JobReasonRenewal
		if reason == IssuanceReasonKeyRotation {
			jobReason = JobReasonKeyRotation
		} else if reason == IssuanceReasonReissue {
			jobReason = JobReasonReissue
		}
		_, err = txsvc.repo.EnsureIssuanceJob(ctx, EnsureIssuanceJobParams{
			CertificateID:        cert.ID,
			CertificateVersionID: &version.ID,
			Reason:               jobReason,
			NextRunAt:            time.Now().UTC(),
		})
		if err != nil {
			return classifyWriteError(err)
		}
		if version.ID != versionID {
			// An in-progress version with the same reason was returned; this
			// request changed nothing, so it writes no audit event.
			return nil
		}
		return txsvc.appendLifecycleStartedAudit(ctx, auditIdentity{Type: auditdomain.IdentityTypeUser, ID: actor.ID, Context: auditCtx}, cert, version)
	})
	return version, err
}

func (s *Service) RevokeCertificateVersion(ctx context.Context, actor Actor, certificateID, versionID string, reason RevocationReason, auditCtx AuditContext) (CertificateVersion, error) {
	var version CertificateVersion
	err := s.withUserWriteTx(ctx, actor, func(txsvc *Service, actor Actor) error {
		current, err := txsvc.visibleCertificate(ctx, actor, certificateID, roleManager, false)
		if err != nil {
			return err
		}
		app, err := txsvc.apps.Get(ctx, current.ApplicationID)
		if err != nil {
			return ErrNotFound
		}
		if systemManagedApplication(app) {
			return ErrSystemManagedResource
		}
		var revoked bool
		version, revoked, err = txsvc.repo.RevokeCertificateVersion(ctx, RevokeCertificateVersionParams{
			CertificateID:        certificateID,
			CertificateVersionID: versionID,
			Reason:               reason,
			RevokedByUserID:      actor.ID,
		})
		if err != nil {
			return classifyWriteError(err)
		}
		if _, err := txsvc.repo.EnsureIssuanceJob(ctx, EnsureIssuanceJobParams{
			CertificateID:        current.ID,
			CertificateVersionID: &version.ID,
			Reason:               JobReasonRevocationRetry,
			NextRunAt:            time.Now().UTC(),
		}); err != nil {
			return classifyWriteError(err)
		}
		action := "certificate_revoked"
		if !revoked {
			// A repeated request on a locally revoked version retries ACME
			// revocation only while it is pending or failed. Otherwise it is
			// an idempotent success and writes no audit event.
			if version.IssuerRevocationStatus == nil || (*version.IssuerRevocationStatus != IssuerRevocationPending && *version.IssuerRevocationStatus != IssuerRevocationFailed) {
				return nil
			}
			action = "certificate_revocation_retried"
		}
		revocationReason := reason
		if version.RevocationReason != nil {
			revocationReason = *version.RevocationReason
		}
		metadata := map[string]any{
			"certificate_version_id": version.ID,
			"version":                version.Version,
			"revocation_reason":      string(revocationReason),
		}
		if version.IssuerRevocationStatus != nil {
			metadata["issuer_revocation_status"] = string(*version.IssuerRevocationStatus)
		}
		return txsvc.appendCertificateAudit(ctx, auditIdentity{Type: auditdomain.IdentityTypeUser, ID: actor.ID, Context: auditCtx}, action, "certificate_version", version.ID, current, metadata)
	})
	return version, err
}

func (s *Service) DeleteCertificate(ctx context.Context, actor Actor, certificateID string, force bool, auditCtx *AuditContext) error {
	return s.withUserWriteTx(ctx, actor, func(txsvc *Service, actor Actor) error {
		cert, err := txsvc.visibleCertificate(ctx, actor, certificateID, roleManager, false)
		if err != nil {
			return err
		}
		app, err := txsvc.apps.Get(ctx, cert.ApplicationID)
		if err != nil {
			return ErrNotFound
		}
		if systemManagedApplication(app) {
			return ErrSystemManagedResource
		}
		deleted, err := txsvc.repo.DeleteCertificate(ctx, DeleteCertificateParams{ID: certificateID, Force: force})
		if err != nil {
			return classifyWriteError(err)
		}
		if txsvc.audit != nil {
			metadata, _ := json.Marshal(map[string]any{
				"application_id":  deleted.ApplicationID,
				"certificate_id":  deleted.ID,
				"force":           force,
				"issuer_id":       deleted.IssuerID,
				"key_type":        deleted.KeyType,
				"normalized_sans": deleted.NormalizedSANs,
				"version_count":   deleted.VersionCount,
			})
			params := auditdomain.AppendEventParams{
				IdentityType:       auditdomain.IdentityTypeUser,
				IdentityID:         &actor.ID,
				Action:             "certificate_deleted",
				TargetType:         "certificate",
				TargetID:           &deleted.ID,
				ScopeApplicationID: &deleted.ApplicationID,
				Result:             auditdomain.ResultSuccess,
				Metadata:           metadata,
			}
			if auditCtx != nil {
				params.CorrelationID = optionalString(auditCtx.CorrelationID)
				params.SourceIP = optionalString(auditCtx.SourceIP)
			}
			if _, err := txsvc.audit.Append(ctx, params); err != nil {
				return classifyWriteError(err)
			}
		}
		return nil
	})
}

// ensure creates or reuses a certificate. authorize runs first in the write
// transaction, because the access of the caller can end after the request was
// authenticated. It also locks the application.
func (s *Service) ensure(ctx context.Context, applicationID string, criteria Criteria, identity auditIdentity, authorize func(*Service) error) (EnsureResult, error) {
	// The ID of a token's identity is its application, so many tokens of one
	// application do not get many turns.
	leave, err := s.creations.enter(ctx, identity.ID)
	if err != nil {
		return EnsureResult{}, err
	}
	defer leave()
	var result EnsureResult
	err = s.withWriteTx(ctx, func(txsvc *Service) error {
		if err := authorize(txsvc); err != nil {
			return err
		}
		normalized, issuer, err := txsvc.normalizeCriteria(ctx, criteria)
		if err != nil {
			return err
		}
		if err := txsvc.requireIssuerAllowed(ctx, applicationID, issuer.ID); err != nil {
			return err
		}
		if err := txsvc.requireDomainCoverage(ctx, applicationID, normalized.Domains); err != nil {
			return err
		}
		if err := txsvc.requireNewCertificateQuota(ctx, applicationID, issuer.ID, normalized); err != nil {
			return err
		}
		certificateID, err := storage.NewUUID()
		if err != nil {
			return err
		}
		cert, err := txsvc.repo.CreateOrReuse(ctx, CreateOrReuseCertificateParams{
			ID:             certificateID,
			ApplicationID:  applicationID,
			IssuerID:       issuer.ID,
			NormalizedSANs: normalized.Domains,
			KeyType:        KeyType(normalized.KeyType),
			Status:         StatusPending,
		})
		if err != nil {
			return classifyWriteError(err)
		}
		result.Certificate = cert
		created := cert.ID == certificateID
		started, err := txsvc.startInitialIssuance(ctx, cert, &result)
		if err != nil {
			return err
		}
		switch {
		case created:
			metadata := map[string]any{
				"normalized_sans": cert.NormalizedSANs,
				"key_type":        string(cert.KeyType),
				"issuer_id":       cert.IssuerID,
			}
			if started != nil {
				metadata["certificate_version_id"] = started.ID
				metadata["issuance_reason"] = string(started.Reason)
			}
			return txsvc.appendCertificateAudit(ctx, identity, "certificate_created", "certificate", cert.ID, cert, metadata)
		case started != nil:
			return txsvc.appendLifecycleStartedAudit(ctx, identity, cert, *started)
		}
		return nil
	})
	return result, err
}

// requireNewCertificateQuota refuses a new certificate when the application
// created too many of them in the last 24 hours. All applications share the
// limits of the CA account, so one application must not use them up.
func (s *Service) requireNewCertificateQuota(ctx context.Context, applicationID, issuerID string, normalized certcriteria.Normalized) error {
	if s.maxNewCertificatesPerDay <= 0 {
		return nil
	}
	created, err := s.repo.CountNewCertificates(ctx, applicationID, s.maxNewCertificatesPerDay)
	if err != nil {
		return classifyReadError(err)
	}
	if created < s.maxNewCertificatesPerDay {
		return nil
	}
	// The limit does not refuse a certificate that already exists.
	_, err = s.findCertificate(ctx, applicationID, issuerID, normalized)
	if errors.Is(err, ErrNotFound) {
		return ErrTooManyNewCertificates
	}
	return err
}

// startInitialIssuance creates or reuses the initial issuing version and its
// job for an ensured Certificate. It returns the version only when this call
// created it.
func (s *Service) startInitialIssuance(ctx context.Context, cert Certificate, result *EnsureResult) (*CertificateVersion, error) {
	if !cert.Enabled {
		return nil, nil
	}
	if cert.Status == StatusFailed || cert.Status == StatusRevoked || cert.Status == StatusReady || cert.Status == StatusDeleted {
		return nil, nil
	}
	versionID, err := storage.NewUUID()
	if err != nil {
		return nil, err
	}
	version, err := s.repo.CreateIssuingVersion(ctx, CreateIssuingVersionParams{
		ID:            versionID,
		CertificateID: cert.ID,
		Reason:        IssuanceReasonInitialIssue,
	})
	if err != nil {
		if errors.Is(err, storage.ErrNoRows) {
			if refreshed, getErr := s.repo.Get(ctx, cert.ID); getErr == nil && !refreshed.Enabled {
				result.Certificate = refreshed
				return nil, nil
			}
		}
		return nil, classifyWriteError(err)
	}
	_, err = s.repo.EnsureIssuanceJob(ctx, EnsureIssuanceJobParams{
		CertificateID:        cert.ID,
		CertificateVersionID: &version.ID,
		Reason:               JobReasonInitialIssue,
		NextRunAt:            time.Now().UTC(),
	})
	if err != nil {
		return nil, classifyWriteError(err)
	}
	result.Accepted = true
	updated, err := s.repo.Get(ctx, cert.ID)
	if err == nil {
		result.Certificate = updated
	}
	if version.ID != versionID {
		return nil, nil
	}
	return &version, nil
}

// appendLifecycleStartedAudit records the start of a new issuing
// CertificateVersion. Reissue and initial issuance use
// certificate_issuance_started; the spec has no separate reissue action.
func (s *Service) appendLifecycleStartedAudit(ctx context.Context, identity auditIdentity, cert Certificate, version CertificateVersion) error {
	action := "certificate_issuance_started"
	switch version.Reason {
	case IssuanceReasonRenewal:
		action = "certificate_renewal_started"
	case IssuanceReasonKeyRotation:
		action = "certificate_key_rotation_started"
	}
	return s.appendCertificateAudit(ctx, identity, action, "certificate_version", version.ID, cert, map[string]any{
		"certificate_version_id": version.ID,
		"version":                version.Version,
		"issuance_reason":        string(version.Reason),
	})
}

// appendCertificateAudit appends a successful certificate audit event. Callers
// run it inside the mutation transaction, so an audit failure rolls back the
// mutation. metadata must hold only non-secret values.
func (s *Service) appendCertificateAudit(ctx context.Context, identity auditIdentity, action, targetType, targetID string, cert Certificate, metadata map[string]any) error {
	if s.audit == nil {
		return nil
	}
	if identity.TokenID != "" {
		metadata["application_token_id"] = identity.TokenID
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	params := auditdomain.AppendEventParams{
		IdentityType:       identity.Type,
		IdentityID:         optionalString(identity.ID),
		Action:             action,
		TargetType:         targetType,
		TargetID:           &targetID,
		ScopeApplicationID: &cert.ApplicationID,
		ScopeCertificateID: &cert.ID,
		Result:             auditdomain.ResultSuccess,
		CorrelationID:      optionalString(identity.Context.CorrelationID),
		SourceIP:           optionalString(identity.Context.SourceIP),
		Metadata:           encoded,
	}
	if _, err := s.audit.Append(ctx, params); err != nil {
		return classifyWriteError(err)
	}
	return nil
}

func (s *Service) latestIssuingVersion(ctx context.Context, certificateID string) (CertificateVersion, bool, error) {
	versions, err := s.repo.ListVersions(ctx, ListVersionsParams{CertificateID: certificateID, ListOptions: storage.ListOptions{Limit: 1}})
	if err != nil {
		return CertificateVersion{}, false, classifyReadError(err)
	}
	if len(versions) == 0 || versions[0].Status != VersionStatusIssuing {
		return CertificateVersion{}, false, nil
	}
	return versions[0], true, nil
}

func (s *Service) requireRenewalWindow(ctx context.Context, cert Certificate, issuer issuerdomain.Issuer) error {
	version, err := s.repo.GetLatestValidMaterial(ctx, cert.ID)
	if err != nil {
		if errors.Is(err, storage.ErrNoRows) {
			return StateError{Err: ErrCertificateNoActiveVersion, Certificate: cert}
		}
		return classifyReadError(err)
	}
	if version.NotAfter == nil {
		return nil
	}
	notBefore := renewalNotBefore(*version.NotAfter, issuer)
	if time.Now().UTC().Before(notBefore) {
		return RenewalNotDueError{Certificate: cert, Version: version, RenewalNotBefore: notBefore}
	}
	return nil
}

// requireOverlapCapacity rejects a new renewal or key rotation when the
// Certificate already has MaxActiveValidVersions valid, not-expired
// CertificateVersions. It uses the same criteria as the
// certificate_versions_valid_overlap database trigger.
func (s *Service) requireOverlapCapacity(ctx context.Context, cert Certificate) error {
	versions, err := s.repo.ListVersions(ctx, ListVersionsParams{CertificateID: cert.ID, ListOptions: storage.ListOptions{Limit: storage.MaxListLimit}})
	if err != nil {
		return classifyReadError(err)
	}
	now := time.Now().UTC()
	var active []CertificateVersion
	for _, version := range versions {
		if version.Status == VersionStatusValid && version.NotAfter != nil && version.NotAfter.After(now) {
			active = append(active, version)
		}
	}
	if len(active) >= MaxActiveValidVersions {
		return RenewalOverlapError{Certificate: cert, ValidVersions: active}
	}
	return nil
}

func normalizeNames(in Criteria) (certcriteria.Normalized, error) {
	if len(in.Domains) > certcriteria.MaxDomains {
		return certcriteria.Normalized{}, ErrInvalidRequest
	}
	return certcriteria.Normalize(certcriteria.Criteria{Domains: in.Domains, KeyType: in.KeyType, Issuer: in.Issuer})
}

func (s *Service) normalizeCriteria(ctx context.Context, in Criteria) (certcriteria.Normalized, issuerdomain.Issuer, error) {
	normalized, err := normalizeNames(in)
	if err != nil {
		return certcriteria.Normalized{}, issuerdomain.Issuer{}, ErrInvalidRequest
	}
	issuer, err := s.selectIssuer(ctx, normalized.Issuer)
	if err != nil {
		return certcriteria.Normalized{}, issuerdomain.Issuer{}, err
	}
	return normalized, issuer, nil
}

// normalizeLookupCriteria resolves criteria for material lookups. Unlike
// normalizeCriteria, a named issuer may be disabled: disabling an issuer stops
// new issuance, but existing valid material stays available until it expires.
func (s *Service) normalizeLookupCriteria(ctx context.Context, in Criteria) (certcriteria.Normalized, issuerdomain.Issuer, error) {
	normalized, err := normalizeNames(in)
	if err != nil {
		return certcriteria.Normalized{}, issuerdomain.Issuer{}, ErrInvalidRequest
	}
	issuer, err := s.lookupIssuer(ctx, normalized.Issuer)
	if err != nil {
		return certcriteria.Normalized{}, issuerdomain.Issuer{}, err
	}
	return normalized, issuer, nil
}

// lookupIssuer accepts a named issuer of any status. An omitted issuer still
// needs the active default issuer, as in selectIssuer.
func (s *Service) lookupIssuer(ctx context.Context, name string) (issuerdomain.Issuer, error) {
	if name == "" {
		return s.selectIssuer(ctx, name)
	}
	issuer, err := s.issuers.GetByName(ctx, name)
	if err != nil {
		return issuerdomain.Issuer{}, ErrInvalidRequest
	}
	return issuer, nil
}

func (s *Service) selectIssuer(ctx context.Context, name string) (issuerdomain.Issuer, error) {
	if name != "" {
		issuer, err := s.issuers.GetByName(ctx, name)
		if err != nil || issuer.Status != issuerdomain.StatusActive {
			return issuerdomain.Issuer{}, ErrInvalidRequest
		}
		return issuer, nil
	}
	issuer, err := s.issuers.GetActiveDefault(ctx)
	if err != nil {
		return issuerdomain.Issuer{}, ErrIssuerNotConfigured
	}
	if issuer.Status != issuerdomain.StatusActive {
		return issuerdomain.Issuer{}, ErrIssuerNotConfigured
	}
	return issuer, nil
}

// listParams resolves the names in params. visible is false when the actor can
// see no application that matches; every other filter is still validated, so
// the answer to an invalid request does not depend on hidden applications.
func (s *Service) listParams(ctx context.Context, actor Actor, params ListParams) (out ListCertificatesParams, visible bool, err error) {
	out = ListCertificatesParams{
		ListOptions:    params.ListOptions,
		Statuses:       params.Statuses,
		Search:         params.Search,
		NeedsAttention: params.NeedsAttention,
		Sort:           params.Sort,
	}
	if params.Enabled != nil {
		out.Enabled = params.Enabled
	}
	if params.KeyType != nil {
		out.KeyType = params.KeyType
	}
	if params.ExpiresBefore != nil {
		out.ExpiresBefore = params.ExpiresBefore
	}
	if params.ApplicationID != nil {
		out.ApplicationID = params.ApplicationID
	}
	visible = true
	if !actor.admin() {
		if visible, err = s.limitToVisibleApplications(ctx, actor, params.Application, &out); err != nil {
			return ListCertificatesParams{}, false, err
		}
	} else if params.Application != "" && out.ApplicationID == nil {
		app, err := s.applicationBySelector(ctx, params.Application)
		if err != nil {
			return ListCertificatesParams{}, false, err
		}
		out.ApplicationID = &app.ID
	}
	if params.IssuerID != nil {
		out.IssuerID = params.IssuerID
	}
	if params.Issuer != "" && out.IssuerID == nil {
		issuer, err := s.issuers.GetByName(ctx, params.Issuer)
		if err != nil && !actor.admin() && errors.Is(err, storage.ErrNoRows) {
			// Only admins can list issuers. An ID that no issuer has gives a
			// user the same answer as an issuer without visible certificates.
			issuer.ID, err = storage.NewUUID()
		}
		if err != nil {
			return ListCertificatesParams{}, false, ErrInvalidRequest
		}
		out.IssuerID = &issuer.ID
	}
	if params.Domain != "" {
		normalized, err := storage.NormalizeCertificateIdentifier(params.Domain)
		if err != nil {
			return ListCertificatesParams{}, false, ErrInvalidRequest
		}
		out.NormalizedSANs = []string{normalized}
	}
	// The repository validates again; this check maps every invalid filter
	// to ErrInvalidRequest (400) before a query runs.
	if err := validateList(&out); err != nil {
		return ListCertificatesParams{}, false, ErrInvalidRequest
	}
	return out, visible, nil
}

// limitToVisibleApplications restricts the filter to the applications that the
// user has a grant on. It returns false for an unknown application and for one
// without a grant, so a user cannot find out which hidden applications exist.
func (s *Service) limitToVisibleApplications(ctx context.Context, actor Actor, selector string, out *ListCertificatesParams) (bool, error) {
	ids, err := s.apps.ListAccessibleApplicationIDs(ctx, actor.ID)
	if err != nil {
		return false, classifyReadError(err)
	}
	if out.ApplicationID == nil && selector == "" {
		out.ApplicationIDs = ids
		return len(ids) > 0, nil
	}
	if out.ApplicationID == nil && storage.ValidateUUID(selector, "application_id") == nil {
		out.ApplicationID = &selector
	}
	if out.ApplicationID != nil {
		return slices.Contains(ids, *out.ApplicationID), nil
	}
	if storage.ValidateMachineName(selector, "application_name") != nil {
		return false, ErrInvalidRequest
	}
	apps, err := s.apps.ListVisible(ctx, actor.ID, appdomain.ListApplicationsParams{
		ListOptions: storage.ListOptions{Limit: storage.MaxListLimit},
		Search:      selector,
	})
	if err != nil {
		return false, classifyReadError(err)
	}
	for _, app := range apps {
		if app.Name == selector {
			out.ApplicationID = &app.ID
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) attachLatestVersions(ctx context.Context, certs []Certificate) error {
	for i := range certs {
		version, err := s.repo.LatestValidVersion(ctx, certs[i].ID)
		if err != nil {
			if errors.Is(err, storage.ErrNoRows) {
				continue
			}
			return classifyReadError(err)
		}
		certs[i].LatestVersion = &version
	}
	return nil
}

func (s *Service) applicationBySelector(ctx context.Context, selector string) (appdomain.Application, error) {
	if storage.ValidateUUID(selector, "application_id") == nil {
		app, err := s.apps.Get(ctx, selector)
		if err != nil {
			return appdomain.Application{}, ErrNotFound
		}
		return app, nil
	}
	app, err := s.apps.GetByName(ctx, selector)
	if err != nil {
		return appdomain.Application{}, ErrInvalidRequest
	}
	return app, nil
}

func (s *Service) findCertificate(ctx context.Context, applicationID, issuerID string, normalized certcriteria.Normalized) (Certificate, error) {
	params := ListCertificatesParams{
		ListOptions:    storage.ListOptions{Limit: 1},
		ApplicationID:  &applicationID,
		IssuerID:       &issuerID,
		KeyType:        ptr(KeyType(normalized.KeyType)),
		NormalizedSANs: normalized.Domains,
	}
	certs, err := s.repo.List(ctx, params)
	if err != nil {
		return Certificate{}, classifyReadError(err)
	}
	if len(certs) == 0 {
		return Certificate{}, ErrNotFound
	}
	return certs[0], nil
}

// materialForCertificate returns the newest valid material. token is the zero
// value when a user reads the material.
func (s *Service) materialForCertificate(ctx context.Context, cert Certificate, issuer issuerdomain.Issuer, token ApplicationActor) (MaterialResult, error) {
	version, err := s.latestMaterialVersion(ctx, cert, token)
	if err != nil {
		return MaterialResult{}, err
	}
	privateKey, err := s.decryptPrivateKey(version)
	if err != nil {
		return MaterialResult{}, ErrCertificateServiceUnavailable
	}
	material, ok := buildMaterial(cert, issuer, version, privateKey)
	if !ok {
		return MaterialResult{}, s.materialStateError(ctx, cert)
	}
	return MaterialResult{Certificate: cert, Version: version, Material: material}, nil
}

func (s *Service) materialMetadataForCertificate(ctx context.Context, cert Certificate, token ApplicationActor) (MaterialMetadataResult, error) {
	version, err := s.latestMaterialVersion(ctx, cert, token)
	if err != nil {
		return MaterialMetadataResult{}, err
	}
	if version.MaterialETag == nil || *version.MaterialETag == "" {
		return MaterialMetadataResult{}, s.materialStateError(ctx, cert)
	}
	return MaterialMetadataResult{Certificate: cert, Version: version, MaterialETag: *version.MaterialETag}, nil
}

// latestMaterialVersion returns the newest valid material. One statement reads
// it and checks the application token, so a token that was revoked never reads a
// key that was stored later.
func (s *Service) latestMaterialVersion(ctx context.Context, cert Certificate, token ApplicationActor) (CertificateVersion, error) {
	if cert.Status == StatusDeleted || cert.DeletedAt != nil {
		return CertificateVersion{}, ErrNotFound
	}
	if token.TokenID == "" {
		version, err := s.repo.GetLatestValidMaterial(ctx, cert.ID)
		if err != nil {
			return CertificateVersion{}, s.materialStateError(ctx, cert)
		}
		return version, nil
	}
	version, err := s.repo.GetLatestValidMaterialForToken(ctx, cert.ID, token)
	if err != nil {
		if err := s.requireActiveToken(ctx, token); err != nil {
			return CertificateVersion{}, err
		}
		return CertificateVersion{}, s.materialStateError(ctx, cert)
	}
	return version, nil
}

func (s *Service) enqueueRenewalIfDue(ctx context.Context, cert Certificate, issuer issuerdomain.Issuer, version CertificateVersion) error {
	if !cert.Enabled || issuer.Status != issuerdomain.StatusActive || version.NotAfter == nil {
		return nil
	}
	if time.Now().UTC().Before(renewalNotBefore(*version.NotAfter, issuer)) {
		return nil
	}
	if err := s.requireIssuerAllowed(ctx, cert.ApplicationID, issuer.ID); err != nil {
		return nil
	}
	if err := s.requireDomainCoverage(ctx, cert.ApplicationID, cert.NormalizedSANs); err != nil {
		return nil
	}
	issuing, ok, err := s.latestIssuingVersion(ctx, cert.ID)
	if err != nil || (ok && issuing.Reason != IssuanceReasonRenewal) {
		return err
	}
	if ok {
		_, err = s.repo.EnsureIssuanceJob(ctx, EnsureIssuanceJobParams{
			CertificateID:        cert.ID,
			CertificateVersionID: &issuing.ID,
			Reason:               JobReasonRenewal,
			NextRunAt:            time.Now().UTC(),
		})
		return err
	}
	renewal, err := s.repo.CreateIssuingVersion(ctx, CreateIssuingVersionParams{CertificateID: cert.ID, Reason: IssuanceReasonRenewal})
	if err != nil {
		return err
	}
	if renewal.Reason != IssuanceReasonRenewal {
		return ErrConflict
	}
	_, err = s.repo.EnsureIssuanceJob(ctx, EnsureIssuanceJobParams{
		CertificateID:        cert.ID,
		CertificateVersionID: &renewal.ID,
		Reason:               JobReasonRenewal,
		NextRunAt:            time.Now().UTC(),
	})
	return err
}

func (s *Service) enqueueRenewalRecovery(ctx context.Context, cert Certificate, issuer issuerdomain.Issuer) error {
	if !cert.Enabled || issuer.Status != issuerdomain.StatusActive || cert.Status == StatusRevoked || cert.Status == StatusFailed || cert.Status == StatusDeleted || cert.DeletedAt != nil {
		return nil
	}
	if err := s.requireIssuerAllowed(ctx, cert.ApplicationID, issuer.ID); err != nil {
		return nil
	}
	if err := s.requireDomainCoverage(ctx, cert.ApplicationID, cert.NormalizedSANs); err != nil {
		return nil
	}
	issuing, ok, err := s.latestIssuingVersion(ctx, cert.ID)
	if err != nil || (ok && issuing.Reason != IssuanceReasonRenewal) {
		return err
	}
	if ok {
		_, err = s.repo.EnsureIssuanceJob(ctx, EnsureIssuanceJobParams{
			CertificateID:        cert.ID,
			CertificateVersionID: &issuing.ID,
			Reason:               JobReasonRenewal,
			NextRunAt:            time.Now().UTC(),
		})
		return err
	}
	renewal, err := s.repo.CreateIssuingVersion(ctx, CreateIssuingVersionParams{CertificateID: cert.ID, Reason: IssuanceReasonRenewal})
	if err != nil {
		return err
	}
	if renewal.Reason != IssuanceReasonRenewal {
		return ErrConflict
	}
	_, err = s.repo.EnsureIssuanceJob(ctx, EnsureIssuanceJobParams{
		CertificateID:        cert.ID,
		CertificateVersionID: &renewal.ID,
		Reason:               JobReasonRenewal,
		NextRunAt:            time.Now().UTC(),
	})
	return err
}

func (s *Service) materialStateError(ctx context.Context, cert Certificate) error {
	if cert.Status == StatusFailed {
		return StateError{Err: ErrCertificateIssuanceFailed, Certificate: cert}
	}
	versions, err := s.repo.ListVersions(ctx, ListVersionsParams{CertificateID: cert.ID, ListOptions: storage.ListOptions{Limit: 1}})
	if err == nil && len(versions) > 0 {
		latest := versions[0]
		if latest.Status == VersionStatusIssuing {
			return StateError{Err: ErrCertificateNotReady, Certificate: cert, Version: &latest}
		}
		if latest.Status == VersionStatusFailed {
			return StateError{Err: ErrCertificateIssuanceFailed, Certificate: cert, Version: &latest}
		}
		return StateError{Err: ErrCertificateNoActiveVersion, Certificate: cert, Version: &latest}
	}
	return StateError{Err: ErrCertificateNoActiveVersion, Certificate: cert}
}

func (s *Service) decryptPrivateKey(version CertificateVersion) (string, error) {
	if s.keys == nil || version.PrivateKeyPEMEncrypted == nil {
		return "", errors.New("private key unavailable")
	}
	plaintext, err := s.keys.OpenDatabaseValue(*version.PrivateKeyPEMEncrypted, certificatePrivateKeyAAD(version.ID))
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

// AuditPrivateKeyRead records a private_key_read event. tokenID is the
// application token of an application identity; it is empty for users.
func (s *Service) AuditPrivateKeyRead(ctx context.Context, identityType auditdomain.IdentityType, identityID, tokenID string, cert Certificate, version CertificateVersion, auditCtx AuditContext) error {
	if s.audit == nil {
		return nil
	}
	fields := map[string]any{
		"certificate_version_id": version.ID,
		"version":                version.Version,
		"material_etag":          deref(version.MaterialETag),
	}
	if tokenID != "" {
		fields["application_token_id"] = tokenID
	}
	metadata, _ := json.Marshal(fields)
	_, err := s.audit.Append(ctx, auditdomain.AppendEventParams{
		IdentityType:       identityType,
		IdentityID:         &identityID,
		Action:             "private_key_read",
		TargetType:         "certificate_version",
		TargetID:           &version.ID,
		ScopeApplicationID: &cert.ApplicationID,
		ScopeCertificateID: &cert.ID,
		Result:             auditdomain.ResultSuccess,
		CorrelationID:      optionalString(auditCtx.CorrelationID),
		SourceIP:           optionalString(auditCtx.SourceIP),
		Metadata:           metadata,
	})
	return err
}

// reloadActor returns the actor with the current role of the user. Unit tests
// with fakes have no transaction and keep the given role.
func (s *Service) reloadActor(ctx context.Context, actor Actor) (Actor, error) {
	if s.db == nil {
		return actor, nil
	}
	role, err := userdomain.ReloadActor(ctx, s.db, actor.ID, actor.SessionID)
	if errors.Is(err, userdomain.ErrActorRevoked) {
		return Actor{}, ErrForbidden
	}
	if err != nil {
		return Actor{}, err
	}
	actor.GlobalRole = role
	return actor, nil
}

// requireActiveToken checks an application token again after the request was
// authenticated.
func (s *Service) requireActiveToken(ctx context.Context, actor ApplicationActor) error {
	if actor.TokenID == "" {
		return nil
	}
	active, err := s.repo.ApplicationTokenActive(ctx, actor)
	if err != nil {
		return classifyReadError(err)
	}
	if !active {
		return ErrInvalidToken
	}
	return nil
}

func (s *Service) visibleCertificate(ctx context.Context, actor Actor, id string, required roleRequirement, includeDeleted bool) (Certificate, error) {
	if err := s.ready(); err != nil {
		return Certificate{}, err
	}
	cert, err := s.repo.Get(ctx, id)
	if err != nil {
		return Certificate{}, ErrNotFound
	}
	if !includeDeleted && (cert.Status == StatusDeleted || cert.DeletedAt != nil) {
		return Certificate{}, ErrNotFound
	}
	if actor.admin() {
		return cert, nil
	}
	var grant appdomain.UserGrant
	if required == roleManager {
		// Only writes need the manager role.
		grant, err = s.grantForWrite(ctx, cert.ApplicationID, actor.ID)
		if err != nil {
			return Certificate{}, err
		}
	} else if grant, err = s.apps.GetGrant(ctx, cert.ApplicationID, actor.ID); err != nil {
		return Certificate{}, ErrNotFound
	}
	if !grantAllows(grant.Role, required) {
		return Certificate{}, ErrForbidden
	}
	return cert, nil
}

// grantForWrite returns the grant that allows a user to change something. Every
// write that depends on a grant reads it here, inside the write transaction: the
// grant stays locked, so a removal or demotion waits for the write, or the write
// sees its result.
func (s *Service) grantForWrite(ctx context.Context, applicationID, userID string) (appdomain.UserGrant, error) {
	if err := storage.ValidateUUID(applicationID, "application_id"); err != nil {
		return appdomain.UserGrant{}, ErrNotFound
	}
	getGrant := s.apps.GetGrant
	if s.db != nil {
		getGrant = appdomain.NewRepository(s.db).GetGrantForUpdate
	}
	grant, err := getGrant(ctx, applicationID, userID)
	if errors.Is(err, storage.ErrNoRows) {
		return appdomain.UserGrant{}, ErrNotFound
	}
	return grant, err
}

// requireApplicationRole checks a creation that a user starts and locks the
// application for it. The grant comes first: a user who may not create must not
// delay others with the lock, and a user without a grant must not learn from the
// answer that the application exists.
func (s *Service) requireApplicationRole(ctx context.Context, actor Actor, applicationID string, required appdomain.GrantRole, allowSystem bool) (appdomain.Application, error) {
	if !actor.admin() {
		grant, err := s.grantForWrite(ctx, applicationID, actor.ID)
		if err != nil {
			return appdomain.Application{}, err
		}
		if required == appdomain.GrantRoleManager && grant.Role != appdomain.GrantRoleManager {
			return appdomain.Application{}, ErrForbidden
		}
	}
	app, err := s.lockApplication(ctx, applicationID)
	if err != nil {
		return appdomain.Application{}, err
	}
	if app.Status != appdomain.StatusActive {
		return appdomain.Application{}, ErrNotFound
	}
	if !allowSystem && systemManagedApplication(app) {
		return appdomain.Application{}, ErrSystemManagedResource
	}
	return app, nil
}

// lockApplication returns the application and holds its row until the
// transaction ends, so that parallel creations of one application count its new
// certificates one after the other.
func (s *Service) lockApplication(ctx context.Context, applicationID string) (appdomain.Application, error) {
	if err := storage.ValidateUUID(applicationID, "application_id"); err != nil {
		return appdomain.Application{}, ErrNotFound
	}
	if err := s.repo.LockApplication(ctx, applicationID); err != nil {
		return appdomain.Application{}, err
	}
	app, err := s.apps.Get(ctx, applicationID)
	if err != nil {
		return appdomain.Application{}, ErrNotFound
	}
	return app, nil
}

// requireIssuerAllowed checks the application's issuer allowlist. The
// certhub_server system application is always allowed.
func (s *Service) requireIssuerAllowed(ctx context.Context, applicationID, issuerID string) error {
	allowed, err := s.apps.ApplicationIssuerAllowed(ctx, applicationID, issuerID)
	if err != nil {
		return classifyReadError(err)
	}
	if !allowed {
		return ErrIssuerNotAuthorized
	}
	return nil
}

func (s *Service) requireDomainCoverage(ctx context.Context, applicationID string, domains []string) error {
	scopes, err := s.apps.ListDomainScopes(ctx, applicationID, storage.ListOptions{Limit: storage.MaxListLimit})
	if err != nil {
		return classifyReadError(err)
	}
	coverage, err := appdomain.ScopesCoverIdentifiers(scopes, domains)
	if err != nil {
		return ErrInvalidRequest
	}
	if len(coverage.UncoveredIdentifiers) > 0 {
		return ErrDomainNotAuthorized
	}
	return nil
}

func (s *Service) ready() error {
	if s == nil || s.repo == nil || s.apps == nil || s.issuers == nil {
		return ErrCertificateServiceUnavailable
	}
	return nil
}

func (s *Service) withWriteTx(ctx context.Context, fn func(*Service) error) error {
	if s.tx == nil {
		return fn(s)
	}
	return storage.WithTx(ctx, s.tx, func(ctx context.Context, tx storage.Tx) error {
		txsvc := *s
		txsvc.db = tx
		txsvc.repo = NewRepository(tx)
		txsvc.apps = appdomain.NewRepository(tx)
		txsvc.issuers = issuerdomain.NewRepository(tx)
		if s.audit != nil {
			txsvc.audit = auditdomain.NewRepository(tx)
		}
		txsvc.tx = nil
		return fn(&txsvc)
	})
}

// withUserWriteTx runs a write that a user starts. fn gets the actor with the
// role that the user has now, not the role that the request had when it was
// authenticated.
func (s *Service) withUserWriteTx(ctx context.Context, actor Actor, fn func(*Service, Actor) error) error {
	return s.withWriteTx(ctx, func(txsvc *Service) error {
		current, err := txsvc.reloadActor(ctx, actor)
		if err != nil {
			return err
		}
		return fn(txsvc, current)
	})
}

type roleRequirement int

const (
	roleViewer roleRequirement = iota
	roleCertificateReader
	roleManager
)

func grantAllows(role appdomain.GrantRole, required roleRequirement) bool {
	switch required {
	case roleViewer:
		return role == appdomain.GrantRoleViewer || role == appdomain.GrantRoleCertificateReader || role == appdomain.GrantRoleManager
	case roleCertificateReader:
		return role == appdomain.GrantRoleCertificateReader || role == appdomain.GrantRoleManager
	case roleManager:
		return role == appdomain.GrantRoleManager
	default:
		return false
	}
}

func buildMaterial(cert Certificate, issuer issuerdomain.Issuer, version CertificateVersion, privateKey string) (tlsmaterial.TLSMaterial, bool) {
	if !versionDownloadable(version) || privateKey == "" {
		return tlsmaterial.TLSMaterial{}, false
	}
	return tlsmaterial.TLSMaterial{
		CertificateID:        cert.ID,
		ApplicationID:        cert.ApplicationID,
		Domains:              cert.NormalizedSANs,
		KeyType:              string(cert.KeyType),
		IssuerID:             cert.IssuerID,
		IssuerName:           issuer.Name,
		Version:              version.Version,
		CertPEM:              *version.CertPEM,
		ChainPEM:             *version.ChainPEM,
		FullchainPEM:         *version.FullchainPEM,
		PrivateKeyPEM:        privateKey,
		NotBefore:            *version.NotBefore,
		NotAfter:             *version.NotAfter,
		SerialNumber:         *version.SerialNumber,
		FingerprintSHA256:    *version.FingerprintSHA256,
		KeyFingerprintSHA256: *version.KeyFingerprintSHA256,
		MaterialETag:         *version.MaterialETag,
	}, true
}

func versionDownloadable(version CertificateVersion) bool {
	if version.Status != VersionStatusValid && version.Status != VersionStatusRevoked {
		return false
	}
	required := []*string{version.CertPEM, version.ChainPEM, version.FullchainPEM, version.PrivateKeyPEMEncrypted, version.SerialNumber, version.FingerprintSHA256, version.KeyFingerprintSHA256, version.MaterialETag}
	for _, value := range required {
		if value == nil || *value == "" {
			return false
		}
	}
	return version.NotBefore != nil && version.NotAfter != nil
}

func certificatePrivateKeyAAD(versionID string) string {
	return "v1:table=certificate_versions:column=private_key_pem:row_id=" + versionID
}

func (a Actor) admin() bool {
	return a.GlobalRole == userdomain.GlobalRoleAdmin
}

func systemManagedApplication(app appdomain.Application) bool {
	return app.SystemKind != nil && *app.SystemKind == appdomain.SystemKindCerthubServer
}

func renewalNotBefore(notAfter time.Time, issuer issuerdomain.Issuer) time.Time {
	return notAfter.Add(-time.Duration(issuer.RenewalWindowSeconds) * time.Second)
}

func classifyReadError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, storage.ErrNoRows) {
		return ErrNotFound
	}
	if strings.Contains(err.Error(), "must be") || strings.Contains(err.Error(), "invalid") {
		return ErrInvalidRequest
	}
	return err
}

func classifyWriteError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, storage.ErrNoRows) {
		return ErrNotFound
	}
	if strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "constraint") {
		return ErrConflict
	}
	if strings.Contains(err.Error(), "must be") || strings.Contains(err.Error(), "invalid") {
		return ErrInvalidRequest
	}
	return err
}

func ptr[T any](v T) *T {
	return &v
}

func deref(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}
