package certificates

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/torob/certhub/internal/certificates/certsql"
	"github.com/torob/certhub/internal/storage"
)

// MaxActiveValidVersions is the maximum number of valid, not-expired
// CertificateVersions one Certificate may have during a replacement overlap.
// The certificate_versions_valid_overlap database trigger enforces the same limit.
const MaxActiveValidVersions = 2

// RenewalFailureBackoff is how long the automatic renewal scan skips a
// Certificate after its latest renewal CertificateVersion failed.
const RenewalFailureBackoff = time.Hour

type Repository struct {
	db storage.DBTX
}

func NewRepository(db storage.DBTX) Repository {
	return Repository{db: db}
}

type CreateOrReuseCertificateParams struct {
	ID             string
	ApplicationID  string
	IssuerID       string
	NormalizedSANs []string
	KeyType        KeyType
	Status         Status
}

type ListCertificatesParams struct {
	storage.ListOptions
	ApplicationID  *string
	ApplicationIDs []string
	IssuerID       *string
	// Statuses keeps certificates whose status is one of the values.
	Statuses       []Status
	Enabled        *bool
	KeyType        *KeyType
	NormalizedSANs []string
	// Search keeps certificates with a SAN that contains the value. The
	// match ignores case and treats LIKE wildcards as plain characters.
	Search        string
	ExpiresBefore *time.Time
	// NeedsAttention keeps certificates with (true) or without (false) an
	// attention reason.
	NeedsAttention *bool
	Sort           ListSort
	IncludeDeleted bool
}

// ListSort is the order of the certificate list.
type ListSort string

const (
	ListSortCreatedDesc ListSort = "created_desc"
	ListSortExpiresAsc  ListSort = "expires_asc"
	ListSortExpiresDesc ListSort = "expires_desc"
)

// MaxListStatuses is the largest number of status values in one list filter.
const MaxListStatuses = 10

// Summary holds certificate counts for the certificate summary endpoint.
type Summary struct {
	Total                int64
	ByStatus             map[Status]int64
	Disabled             int64
	ExpiringWithin7Days  int64
	ExpiringWithin30Days int64
	NeedsAttention       int64
	ExpiryWeeks          []SummaryWeek
}

// SummaryWeek counts the certificates whose newest active valid version
// expires in [StartsAt, StartsAt + 7 days).
type SummaryWeek struct {
	StartsAt time.Time
	Count    int64
}

type ListVersionsParams struct {
	storage.ListOptions
	CertificateID string
}

type RenewalCandidate struct {
	CertificateID    string
	ApplicationID    string
	IssuerID         string
	NormalizedSANs   []string
	ActiveVersion    CertificateVersion
	RenewalNotBefore time.Time
}

// RenewalCursor is a position in the expiry order of the renewal candidates.
// The zero value is the position before the first candidate.
type RenewalCursor struct {
	NotAfter      time.Time
	CertificateID string
}

// Cursor is the position of the candidate.
func (c RenewalCandidate) Cursor() RenewalCursor {
	cursor := RenewalCursor{CertificateID: c.CertificateID}
	if c.ActiveVersion.NotAfter != nil {
		cursor.NotAfter = *c.ActiveVersion.NotAfter
	}
	return cursor
}

type CreateIssuingVersionParams struct {
	ID            string
	CertificateID string
	Reason        IssuanceReason
}

type StoreMaterialParams struct {
	JobID                  string
	WorkerID               string
	CertificateVersionID   string
	CertPEM                string
	ChainPEM               string
	FullchainPEM           string
	PrivateKeyPEMEncrypted string
	NotBefore              time.Time
	NotAfter               time.Time
	SerialNumber           string
	FingerprintSHA256      string
	KeyFingerprintSHA256   string
	MaterialETag           string
	ACMEOrderURL           *string
	CertificateURL         *string
}

type PrepareIssuingVersionParams struct {
	CertificateVersionID   string
	PrivateKeyPEMEncrypted string
	KeyFingerprintSHA256   string
	ACMEOrderURL           string
}

type EnsureIssuanceJobParams struct {
	ID                   string
	CertificateID        string
	CertificateVersionID *string
	Reason               JobReason
	NextRunAt            time.Time
}

type AttachIssuingVersionToJobParams struct {
	JobID                string
	WorkerID             string
	CertificateVersionID string
}

type UpdateCertificateIssuanceStatusParams struct {
	CertificateID string
	Status        Status
}

type RevokeCertificateVersionParams struct {
	CertificateID        string
	CertificateVersionID string
	Reason               RevocationReason
	RevokedByUserID      string
}

type DeleteCertificateParams struct {
	ID    string
	Force bool
}

type UpdateCertificateEnabledParams struct {
	ID      string
	Enabled bool
}

type ClaimIssuanceJobParams struct {
	WorkerID    string
	LockedUntil time.Time
}

type RenewIssuanceJobLeaseParams struct {
	JobID       string
	WorkerID    string
	LockedUntil time.Time
}

type SucceedIssuanceJobParams struct {
	JobID    string
	WorkerID string
}

type FailIssuanceJobParams struct {
	JobID          string
	WorkerID       string
	FailureCode    string
	FailureMessage *string
	Retryable      bool
	MaxAttempts    int
	RetryAfter     time.Duration
}

type MarkIssuerRevocationParams struct {
	CertificateVersionID string
	FailureCode          string
	FailureMessage       *string
}

type RecordDNSChallengeParams struct {
	ID                      string
	IssuanceJobID           string
	CertificateID           string
	CertificateVersionID    string
	DNSProviderID           string
	DNSProviderZoneID       string
	AuthorizationIdentifier string
	RecordName              string
	TXTValueEncrypted       string
	Status                  DNSChallengeStatus
}

type ListDNSChallengesParams struct {
	storage.ListOptions
	IssuanceJobID        *string
	CertificateID        *string
	CertificateVersionID *string
	Status               *DNSChallengeStatus
	// ExcludeActiveIssuanceJobs skips records whose issuance job is pending or running.
	ExcludeActiveIssuanceJobs bool
}

type MarkDNSChallengeCleanupParams struct {
	ID             string
	Status         DNSChallengeStatus
	FailureCode    string
	FailureMessage *string
}

type MarkDNSChallengePresentedParams struct {
	ID string
}

type RecordEventParams struct {
	ID                   string
	CertificateID        string
	CertificateVersionID *string
	IssuanceJobID        *string
	EventType            string
	Result               EventResult
	CorrelationID        *string
	Message              *string
	Metadata             json.RawMessage
}

type ListEventsParams struct {
	storage.ListOptions
	CertificateID        string
	CertificateVersionID *string
	IssuanceJobID        *string
	EventType            *string
	Result               *EventResult
}

func (r Repository) CreateOrReuse(ctx context.Context, params CreateOrReuseCertificateParams) (Certificate, error) {
	if r.db == nil {
		return Certificate{}, errors.New("certificates repository storage is required")
	}
	if params.ID == "" {
		id, err := storage.NewUUID()
		if err != nil {
			return Certificate{}, err
		}
		params.ID = id
	}
	if err := validateCreateOrReuse(&params); err != nil {
		return Certificate{}, err
	}
	cert, err := scanCertificate(r.db.QueryRow(ctx, `
insert into certificates (id, application_id, issuer_id, normalized_sans, key_type, status)
values ($1, $2, $3, $4::text[], $5, $6)
on conflict (application_id, normalized_sans, key_type, issuer_id) where deleted_at is null do update
set updated_at = certificates.updated_at
returning `+certificateReturningSQL(),
		params.ID, params.ApplicationID, params.IssuerID, params.NormalizedSANs, string(params.KeyType), string(params.Status)))
	if err != nil {
		return Certificate{}, fmt.Errorf("create or reuse certificate: %w", err)
	}
	return cert, nil
}

func (r Repository) Get(ctx context.Context, id string) (Certificate, error) {
	if err := storage.ValidateUUID(id, "certificate_id"); err != nil {
		return Certificate{}, err
	}
	cert, err := scanCertificate(r.db.QueryRow(ctx, `
select `+certificateSelectSQL("c")+`
from certificates c
where c.id = $1`, id))
	if err != nil {
		return Certificate{}, fmt.Errorf("get certificate: %w", err)
	}
	return cert, nil
}

func (r Repository) UpdateEnabled(ctx context.Context, params UpdateCertificateEnabledParams) (Certificate, bool, error) {
	if err := storage.ValidateUUID(params.ID, "certificate_id"); err != nil {
		return Certificate{}, false, err
	}
	cert, err := scanCertificate(r.db.QueryRow(ctx, `
update certificates
set enabled = $2,
    updated_at = now()
where id = $1
  and deleted_at is null
  and enabled is distinct from $2
returning `+certificateReturningSQL(), params.ID, params.Enabled))
	if errors.Is(err, storage.ErrNoRows) {
		current, getErr := r.Get(ctx, params.ID)
		return current, false, getErr
	}
	if err != nil {
		return Certificate{}, false, fmt.Errorf("update certificate enabled state: %w", err)
	}
	return cert, true, nil
}

func (r Repository) List(ctx context.Context, params ListCertificatesParams) ([]Certificate, error) {
	query, args, err := r.listQuery(params, false)
	if err != nil {
		return nil, err
	}
	rows, err := r.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list certificates: %w", err)
	}
	defer rows.Close()
	var certs []Certificate
	for rows.Next() {
		cert, err := scanCertificate(rows)
		if err != nil {
			return nil, fmt.Errorf("list certificates: %w", err)
		}
		certs = append(certs, cert)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list certificates: %w", err)
	}
	return certs, nil
}

func (r Repository) Count(ctx context.Context, params ListCertificatesParams) (int64, error) {
	query, args, err := r.listQuery(params, true)
	if err != nil {
		return 0, err
	}
	var total int64
	if err := r.db.QueryRow(ctx, query, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("count certificates: %w", err)
	}
	return total, nil
}

// ListRenewalCandidates returns the certificates that are due for automatic
// renewal and expire first.
func (r Repository) ListRenewalCandidates(ctx context.Context, limit int) ([]RenewalCandidate, error) {
	return r.ListRenewalCandidatesAfter(ctx, RenewalCursor{}, limit, nil)
}

// ListRenewalCandidatesAfter returns the next renewal candidates behind the
// cursor, without those of the skipped applications.
func (r Repository) ListRenewalCandidatesAfter(ctx context.Context, after RenewalCursor, limit int, skipApplications []string) ([]RenewalCandidate, error) {
	if limit <= 0 {
		return nil, errors.New("limit must be positive")
	}
	if limit > storage.MaxListLimit {
		limit = storage.MaxListLimit
	}
	var afterNotAfter, afterCertificateID any
	if after != (RenewalCursor{}) {
		if err := storage.ValidateUUID(after.CertificateID, "certificate_id"); err != nil {
			return nil, err
		}
		afterNotAfter, afterCertificateID = after.NotAfter, after.CertificateID
	}
	if skipApplications == nil {
		skipApplications = []string{} // nil is null in SQL and would match no row
	}
	rows, err := r.db.Query(ctx, `
with latest as (
    select distinct on (v.certificate_id) `+certificateVersionSelectSQL("v")+`
    from certificate_versions v
    where v.status = 'valid'
      and v.cert_pem is not null
      and v.chain_pem is not null
      and v.fullchain_pem is not null
      and v.private_key_pem is not null
      and v.material_etag is not null
      and v.not_before <= now()
      and v.not_after > now()
    order by v.certificate_id, v.version desc
)
select `+certificateVersionSelectSQL("latest")+`,
       latest.not_after - (i.renewal_window_seconds * interval '1 second') as renewal_not_before,
       c.application_id,
       c.normalized_sans,
       c.issuer_id
from certificates c
join latest on latest.certificate_id = c.id
join issuers i on i.id = c.issuer_id
where c.deleted_at is null
  and c.status <> 'deleted'
  and c.enabled
  and i.status = 'active'
  and latest.not_after <= now() + (i.renewal_window_seconds * interval '1 second')
  -- A version without a job is a renewal that a stop of the server interrupted.
  and not exists (
      select 1
      from certificate_versions issuing
      join certificate_issuance_jobs j on j.certificate_version_id = issuing.id
      where issuing.certificate_id = c.id
        and issuing.status = 'issuing'
        and issuing.reason = 'renewal'
        and j.status in ('pending', 'running')
  )
  and (
      select count(*)
      from certificate_versions active
      where active.certificate_id = c.id
        and active.status = 'valid'
        and active.not_after > now()
  ) < $2
  and not exists (
      select 1
      from certificate_versions failed
      where failed.certificate_id = c.id
        and failed.status = 'failed'
        and failed.reason = 'renewal'
        and failed.completed_at > now() - ($3 * interval '1 second')
  )
  and ($4::timestamptz is null or (latest.not_after, latest.certificate_id) > ($4::timestamptz, $5::uuid))
  and c.application_id <> all($6::uuid[])
order by latest.not_after asc, latest.certificate_id asc
limit $1`, limit, MaxActiveValidVersions, int64(RenewalFailureBackoff/time.Second), afterNotAfter, afterCertificateID, skipApplications)
	if err != nil {
		return nil, fmt.Errorf("list renewal candidates: %w", err)
	}
	defer rows.Close()
	var candidates []RenewalCandidate
	for rows.Next() {
		candidate, err := scanRenewalCandidate(rows)
		if err != nil {
			return nil, fmt.Errorf("list renewal candidates: %w", err)
		}
		candidates = append(candidates, candidate)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list renewal candidates: %w", err)
	}
	return candidates, nil
}

func (r Repository) LatestValidVersion(ctx context.Context, certificateID string) (CertificateVersion, error) {
	if err := storage.ValidateUUID(certificateID, "certificate_id"); err != nil {
		return CertificateVersion{}, err
	}
	version, err := scanCertificateVersion(r.db.QueryRow(ctx, `
select `+certificateVersionSelectSQL("v")+`
from certificate_versions v
where v.certificate_id = $1
  and v.status = 'valid'
order by v.version desc
limit 1`, certificateID))
	if err != nil {
		return CertificateVersion{}, fmt.Errorf("get latest valid certificate version: %w", err)
	}
	return version, nil
}

func (r Repository) ListVersions(ctx context.Context, params ListVersionsParams) ([]CertificateVersion, error) {
	if err := storage.ValidateUUID(params.CertificateID, "certificate_id"); err != nil {
		return nil, err
	}
	opts, err := storage.NormalizeListOptions(params.ListOptions)
	if err != nil {
		return nil, err
	}
	rows, err := r.db.Query(ctx, `
select `+certificateVersionSelectSQL("v")+`
from certificate_versions v
where v.certificate_id = $1
order by v.version desc
limit $2 offset $3`, params.CertificateID, opts.Limit, opts.Offset)
	if err != nil {
		return nil, fmt.Errorf("list certificate versions: %w", err)
	}
	defer rows.Close()
	var versions []CertificateVersion
	for rows.Next() {
		version, err := scanCertificateVersion(rows)
		if err != nil {
			return nil, fmt.Errorf("list certificate versions: %w", err)
		}
		versions = append(versions, version)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list certificate versions: %w", err)
	}
	return versions, nil
}

func (r Repository) CountVersions(ctx context.Context, certificateID string) (int64, error) {
	if err := storage.ValidateUUID(certificateID, "certificate_id"); err != nil {
		return 0, err
	}
	var total int64
	if err := r.db.QueryRow(ctx, `select count(*)::bigint from certificate_versions where certificate_id = $1`, certificateID).Scan(&total); err != nil {
		return 0, fmt.Errorf("count certificate versions: %w", err)
	}
	return total, nil
}

func (r Repository) GetLatestValidMaterial(ctx context.Context, certificateID string) (CertificateVersion, error) {
	if err := storage.ValidateUUID(certificateID, "certificate_id"); err != nil {
		return CertificateVersion{}, err
	}
	return r.latestValidMaterial(ctx, "v.certificate_id = $1", certificateID)
}

// GetLatestValidMaterialForToken returns the newest valid material only while
// the token of the actor may be used. Both conditions see the same snapshot, so
// a token that was revoked before a version was stored never gets that version.
func (r Repository) GetLatestValidMaterialForToken(ctx context.Context, certificateID string, actor ApplicationActor) (CertificateVersion, error) {
	if err := storage.ValidateUUID(certificateID, "certificate_id"); err != nil {
		return CertificateVersion{}, err
	}
	if err := validateApplicationActor(actor); err != nil {
		return CertificateVersion{}, err
	}
	return r.latestValidMaterial(ctx, "v.certificate_id = $4 and c.application_id = $2 and "+activeTokenSQL, actor.TokenID, actor.ApplicationID, actor.TokenHash, certificateID)
}

func (r Repository) latestValidMaterial(ctx context.Context, where string, args ...any) (CertificateVersion, error) {
	version, err := scanCertificateVersion(r.db.QueryRow(ctx, `
select `+certificateVersionSelectSQL("v")+`
from certificate_versions v
join certificates c on c.id = v.certificate_id
where `+where+`
  and v.status = 'valid'
  and v.cert_pem is not null
  and v.chain_pem is not null
  and v.fullchain_pem is not null
  and v.private_key_pem is not null
  and v.material_etag is not null
  and v.not_before <= now()
  and v.not_after > now()
  and c.status not in ('failed', 'deleted')
order by v.version desc
limit 1`, args...))
	if err != nil {
		return CertificateVersion{}, fmt.Errorf("get latest valid certificate material: %w", err)
	}
	return version, nil
}

// activeTokenSQL is true while the application token $1 of the application $2
// still has the token hash $3 and may be used.
const activeTokenSQL = `exists (
    select 1
    from application_tokens t
    join applications a on a.id = t.application_id
    where t.id = $1
      and t.application_id = $2
      and t.token_hash = $3
      and t.status = 'active'
      and (t.expires_at is null or t.expires_at > now())
      and a.status = 'active'
)`

// ApplicationTokenActive reports whether the token of the actor may still be
// used.
func (r Repository) ApplicationTokenActive(ctx context.Context, actor ApplicationActor) (bool, error) {
	if err := validateApplicationActor(actor); err != nil {
		return false, err
	}
	var active bool
	if err := r.db.QueryRow(ctx, `select `+activeTokenSQL, actor.TokenID, actor.ApplicationID, actor.TokenHash).Scan(&active); err != nil {
		return false, fmt.Errorf("check application token: %w", err)
	}
	return active, nil
}

func (r Repository) GetVersion(ctx context.Context, id string) (CertificateVersion, error) {
	if err := storage.ValidateUUID(id, "certificate_version_id"); err != nil {
		return CertificateVersion{}, err
	}
	version, err := scanCertificateVersion(r.db.QueryRow(ctx, `
select `+certificateVersionSelectSQL("v")+`
from certificate_versions v
where v.id = $1`, id))
	if err != nil {
		return CertificateVersion{}, fmt.Errorf("get certificate version: %w", err)
	}
	return version, nil
}

func (r Repository) CreateIssuingVersion(ctx context.Context, params CreateIssuingVersionParams) (CertificateVersion, error) {
	if params.ID == "" {
		id, err := storage.NewUUID()
		if err != nil {
			return CertificateVersion{}, err
		}
		params.ID = id
	}
	if err := validateCreateIssuingVersion(&params); err != nil {
		return CertificateVersion{}, err
	}
	parentStatus := statusForIssuanceReason(params.Reason)
	version, err := scanCertificateVersion(r.db.QueryRow(ctx, `
with locked_certificate as (
    select id
    from certificates
    where id = $2
      and status <> 'deleted'
      and enabled
    for update
), existing as (
    select `+certificateVersionSelectSQL("v")+`
    from certificate_versions v
    where v.certificate_id = $2
      and v.status = 'issuing'
), inserted as (
    insert into certificate_versions (id, certificate_id, version, status, reason, started_at)
    select $1, $2, coalesce((select max(version) from certificate_versions where certificate_id = $2), 0) + 1,
           'issuing', $3, now()
    where exists (select 1 from locked_certificate)
      and not exists (select 1 from existing)
    returning `+certificateVersionReturningSQL()+`
), parent_update as (
    update certificates
    set status = $4,
        failure_code = null,
        failure_message = null,
        revocation_reason = null,
        revoked_at = null,
        revoked_by_user_id = null,
        updated_at = now()
    where id = $2
      and exists (select 1 from inserted)
    returning 1
)
select * from inserted
union all
select * from existing
limit 1`, params.ID, params.CertificateID, string(params.Reason), string(parentStatus)))
	if err != nil {
		return CertificateVersion{}, fmt.Errorf("create issuing certificate version: %w", err)
	}
	return version, nil
}

// PrepareIssuingVersion stores the private key and the ACME order of an issuing
// version before the CA uses them. The first private key stays. A new order URL
// replaces the stored one, because a retry must not go back to an order that it
// could not use.
func (r Repository) PrepareIssuingVersion(ctx context.Context, params PrepareIssuingVersionParams) (CertificateVersion, error) {
	if err := validatePrepareIssuingVersion(&params); err != nil {
		return CertificateVersion{}, err
	}
	version, err := scanCertificateVersion(r.db.QueryRow(ctx, `
update certificate_versions v
set private_key_pem = coalesce(v.private_key_pem, $2),
    key_fingerprint_sha256 = coalesce(v.key_fingerprint_sha256, $3),
    acme_order_url = coalesce(nullif($4, ''), v.acme_order_url),
    updated_at = now()
where v.id = $1
  and v.status = 'issuing'
returning `+certificateVersionSelectSQL("v"), params.CertificateVersionID, params.PrivateKeyPEMEncrypted, params.KeyFingerprintSHA256, params.ACMEOrderURL))
	if err != nil {
		return CertificateVersion{}, fmt.Errorf("prepare issuing certificate version: %w", err)
	}
	return version, nil
}

func (r Repository) StoreMaterial(ctx context.Context, params StoreMaterialParams) (CertificateVersion, error) {
	if err := validateStoreMaterial(&params); err != nil {
		return CertificateVersion{}, err
	}
	version, err := scanCertificateVersion(r.db.QueryRow(ctx, `
with updated as (
    update certificate_versions
    set status = 'valid',
        cert_pem = $2,
        chain_pem = $3,
        fullchain_pem = $4,
        private_key_pem = $5,
        not_before = $6,
        not_after = $7,
        serial_number = $8,
        fingerprint_sha256 = $9,
        key_fingerprint_sha256 = $10,
        material_etag = $11,
        acme_order_url = $12,
        certificate_url = $13,
        completed_at = now(),
        issued_at = now(),
        failure_code = null,
        failure_message = null,
        updated_at = now()
    where id = $1
      and status = 'issuing'
      and (
          $14 = ''
          or exists (
              select 1
              from certificate_issuance_jobs j
              where j.id = nullif($14, '')::uuid
                and j.certificate_version_id = certificate_versions.id
                and j.status = 'running'
                and j.locked_by = $15
                and j.locked_until > now()
          )
      )
    returning `+certificateVersionReturningSQL()+`
), parent_update as (
    update certificates
    set status = 'ready',
        failure_code = null,
        failure_message = null,
        updated_at = now()
    where id = (select certificate_id from updated)
    returning 1
), existing as (
    select `+certificateVersionSelectSQL("v")+`
    from certificate_versions v
    where v.id = $1
      and not exists (select 1 from updated)
)
select * from updated
union all
select * from existing
limit 1`, params.CertificateVersionID, params.CertPEM, params.ChainPEM, params.FullchainPEM,
		params.PrivateKeyPEMEncrypted, params.NotBefore, params.NotAfter, params.SerialNumber,
		params.FingerprintSHA256, params.KeyFingerprintSHA256, params.MaterialETag,
		params.ACMEOrderURL, params.CertificateURL, params.JobID, params.WorkerID))
	if err != nil {
		return CertificateVersion{}, fmt.Errorf("store certificate material: %w", err)
	}
	return version, nil
}

func (r Repository) UpdateCertificateIssuanceStatus(ctx context.Context, params UpdateCertificateIssuanceStatusParams) (Certificate, error) {
	if err := validateUpdateCertificateIssuanceStatus(params); err != nil {
		return Certificate{}, err
	}
	cert, err := scanCertificate(r.db.QueryRow(ctx, `
update certificates
set status = $2,
    updated_at = now()
where id = $1
  and status not in ('ready', 'revoked', 'failed', 'deleted')
returning `+certificateReturningSQL(), params.CertificateID, string(params.Status)))
	if err != nil {
		return Certificate{}, fmt.Errorf("update certificate issuance status: %w", err)
	}
	return cert, nil
}

func (r Repository) EnsureIssuanceJob(ctx context.Context, params EnsureIssuanceJobParams) (IssuanceJob, error) {
	if params.ID == "" {
		id, err := storage.NewUUID()
		if err != nil {
			return IssuanceJob{}, err
		}
		params.ID = id
	}
	if err := validateEnsureJob(&params); err != nil {
		return IssuanceJob{}, err
	}
	if params.CertificateVersionID == nil {
		job, err := scanIssuanceJob(r.db.QueryRow(ctx, `
insert into certificate_issuance_jobs (
    id, certificate_id, certificate_version_id, reason, status, next_run_at
) values (
    $1, $2, null, $3, 'pending', $4
)
on conflict (certificate_id, reason) where certificate_version_id is null and status in ('pending', 'running') do update
set updated_at = certificate_issuance_jobs.updated_at
returning `+issuanceJobReturningSQL(), params.ID, params.CertificateID, string(params.Reason), params.NextRunAt))
		if err != nil {
			return IssuanceJob{}, fmt.Errorf("ensure certificate issuance job: %w", err)
		}
		return job, nil
	}
	job, err := scanIssuanceJob(r.db.QueryRow(ctx, `
with job as (
    insert into certificate_issuance_jobs (
        id, certificate_id, certificate_version_id, reason, status, next_run_at
    ) values (
        $1, $2, $3, $4, 'pending', $5
    )
    on conflict (certificate_version_id) where certificate_version_id is not null and status in ('pending', 'running') do update
    set updated_at = certificate_issuance_jobs.updated_at
    returning `+issuanceJobReturningSQL()+`
)
select * from job`, params.ID, params.CertificateID, params.CertificateVersionID, string(params.Reason), params.NextRunAt))
	if err != nil {
		return IssuanceJob{}, fmt.Errorf("ensure certificate issuance job: %w", err)
	}
	return job, nil
}

func (r Repository) AttachIssuingVersionToJob(ctx context.Context, params AttachIssuingVersionToJobParams) (IssuanceJob, error) {
	if err := validateAttachIssuingVersionToJob(params); err != nil {
		return IssuanceJob{}, err
	}
	job, err := scanIssuanceJob(r.db.QueryRow(ctx, `
update certificate_issuance_jobs j
set certificate_version_id = coalesce(j.certificate_version_id, $3),
    updated_at = now()
where j.id = $1
  and j.status = 'running'
  and j.locked_by = $2
  and j.locked_until > now()
returning `+prefixedIssuanceJobColumnsSQL("j"), params.JobID, params.WorkerID, params.CertificateVersionID))
	if err != nil {
		return IssuanceJob{}, fmt.Errorf("attach issuing version to certificate issuance job: %w", err)
	}
	return job, nil
}

// RevokeCertificateVersion locally revokes one valid CertificateVersion. The
// returned bool is true only when this call changed the version from valid to
// revoked; it is false for a repeated request on an already revoked version.
func (r Repository) RevokeCertificateVersion(ctx context.Context, params RevokeCertificateVersionParams) (CertificateVersion, bool, error) {
	if err := validateRevokeCertificateVersion(params); err != nil {
		return CertificateVersion{}, false, err
	}
	var changed bool
	version, err := scanCertificateVersionWith(r.db.QueryRow(ctx, `
with target as (
    select `+certificateVersionSelectSQL("v")+`
    from certificate_versions v
    join certificates c on c.id = v.certificate_id
    where v.id = $2
      and v.certificate_id = $1
      and c.status <> 'deleted'
      and v.status in ('valid', 'revoked')
      and v.cert_pem is not null
      and v.chain_pem is not null
      and v.fullchain_pem is not null
      and v.private_key_pem is not null
      and v.material_etag is not null
    for update of v
), updated as (
    update certificate_versions v
    set status = 'revoked',
        revocation_reason = coalesce(v.revocation_reason, $3),
        revoked_at = coalesce(v.revoked_at, now()),
        revoked_by_user_id = coalesce(v.revoked_by_user_id, $4),
        issuer_revocation_status = case
            when v.issuer_revocation_status = 'succeeded' then v.issuer_revocation_status
            else coalesce(v.issuer_revocation_status, 'pending')
        end,
        completed_at = coalesce(v.completed_at, now()),
        updated_at = now()
    where v.id = $2
      and exists (select 1 from target)
      and v.status = 'valid'
    returning `+certificateVersionSelectSQL("v")+`
), parent_state as (
    -- All sub-statements share one snapshot, so the version revoked by
    -- "updated" still looks valid here; exclude it explicitly.
    select exists (
        select 1
        from certificate_versions active
        where active.certificate_id = $1
          and active.id <> $2
          and active.status = 'valid'
          and active.cert_pem is not null
          and active.chain_pem is not null
          and active.fullchain_pem is not null
          and active.private_key_pem is not null
          and active.material_etag is not null
          and active.not_before <= now()
          and active.not_after > now()
    ) as other_usable
), parent_update as (
    -- Keep the parent status while another usable version remains or while
    -- issuance work is in progress; otherwise the parent becomes revoked.
    update certificates c
    set status = case when s.other_usable or c.status in ('issuing', 'validating_dns', 'renewing', 'rotating_key') then c.status else 'revoked' end,
        revocation_reason = case when s.other_usable or c.status in ('issuing', 'validating_dns', 'renewing', 'rotating_key') then c.revocation_reason else coalesce(c.revocation_reason, $3) end,
        revoked_at = case when s.other_usable or c.status in ('issuing', 'validating_dns', 'renewing', 'rotating_key') then c.revoked_at else coalesce(c.revoked_at, now()) end,
        revoked_by_user_id = case when s.other_usable or c.status in ('issuing', 'validating_dns', 'renewing', 'rotating_key') or c.status = 'revoked' then c.revoked_by_user_id else $4::uuid end,
        failure_code = case when s.other_usable or c.status in ('issuing', 'validating_dns', 'renewing', 'rotating_key') then c.failure_code else null end,
        failure_message = case when s.other_usable or c.status in ('issuing', 'validating_dns', 'renewing', 'rotating_key') then c.failure_message else null end,
        updated_at = now()
    from parent_state s
    where c.id = $1
      and exists (select 1 from updated)
    returning 1
)
select *, true as changed from updated
union all
select *, false as changed from target where not exists (select 1 from updated)
limit 1`, params.CertificateID, params.CertificateVersionID, string(params.Reason), params.RevokedByUserID), &changed)
	if err != nil {
		return CertificateVersion{}, false, fmt.Errorf("revoke certificate version: %w", err)
	}
	return version, changed, nil
}

func (r Repository) DeleteCertificate(ctx context.Context, params DeleteCertificateParams) (Certificate, error) {
	if err := storage.ValidateUUID(params.ID, "certificate_id"); err != nil {
		return Certificate{}, err
	}
	cert, err := scanCertificate(r.db.QueryRow(ctx, `
select `+certificateSelectSQL("c")+`
from certificates c
where c.id = $1
for update`, params.ID))
	if err != nil {
		return Certificate{}, fmt.Errorf("lock certificate for deletion: %w", err)
	}
	var activeJobs, issuingVersions, uncleanChallenges, validVersions int64
	if err := r.db.QueryRow(ctx, `
select
    (select count(*) from certificate_issuance_jobs where certificate_id = $1 and status in ('pending', 'running')),
    (select count(*) from certificate_versions where certificate_id = $1 and status = 'issuing'),
    (select count(*) from dns_challenge_records where certificate_id = $1 and status <> 'cleaned'),
    (select count(*) from certificate_versions where certificate_id = $1 and status = 'valid')`, params.ID).
		Scan(&activeJobs, &issuingVersions, &uncleanChallenges, &validVersions); err != nil {
		return Certificate{}, fmt.Errorf("inspect certificate deletion blockers: %w", err)
	}
	if activeJobs > 0 || issuingVersions > 0 || uncleanChallenges > 0 {
		return Certificate{}, CertificateBusyError{ActiveJobs: activeJobs, IssuingVersions: issuingVersions, UncleanChallenges: uncleanChallenges}
	}
	if validVersions > 0 && !params.Force {
		return Certificate{}, CertificateHasValidVersionsError{Count: validVersions}
	}
	result, err := r.db.Exec(ctx, `delete from certificates where id = $1`, params.ID)
	if err != nil {
		return Certificate{}, fmt.Errorf("delete certificate: %w", err)
	}
	if result.RowsAffected() == 0 {
		return Certificate{}, storage.ErrNoRows
	}
	return cert, nil
}

func (r Repository) MarkIssuerRevocationSucceeded(ctx context.Context, params MarkIssuerRevocationParams) (CertificateVersion, error) {
	if err := storage.ValidateUUID(params.CertificateVersionID, "certificate_version_id"); err != nil {
		return CertificateVersion{}, err
	}
	version, err := scanCertificateVersion(r.db.QueryRow(ctx, `
update certificate_versions v
set issuer_revocation_status = 'succeeded',
    issuer_revocation_attempts = issuer_revocation_attempts + 1,
    issuer_revoked_at = now(),
    issuer_revocation_failure_code = null,
    issuer_revocation_failure_message = null,
    updated_at = now()
where v.id = $1
returning `+certificateVersionSelectSQL("v"), params.CertificateVersionID))
	if err != nil {
		return CertificateVersion{}, fmt.Errorf("mark acme revocation succeeded: %w", err)
	}
	return version, nil
}

func (r Repository) MarkIssuerRevocationFailed(ctx context.Context, params MarkIssuerRevocationParams) (CertificateVersion, error) {
	if err := storage.ValidateUUID(params.CertificateVersionID, "certificate_version_id"); err != nil {
		return CertificateVersion{}, err
	}
	if err := validateFailureCode(params.FailureCode); err != nil {
		return CertificateVersion{}, err
	}
	if err := storage.ValidateOptionalHumanString(params.FailureMessage, "issuer_revocation_failure_message", 2048); err != nil {
		return CertificateVersion{}, err
	}
	version, err := scanCertificateVersion(r.db.QueryRow(ctx, `
update certificate_versions v
set issuer_revocation_status = 'failed',
    issuer_revocation_attempts = issuer_revocation_attempts + 1,
    issuer_revocation_failure_code = $2,
    issuer_revocation_failure_message = $3,
    updated_at = now()
where v.id = $1
returning `+certificateVersionSelectSQL("v"), params.CertificateVersionID, params.FailureCode, params.FailureMessage))
	if err != nil {
		return CertificateVersion{}, fmt.Errorf("mark acme revocation failed: %w", err)
	}
	return version, nil
}

// LockApplication serializes the creation of certificates of one application
// until the transaction ends. An unknown application is not an error.
func (r Repository) LockApplication(ctx context.Context, applicationID string) error {
	if err := storage.ValidateUUID(applicationID, "application_id"); err != nil {
		return err
	}
	if _, err := r.db.Exec(ctx, `select 1 from applications where id = $1 for no key update`, applicationID); err != nil {
		return fmt.Errorf("lock application: %w", err)
	}
	return nil
}

// CountNewCertificates counts the certificates that an application created in
// the last 24 hours. It stops at limit. The audit events also have those that a
// manager deleted, so a deletion makes no room.
func (r Repository) CountNewCertificates(ctx context.Context, applicationID string, limit int) (int, error) {
	if err := storage.ValidateUUID(applicationID, "application_id"); err != nil {
		return 0, err
	}
	var created int
	if err := r.db.QueryRow(ctx, `
select count(*)
from (
    select 1
    from audit_events e
    where e.scope_application_id = $1
      and e.action = 'certificate_created'
      and e.created_at > now() - interval '24 hours'
    limit $2
) new_certificates`, applicationID, limit).Scan(&created); err != nil {
		return 0, fmt.Errorf("count new certificates: %w", err)
	}
	return created, nil
}

// ClaimNextIssuanceJob leases the next due job to a worker. It prefers the
// application with the fewest running jobs, so one application cannot hold all
// workers while others wait. Applications with the same number draw lots: with
// a fixed order, the longest queue would win each time. Inside an application,
// work that protects an issued certificate goes before its replacement, and
// both before new certificates.
//
// The turn of a job also counts the jobs of its application that wait before
// it. Workers that claim at the same time skip each other's row, and the next
// row in this order belongs to another application.
func (r Repository) ClaimNextIssuanceJob(ctx context.Context, params ClaimIssuanceJobParams) (IssuanceJob, error) {
	if err := validateClaimJob(params); err != nil {
		return IssuanceJob{}, err
	}
	job, err := scanIssuanceJob(r.db.QueryRow(ctx, `
with running as (
    select c.application_id, count(*) as jobs
    from certificate_issuance_jobs j
    join certificates c on c.id = j.certificate_id
    where j.status = 'running'
      and j.locked_until > now()
    group by c.application_id
), coin as materialized (
    select random() < 0.5 as retries_wait
), due as (
    select j.id, j.next_run_at, j.created_at, c.application_id,
           case
               -- A retry waits like a new certificate, but half of the claims
               -- take the retries of the first group first. So renewals that
               -- fail again and again cannot hold back all new certificates, and
               -- many new certificates cannot hold back these renewals.
               when j.attempt > 1 and (j.reason not in ('revocation_retry', 'dns_cleanup', 'renewal') or coin.retries_wait) then 3
               when j.reason in ('revocation_retry', 'dns_cleanup', 'renewal') then 1
               when j.reason in ('key_rotation', 'reissue') then 2
               else 3
           end as priority
    from certificate_issuance_jobs j
    join certificates c on c.id = j.certificate_id
    cross join coin
    where (j.status = 'pending' and j.next_run_at <= now())
       or (j.status = 'running' and j.locked_until <= now())
), waiting as (
    select d.id,
           coalesce(r.jobs, 0) + row_number() over (partition by d.application_id order by d.priority, d.next_run_at, d.created_at, d.id) as turn,
           random() as lot
    from due d
    left join running r on r.application_id = d.application_id
    order by turn, lot
    -- Enough rows for all workers that claim at the same time. Without the limit,
    -- a claim would join and sort the whole queue again.
    limit 100
), candidate as (
    select j.id
    from waiting w
    join certificate_issuance_jobs j on j.id = w.id
    where (j.status = 'pending' and j.next_run_at <= now())
       or (j.status = 'running' and j.locked_until <= now())
    order by w.turn, w.lot
    for update of j skip locked
    limit 1
), job as (
    update certificate_issuance_jobs j
    set status = 'running',
        attempt = case when j.status = 'running' then j.attempt + 1 else j.attempt end,
        locked_by = $1,
        locked_until = $2,
        started_at = coalesce(j.started_at, now()),
        completed_at = null,
        updated_at = now()
    from candidate
    where j.id = candidate.id
    returning `+prefixedIssuanceJobColumnsSQL("j")+`
)
select * from job`, params.WorkerID, params.LockedUntil))
	if err != nil {
		return IssuanceJob{}, fmt.Errorf("claim certificate issuance job: %w", err)
	}
	return job, nil
}

func (r Repository) RenewIssuanceJobLease(ctx context.Context, params RenewIssuanceJobLeaseParams) (IssuanceJob, error) {
	if err := validateRenewIssuanceJobLease(params); err != nil {
		return IssuanceJob{}, err
	}
	job, err := scanIssuanceJob(r.db.QueryRow(ctx, `
update certificate_issuance_jobs j
set locked_until = greatest(j.locked_until, $3),
    updated_at = now()
where j.id = $1
  and j.status = 'running'
  and j.locked_by = $2
  and j.locked_until > now()
returning `+prefixedIssuanceJobColumnsSQL("j"), params.JobID, params.WorkerID, params.LockedUntil))
	if err != nil {
		return IssuanceJob{}, fmt.Errorf("renew certificate issuance job lease: %w", err)
	}
	return job, nil
}

func (r Repository) SucceedIssuanceJob(ctx context.Context, params SucceedIssuanceJobParams) (IssuanceJob, error) {
	if err := validateSucceedJob(params); err != nil {
		return IssuanceJob{}, err
	}
	job, err := scanIssuanceJob(r.db.QueryRow(ctx, `
with job as (
    update certificate_issuance_jobs j
    set status = 'succeeded',
        locked_by = null,
        locked_until = null,
        completed_at = coalesce(j.completed_at, now()),
        failure_code = null,
        failure_message = null,
        updated_at = now()
    where j.id = $1
      and (
          (j.status = 'running' and j.locked_by = $2 and j.locked_until > now())
          or j.status = 'succeeded'
      )
    returning `+prefixedIssuanceJobColumnsSQL("j")+`
)
select * from job`, params.JobID, params.WorkerID))
	if err != nil {
		return IssuanceJob{}, fmt.Errorf("succeed certificate issuance job: %w", err)
	}
	return job, nil
}

func (r Repository) FailIssuanceJob(ctx context.Context, params FailIssuanceJobParams) (IssuanceJob, error) {
	if err := validateFailJob(&params); err != nil {
		return IssuanceJob{}, err
	}
	retryAfter := params.RetryAfter
	if retryAfter <= 0 {
		retryAfter = time.Minute
	}
	nextRunAt := time.Now().UTC().Add(retryAfter)
	job, err := scanIssuanceJob(r.db.QueryRow(ctx, `
with job as (
    update certificate_issuance_jobs j
    set status = case when $5 and ($6 = 0 or j.attempt < $6) then 'pending' else 'failed' end,
        attempt = case when $5 and ($6 = 0 or j.attempt < $6) then j.attempt + 1 else j.attempt end,
        locked_by = null,
        locked_until = null,
        next_run_at = case when $5 and ($6 = 0 or j.attempt < $6) then $7 else j.next_run_at end,
        completed_at = case when $5 and ($6 = 0 or j.attempt < $6) then null else coalesce(j.completed_at, now()) end,
        failure_code = case when $5 and ($6 = 0 or j.attempt < $6) then null else $3 end,
        failure_message = case when $5 and ($6 = 0 or j.attempt < $6) then null else $4 end,
        updated_at = now()
    where j.id = $1
      and (
          (j.status = 'running' and j.locked_by = $2 and j.locked_until > now())
          or j.status = 'failed'
      )
    returning `+prefixedIssuanceJobColumnsSQL("j")+`
), version_update as (
    update certificate_versions
    set status = 'failed',
        completed_at = coalesce(completed_at, now()),
        failure_code = $3,
        failure_message = $4,
        updated_at = now()
    where id = (select certificate_version_id from job)
      and status = 'issuing'
      and (select status from job) = 'failed'
    returning certificate_id
), cert_update as (
    update certificates c
    set status = case when valid_material.exists then 'ready' else 'failed' end,
        failure_code = case when valid_material.exists then null else $3 end,
        failure_message = case when valid_material.exists then null else $4 end,
        updated_at = now()
    from (
        select exists (
            select 1
            from certificate_versions v
            where v.certificate_id = (select certificate_id from version_update)
              and v.status = 'valid'
              and v.cert_pem is not null
              and v.chain_pem is not null
              and v.fullchain_pem is not null
              and v.private_key_pem is not null
              and v.material_etag is not null
              and v.not_before <= now()
              and v.not_after > now()
        ) as exists
    ) valid_material
    where c.id = (select certificate_id from version_update)
    returning 1
)
select * from job`, params.JobID, params.WorkerID, params.FailureCode, params.FailureMessage, params.Retryable, params.MaxAttempts, nextRunAt))
	if err != nil {
		return IssuanceJob{}, fmt.Errorf("fail certificate issuance job: %w", err)
	}
	return job, nil
}

func (r Repository) RecordDNSChallenge(ctx context.Context, params RecordDNSChallengeParams) (DNSChallengeRecord, error) {
	if params.ID == "" {
		id, err := storage.NewUUID()
		if err != nil {
			return DNSChallengeRecord{}, err
		}
		params.ID = id
	}
	if err := validateRecordDNSChallenge(&params); err != nil {
		return DNSChallengeRecord{}, err
	}
	record, err := scanDNSChallenge(r.db.QueryRow(ctx, `
insert into dns_challenge_records (
    id, issuance_job_id, certificate_id, certificate_version_id, dns_provider_id, dns_provider_zone_id,
    authorization_identifier, record_name, txt_value_encrypted, status,
    presented_at, validated_at
) values (
    $1, $2, $3, $4, $5, $6,
    $7, $8, $9, $10,
    case when $10 in ('presented', 'validated', 'cleanup_pending') then now() else null end,
    case when $10 in ('validated', 'cleanup_pending') then now() else null end
)
on conflict (issuance_job_id, record_name, txt_value_encrypted) do update
set updated_at = dns_challenge_records.updated_at
returning `+dnsChallengeReturningSQL(),
		params.ID, params.IssuanceJobID, params.CertificateID, params.CertificateVersionID,
		params.DNSProviderID, params.DNSProviderZoneID, params.AuthorizationIdentifier,
		params.RecordName, params.TXTValueEncrypted, string(params.Status)))
	if err != nil {
		return DNSChallengeRecord{}, fmt.Errorf("record dns challenge: %w", err)
	}
	return record, nil
}

func (r Repository) MarkDNSChallengePresented(ctx context.Context, params MarkDNSChallengePresentedParams) (DNSChallengeRecord, error) {
	if err := storage.ValidateUUID(params.ID, "dns_challenge_record_id"); err != nil {
		return DNSChallengeRecord{}, err
	}
	record, err := scanDNSChallenge(r.db.QueryRow(ctx, `
update dns_challenge_records
set status = case when status in ('pending', 'cleaned', 'cleanup_failed') then 'presented' else status end,
    presented_at = case when status in ('pending', 'cleaned', 'cleanup_failed') then now() else coalesce(presented_at, now()) end,
    validated_at = case when status in ('cleaned', 'cleanup_failed') then null else validated_at end,
    cleaned_at = case when status in ('cleaned', 'cleanup_failed') then null else cleaned_at end,
    failure_code = case when status = 'cleanup_failed' then null else failure_code end,
    failure_message = case when status = 'cleanup_failed' then null else failure_message end,
    updated_at = now()
where id = $1
returning `+dnsChallengeReturningSQL(), params.ID))
	if err != nil {
		return DNSChallengeRecord{}, fmt.Errorf("mark dns challenge presented: %w", err)
	}
	return record, nil
}

func (r Repository) ListDNSChallenges(ctx context.Context, params ListDNSChallengesParams) ([]DNSChallengeRecord, error) {
	query, args, err := r.listDNSChallengesQuery(params)
	if err != nil {
		return nil, err
	}
	rows, err := r.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list dns challenges: %w", err)
	}
	defer rows.Close()
	var records []DNSChallengeRecord
	for rows.Next() {
		record, err := scanDNSChallenge(rows)
		if err != nil {
			return nil, fmt.Errorf("list dns challenges: %w", err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list dns challenges: %w", err)
	}
	return records, nil
}

func (r Repository) MarkDNSChallengeCleanup(ctx context.Context, params MarkDNSChallengeCleanupParams) (DNSChallengeRecord, error) {
	if err := validateMarkDNSChallengeCleanup(&params); err != nil {
		return DNSChallengeRecord{}, err
	}
	record, err := scanDNSChallenge(r.db.QueryRow(ctx, `
update dns_challenge_records
set status = $2,
    presented_at = case when $2 in ('cleanup_pending', 'cleanup_failed', 'cleaned') then coalesce(presented_at, now()) else presented_at end,
    validated_at = case when $2 in ('cleanup_pending', 'cleanup_failed', 'cleaned') then coalesce(validated_at, now()) else validated_at end,
    cleaned_at = case when $2 = 'cleaned' then now() else null end,
    failure_code = case when $2 = 'cleanup_failed' then $3 else null end,
    failure_message = case when $2 = 'cleanup_failed' then $4 else null end,
    updated_at = now()
where id = $1
returning `+dnsChallengeReturningSQL(), params.ID, string(params.Status), params.FailureCode, params.FailureMessage))
	if err != nil {
		return DNSChallengeRecord{}, fmt.Errorf("mark dns challenge cleanup: %w", err)
	}
	return record, nil
}

func (r Repository) RecordEvent(ctx context.Context, params RecordEventParams) (Event, error) {
	if params.ID == "" {
		id, err := storage.NewUUID()
		if err != nil {
			return Event{}, err
		}
		params.ID = id
	}
	if err := validateRecordEvent(&params); err != nil {
		return Event{}, err
	}
	event, err := scanEvent(r.db.QueryRow(ctx, `
insert into certificate_events (
    id, certificate_id, certificate_version_id, issuance_job_id,
    event_type, result, correlation_id, message, metadata
) values (
    $1, $2, $3, $4,
    $5, $6, $7, $8, $9
)
returning `+eventReturningSQL(),
		params.ID, params.CertificateID, params.CertificateVersionID, params.IssuanceJobID,
		params.EventType, string(params.Result), params.CorrelationID, params.Message, []byte(params.Metadata)))
	if err != nil {
		return Event{}, fmt.Errorf("record certificate event: %w", err)
	}
	return event, nil
}

func (r Repository) ListEvents(ctx context.Context, params ListEventsParams) ([]Event, error) {
	query, args, err := r.listEventsQuery(params, false)
	if err != nil {
		return nil, err
	}
	rows, err := r.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list certificate events: %w", err)
	}
	defer rows.Close()
	var events []Event
	for rows.Next() {
		event, err := scanEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("list certificate events: %w", err)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list certificate events: %w", err)
	}
	return events, nil
}

func (r Repository) CountEvents(ctx context.Context, params ListEventsParams) (int64, error) {
	query, args, err := r.listEventsQuery(params, true)
	if err != nil {
		return 0, err
	}
	var total int64
	if err := r.db.QueryRow(ctx, query, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("count certificate events: %w", err)
	}
	return total, nil
}

func (r Repository) listQuery(params ListCertificatesParams, count bool) (string, []any, error) {
	opts, err := storage.NormalizeListOptions(params.ListOptions)
	if err != nil {
		return "", nil, err
	}
	if err := validateList(&params); err != nil {
		return "", nil, err
	}
	where, args := listWhere(params)
	if count {
		query := "select count(*)::bigint from certificates c"
		if len(where) > 0 {
			query += " where " + strings.Join(where, " and ")
		}
		return query, args, nil
	}
	args = append(args, opts.Limit, opts.Offset)
	query := "select " + certificateSelectSQL("c") + " from certificates c"
	if len(where) > 0 {
		query += " where " + strings.Join(where, " and ")
	}
	query += " order by " + listOrderSQL(params.Sort)
	query += fmt.Sprintf(" limit $%d offset $%d", len(args)-1, len(args))
	return query, args, nil
}

// listWhere builds the filter of the certificate list. The list, its count,
// and the summary use the same filter. validateList must run first.
func listWhere(params ListCertificatesParams) ([]string, []any) {
	var args []any
	var where []string
	add := func(clause string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if params.ApplicationID != nil {
		add("c.application_id = $%d", *params.ApplicationID)
	}
	if len(params.ApplicationIDs) > 0 {
		placeholders := make([]string, 0, len(params.ApplicationIDs))
		for _, id := range params.ApplicationIDs {
			args = append(args, id)
			placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
		}
		where = append(where, "c.application_id in ("+strings.Join(placeholders, ", ")+")")
	}
	if params.IssuerID != nil {
		add("c.issuer_id = $%d", *params.IssuerID)
	}
	if len(params.Statuses) > 0 {
		statuses := make([]string, 0, len(params.Statuses))
		for _, status := range params.Statuses {
			statuses = append(statuses, string(status))
		}
		add("c.status = any($%d::text[])", statuses)
	}
	if params.Enabled != nil {
		add("c.enabled = $%d", *params.Enabled)
	}
	if params.KeyType != nil {
		add("c.key_type = $%d", string(*params.KeyType))
	}
	if len(params.NormalizedSANs) > 0 {
		add("c.normalized_sans = $%d::text[]", params.NormalizedSANs)
	}
	if params.Search != "" {
		add(`exists (select 1 from unnest(c.normalized_sans) as search_san where search_san like $%d escape '\')`, "%"+escapeLike(strings.ToLower(params.Search))+"%")
	}
	if params.ExpiresBefore != nil {
		add(`coalesce((
			select v.not_after <= $%d
			from certificate_versions v
			where v.certificate_id = c.id
			  and v.status = 'valid'
			order by v.version desc
			limit 1
		), false)`, *params.ExpiresBefore)
	}
	if params.NeedsAttention != nil {
		if *params.NeedsAttention {
			where = append(where, certsql.NeedsAttention("c"))
		} else {
			where = append(where, "not "+certsql.NeedsAttention("c"))
		}
	}
	if !params.IncludeDeleted {
		where = append(where, "c.deleted_at is null")
	}
	return where, args
}

// listOrderSQL is the ORDER BY of the certificate list. The expiry orders
// put certificates without a valid version last and break ties by id.
func listOrderSQL(sort ListSort) string {
	switch sort {
	case ListSortExpiresAsc:
		return certsql.NewestValidNotAfter("c") + " asc nulls last, c.id asc"
	case ListSortExpiresDesc:
		return certsql.NewestValidNotAfter("c") + " desc nulls last, c.id asc"
	default:
		return "c.created_at desc, c.id desc"
	}
}

// escapeLike escapes the LIKE wildcards of a user value. The query uses
// escape '\'.
func escapeLike(value string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(value)
}

// SummaryExpiryWeeks is the number of weeks in Summary.ExpiryWeeks.
const SummaryExpiryWeeks = 12

// Summary returns certificate counts for the certificates that match the list
// filter (without paging and sort).
func (r Repository) Summary(ctx context.Context, params ListCertificatesParams) (Summary, error) {
	if err := validateList(&params); err != nil {
		return Summary{}, err
	}
	where, args := listWhere(params)
	statuses := summaryStatuses()
	columns := []string{"count(*)::bigint"}
	for _, status := range statuses {
		columns = append(columns, fmt.Sprintf("count(*) filter (where status = '%s')::bigint", status))
	}
	columns = append(columns,
		"count(*) filter (where not enabled)::bigint",
		"count(*) filter (where active_not_after <= now() + interval '7 days')::bigint",
		"count(*) filter (where active_not_after <= now() + interval '30 days')::bigint",
		"count(*) filter (where needs_attention)::bigint",
	)
	for week := 0; week < SummaryExpiryWeeks; week++ {
		columns = append(columns, fmt.Sprintf(
			"count(*) filter (where active_not_after >= now() + interval '%d days' and active_not_after < now() + interval '%d days')::bigint",
			week*7, (week+1)*7))
	}
	columns = append(columns, "now()")
	query := `with summary_base as (
select c.status, c.enabled,
    ` + certsql.ActiveValidNotAfter("c") + ` as active_not_after,
    ` + certsql.NeedsAttention("c") + ` as needs_attention
from certificates c`
	if len(where) > 0 {
		query += "\nwhere " + strings.Join(where, " and ")
	}
	query += "\n)\nselect " + strings.Join(columns, ",\n    ") + "\nfrom summary_base"
	var out Summary
	byStatus := make([]int64, len(statuses))
	weeks := make([]int64, SummaryExpiryWeeks)
	var now time.Time
	dest := []any{&out.Total}
	for i := range byStatus {
		dest = append(dest, &byStatus[i])
	}
	dest = append(dest, &out.Disabled, &out.ExpiringWithin7Days, &out.ExpiringWithin30Days, &out.NeedsAttention)
	for i := range weeks {
		dest = append(dest, &weeks[i])
	}
	dest = append(dest, &now)
	if err := r.db.QueryRow(ctx, query, args...).Scan(dest...); err != nil {
		return Summary{}, fmt.Errorf("summarize certificates: %w", err)
	}
	out.ByStatus = make(map[Status]int64, len(statuses))
	for i, status := range statuses {
		out.ByStatus[status] = byStatus[i]
	}
	out.ExpiryWeeks = make([]SummaryWeek, SummaryExpiryWeeks)
	for i := range weeks {
		out.ExpiryWeeks[i] = SummaryWeek{StartsAt: now.Add(time.Duration(i) * 7 * 24 * time.Hour).UTC(), Count: weeks[i]}
	}
	return out, nil
}

// summaryStatuses are the statuses that Summary.ByStatus counts: every
// status except deleted.
func summaryStatuses() []Status {
	return []Status{StatusPending, StatusValidatingDNS, StatusIssuing, StatusReady, StatusRenewing, StatusRotatingKey, StatusExpired, StatusRevoked, StatusFailed}
}

func (r Repository) listDNSChallengesQuery(params ListDNSChallengesParams) (string, []any, error) {
	opts, err := storage.NormalizeListOptions(params.ListOptions)
	if err != nil {
		return "", nil, err
	}
	var args []any
	var where []string
	add := func(clause string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	for field, value := range map[string]*string{
		"issuance_job_id":        params.IssuanceJobID,
		"certificate_id":         params.CertificateID,
		"certificate_version_id": params.CertificateVersionID,
	} {
		if value != nil {
			if err := storage.ValidateUUID(*value, field); err != nil {
				return "", nil, err
			}
		}
	}
	if params.Status != nil {
		if err := validateDNSChallengeStatus(*params.Status); err != nil {
			return "", nil, err
		}
	}
	if params.IssuanceJobID != nil {
		add("issuance_job_id = $%d", *params.IssuanceJobID)
	}
	if params.CertificateID != nil {
		add("certificate_id = $%d", *params.CertificateID)
	}
	if params.CertificateVersionID != nil {
		add("certificate_version_id = $%d", *params.CertificateVersionID)
	}
	if params.Status != nil {
		add("status = $%d", string(*params.Status))
	}
	if params.ExcludeActiveIssuanceJobs {
		where = append(where, "not exists (select 1 from certificate_issuance_jobs j where j.id = dns_challenge_records.issuance_job_id and j.status in ('pending', 'running'))")
	}
	args = append(args, opts.Limit, opts.Offset)
	query := "select " + dnsChallengeReturningSQL() + " from dns_challenge_records"
	if len(where) > 0 {
		query += " where " + strings.Join(where, " and ")
	}
	query += fmt.Sprintf(" order by created_at desc, id desc limit $%d offset $%d", len(args)-1, len(args))
	return query, args, nil
}

func (r Repository) listEventsQuery(params ListEventsParams, count bool) (string, []any, error) {
	opts, err := storage.NormalizeListOptions(params.ListOptions)
	if err != nil {
		return "", nil, err
	}
	if err := storage.ValidateUUID(params.CertificateID, "certificate_id"); err != nil {
		return "", nil, err
	}
	var args []any
	var where []string
	add := func(clause string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	add("certificate_id = $%d", params.CertificateID)
	if params.CertificateVersionID != nil {
		if err := storage.ValidateUUID(*params.CertificateVersionID, "certificate_version_id"); err != nil {
			return "", nil, err
		}
		add("certificate_version_id = $%d", *params.CertificateVersionID)
	}
	if params.IssuanceJobID != nil {
		if err := storage.ValidateUUID(*params.IssuanceJobID, "issuance_job_id"); err != nil {
			return "", nil, err
		}
		add("issuance_job_id = $%d", *params.IssuanceJobID)
	}
	if params.EventType != nil {
		if !eventTypeRE.MatchString(*params.EventType) {
			return "", nil, errors.New("event_type is invalid")
		}
		add("event_type = $%d", *params.EventType)
	}
	if params.Result != nil {
		if *params.Result != EventResultSuccess && *params.Result != EventResultFailure {
			return "", nil, errors.New("event result is invalid")
		}
		add("result = $%d", string(*params.Result))
	}
	if count {
		return "select count(*)::bigint from certificate_events where " + strings.Join(where, " and "), args, nil
	}
	args = append(args, opts.Limit, opts.Offset)
	query := "select " + eventReturningSQL() + " from certificate_events where " + strings.Join(where, " and ")
	query += fmt.Sprintf(" order by created_at asc, id asc limit $%d offset $%d", len(args)-1, len(args))
	return query, args, nil
}

func certificateSelectSQL(prefix string) string {
	return prefix + `.id, ` + prefix + `.enabled, ` + prefix + `.normalized_sans, ` + prefix + `.key_type, ` + prefix + `.issuer_id, ` +
		`(select i.name from issuers i where i.id = ` + prefix + `.issuer_id), ` +
		prefix + `.application_id, ` + prefix + `.status, ` + prefix + `.failure_code, ` + prefix + `.failure_message, ` +
		prefix + `.revocation_reason, ` + prefix + `.revoked_at, ` + prefix + `.revoked_by_user_id, ` +
		prefix + `.created_at, ` + prefix + `.updated_at, ` + prefix + `.deleted_at, ` +
		`(select count(*) from certificate_versions where certificate_id = ` + prefix + `.id)::bigint, ` +
		`exists (select 1 from certificate_versions v where v.certificate_id = ` + prefix + `.id and v.status = 'valid' and v.cert_pem is not null and v.chain_pem is not null and v.fullchain_pem is not null and v.private_key_pem is not null and v.material_etag is not null and v.not_before <= now() and v.not_after > now() and ` + prefix + `.status not in ('failed', 'deleted')), ` +
		`exists (select 1 from certificate_versions v where v.certificate_id = ` + prefix + `.id and v.status = 'issuing'), ` +
		certsql.RenewalNotBefore(prefix) + `, ` +
		certsql.AttentionReasonsArray(prefix)
}

func certificateReturningSQL() string {
	return `id, enabled, normalized_sans, key_type, issuer_id, (select i.name from issuers i where i.id = certificates.issuer_id), application_id, status, failure_code, failure_message,
    revocation_reason, revoked_at, revoked_by_user_id, created_at, updated_at, deleted_at,
    (select count(*) from certificate_versions where certificate_id = certificates.id)::bigint,
    exists (select 1 from certificate_versions v where v.certificate_id = certificates.id and v.status = 'valid' and v.cert_pem is not null and v.chain_pem is not null and v.fullchain_pem is not null and v.private_key_pem is not null and v.material_etag is not null and v.not_before <= now() and v.not_after > now() and certificates.status not in ('failed', 'deleted')),
    exists (select 1 from certificate_versions v where v.certificate_id = certificates.id and v.status = 'issuing'), ` +
		certsql.RenewalNotBefore("certificates") + `, ` +
		certsql.AttentionReasonsArray("certificates")
}

func certificateVersionSelectSQL(prefix string) string {
	return prefix + `.id, ` + prefix + `.certificate_id, ` + prefix + `.version, ` + prefix + `.status, ` +
		prefix + `.reason, ` + prefix + `.cert_pem, ` + prefix + `.chain_pem, ` + prefix + `.fullchain_pem, ` +
		prefix + `.private_key_pem, ` + prefix + `.not_before, ` + prefix + `.not_after, ` +
		prefix + `.serial_number, ` + prefix + `.fingerprint_sha256, ` + prefix + `.key_fingerprint_sha256, ` +
		prefix + `.material_etag, ` + prefix + `.acme_order_url, ` + prefix + `.certificate_url, ` +
		prefix + `.revocation_reason, ` + prefix + `.revoked_at, ` + prefix + `.revoked_by_user_id, ` +
		prefix + `.issuer_revocation_status, ` + prefix + `.issuer_revocation_attempts, ` + prefix + `.issuer_revoked_at, ` +
		prefix + `.issuer_revocation_failure_code, ` + prefix + `.issuer_revocation_failure_message, ` +
		prefix + `.created_at, ` + prefix + `.updated_at, ` + prefix + `.started_at, ` + prefix + `.completed_at, ` +
		prefix + `.issued_at, ` + prefix + `.failure_code, ` + prefix + `.failure_message`
}

func certificateVersionReturningSQL() string {
	return `id, certificate_id, version, status, reason, cert_pem, chain_pem, fullchain_pem,
	    private_key_pem, not_before, not_after, serial_number, fingerprint_sha256, key_fingerprint_sha256,
	    material_etag, acme_order_url, certificate_url, revocation_reason, revoked_at, revoked_by_user_id,
	    issuer_revocation_status, issuer_revocation_attempts,
	    issuer_revoked_at, issuer_revocation_failure_code, issuer_revocation_failure_message,
	    created_at, updated_at, started_at, completed_at, issued_at, failure_code, failure_message`
}

func issuanceJobReturningSQL() string {
	return `id, certificate_id, certificate_version_id, reason, status, attempt, locked_by, locked_until,
    next_run_at, started_at, completed_at, failure_code, failure_message, created_at, updated_at`
}

func prefixedIssuanceJobColumnsSQL(prefix string) string {
	return prefix + `.id, ` + prefix + `.certificate_id, ` + prefix + `.certificate_version_id, ` +
		prefix + `.reason, ` + prefix + `.status, ` + prefix + `.attempt, ` + prefix + `.locked_by, ` +
		prefix + `.locked_until, ` + prefix + `.next_run_at, ` + prefix + `.started_at, ` + prefix + `.completed_at, ` +
		prefix + `.failure_code, ` + prefix + `.failure_message, ` + prefix + `.created_at, ` + prefix + `.updated_at`
}

func dnsChallengeReturningSQL() string {
	return `id, issuance_job_id, certificate_id, certificate_version_id, dns_provider_id, dns_provider_zone_id,
    authorization_identifier, record_name, txt_value_encrypted, status, presented_at, validated_at,
    cleaned_at, failure_code, failure_message, created_at, updated_at`
}

func eventReturningSQL() string {
	return `id, certificate_id, certificate_version_id, issuance_job_id, event_type, result,
    correlation_id, message, metadata, created_at`
}

type scanner interface {
	Scan(...any) error
}

func scanCertificate(row scanner) (Certificate, error) {
	var cert Certificate
	var keyType, status string
	var issuerName, failureCode, failureMessage, revocationReason, revokedByUserID sql.NullString
	var revokedAt, deletedAt, renewalNotBefore sql.NullTime
	if err := row.Scan(
		&cert.ID,
		&cert.Enabled,
		&cert.NormalizedSANs,
		&keyType,
		&cert.IssuerID,
		&issuerName,
		&cert.ApplicationID,
		&status,
		&failureCode,
		&failureMessage,
		&revocationReason,
		&revokedAt,
		&revokedByUserID,
		&cert.CreatedAt,
		&cert.UpdatedAt,
		&deletedAt,
		&cert.VersionCount,
		&cert.HasActiveValidVersion,
		&cert.HasIssuingVersion,
		&renewalNotBefore,
		&cert.AttentionReasons,
	); err != nil {
		return Certificate{}, err
	}
	cert.RenewalNotBefore = timePtr(renewalNotBefore)
	if cert.AttentionReasons == nil {
		cert.AttentionReasons = []string{}
	}
	cert.KeyType = KeyType(keyType)
	cert.Status = Status(status)
	if issuerName.Valid {
		cert.IssuerName = issuerName.String
	}
	cert.FailureCode = stringPtr(failureCode)
	cert.FailureMessage = stringPtr(failureMessage)
	if revocationReason.Valid {
		value := RevocationReason(revocationReason.String)
		cert.RevocationReason = &value
	}
	cert.RevokedAt = timePtr(revokedAt)
	cert.RevokedByUserID = stringPtr(revokedByUserID)
	cert.DeletedAt = timePtr(deletedAt)
	return cert, nil
}

func scanCertificateVersion(row scanner) (CertificateVersion, error) {
	return scanCertificateVersionWith(row)
}

func scanCertificateVersionWith(row scanner, extraDestinations ...any) (CertificateVersion, error) {
	var version CertificateVersion
	var status, reason string
	var certPEM, chainPEM, fullchainPEM, privateKeyPEM sql.NullString
	var serialNumber, fingerprint, keyFingerprint, etag sql.NullString
	var acmeOrderURL, certificateURL, issuerRevocationStatus sql.NullString
	var revocationReason, revokedByUserID sql.NullString
	var revocationFailureCode, revocationFailureMessage sql.NullString
	var failureCode, failureMessage sql.NullString
	var notBefore, notAfter, revokedAt, issuerRevokedAt, startedAt, completedAt, issuedAt sql.NullTime
	destinations := []any{
		&version.ID,
		&version.CertificateID,
		&version.Version,
		&status,
		&reason,
		&certPEM,
		&chainPEM,
		&fullchainPEM,
		&privateKeyPEM,
		&notBefore,
		&notAfter,
		&serialNumber,
		&fingerprint,
		&keyFingerprint,
		&etag,
		&acmeOrderURL,
		&certificateURL,
		&revocationReason,
		&revokedAt,
		&revokedByUserID,
		&issuerRevocationStatus,
		&version.IssuerRevocationAttempts,
		&issuerRevokedAt,
		&revocationFailureCode,
		&revocationFailureMessage,
		&version.CreatedAt,
		&version.UpdatedAt,
		&startedAt,
		&completedAt,
		&issuedAt,
		&failureCode,
		&failureMessage,
	}
	destinations = append(destinations, extraDestinations...)
	if err := row.Scan(destinations...); err != nil {
		return CertificateVersion{}, err
	}
	version.Status = VersionStatus(status)
	version.Reason = IssuanceReason(reason)
	version.CertPEM = stringPtr(certPEM)
	version.ChainPEM = stringPtr(chainPEM)
	version.FullchainPEM = stringPtr(fullchainPEM)
	version.PrivateKeyPEMEncrypted = stringPtr(privateKeyPEM)
	version.NotBefore = timePtr(notBefore)
	version.NotAfter = timePtr(notAfter)
	version.SerialNumber = stringPtr(serialNumber)
	version.FingerprintSHA256 = stringPtr(fingerprint)
	version.KeyFingerprintSHA256 = stringPtr(keyFingerprint)
	version.MaterialETag = stringPtr(etag)
	version.ACMEOrderURL = stringPtr(acmeOrderURL)
	version.CertificateURL = stringPtr(certificateURL)
	if revocationReason.Valid {
		value := RevocationReason(revocationReason.String)
		version.RevocationReason = &value
	}
	version.RevokedAt = timePtr(revokedAt)
	version.RevokedByUserID = stringPtr(revokedByUserID)
	if issuerRevocationStatus.Valid {
		value := IssuerRevocationStatus(issuerRevocationStatus.String)
		version.IssuerRevocationStatus = &value
	}
	version.IssuerRevokedAt = timePtr(issuerRevokedAt)
	version.IssuerRevocationFailureCode = stringPtr(revocationFailureCode)
	version.IssuerRevocationFailureMessage = stringPtr(revocationFailureMessage)
	version.StartedAt = timePtr(startedAt)
	version.CompletedAt = timePtr(completedAt)
	version.IssuedAt = timePtr(issuedAt)
	version.FailureCode = stringPtr(failureCode)
	version.FailureMessage = stringPtr(failureMessage)
	return version, nil
}

func scanRenewalCandidate(row scanner) (RenewalCandidate, error) {
	var renewalNotBefore time.Time
	var applicationID, issuerID string
	var normalizedSANs []string
	version, err := scanCertificateVersionWith(row, &renewalNotBefore, &applicationID, &normalizedSANs, &issuerID)
	if err != nil {
		return RenewalCandidate{}, err
	}
	return RenewalCandidate{CertificateID: version.CertificateID, ApplicationID: applicationID, IssuerID: issuerID, NormalizedSANs: normalizedSANs, ActiveVersion: version, RenewalNotBefore: renewalNotBefore}, nil
}

func scanIssuanceJob(row scanner) (IssuanceJob, error) {
	var job IssuanceJob
	var certificateVersionID, lockedBy, failureCode, failureMessage sql.NullString
	var reason, status string
	var lockedUntil, startedAt, completedAt sql.NullTime
	if err := row.Scan(
		&job.ID,
		&job.CertificateID,
		&certificateVersionID,
		&reason,
		&status,
		&job.Attempt,
		&lockedBy,
		&lockedUntil,
		&job.NextRunAt,
		&startedAt,
		&completedAt,
		&failureCode,
		&failureMessage,
		&job.CreatedAt,
		&job.UpdatedAt,
	); err != nil {
		return IssuanceJob{}, err
	}
	job.CertificateVersionID = stringPtr(certificateVersionID)
	job.Reason = JobReason(reason)
	job.Status = JobStatus(status)
	job.LockedBy = stringPtr(lockedBy)
	job.LockedUntil = timePtr(lockedUntil)
	job.StartedAt = timePtr(startedAt)
	job.CompletedAt = timePtr(completedAt)
	job.FailureCode = stringPtr(failureCode)
	job.FailureMessage = stringPtr(failureMessage)
	return job, nil
}

func scanDNSChallenge(row scanner) (DNSChallengeRecord, error) {
	var record DNSChallengeRecord
	var status string
	var presentedAt, validatedAt, cleanedAt sql.NullTime
	var failureCode, failureMessage sql.NullString
	if err := row.Scan(
		&record.ID,
		&record.IssuanceJobID,
		&record.CertificateID,
		&record.CertificateVersionID,
		&record.DNSProviderID,
		&record.DNSProviderZoneID,
		&record.AuthorizationIdentifier,
		&record.RecordName,
		&record.TXTValueEncrypted,
		&status,
		&presentedAt,
		&validatedAt,
		&cleanedAt,
		&failureCode,
		&failureMessage,
		&record.CreatedAt,
		&record.UpdatedAt,
	); err != nil {
		return DNSChallengeRecord{}, err
	}
	record.Status = DNSChallengeStatus(status)
	record.PresentedAt = timePtr(presentedAt)
	record.ValidatedAt = timePtr(validatedAt)
	record.CleanedAt = timePtr(cleanedAt)
	record.FailureCode = stringPtr(failureCode)
	record.FailureMessage = stringPtr(failureMessage)
	return record, nil
}

func scanEvent(row scanner) (Event, error) {
	var event Event
	var certificateVersionID, issuanceJobID, correlationID, message sql.NullString
	var result string
	var metadata []byte
	if err := row.Scan(
		&event.ID,
		&event.CertificateID,
		&certificateVersionID,
		&issuanceJobID,
		&event.EventType,
		&result,
		&correlationID,
		&message,
		&metadata,
		&event.CreatedAt,
	); err != nil {
		return Event{}, err
	}
	event.CertificateVersionID = stringPtr(certificateVersionID)
	event.IssuanceJobID = stringPtr(issuanceJobID)
	event.Result = EventResult(result)
	event.CorrelationID = stringPtr(correlationID)
	event.Message = stringPtr(message)
	event.Metadata = append(json.RawMessage(nil), metadata...)
	return event, nil
}

func statusForIssuanceReason(reason IssuanceReason) Status {
	switch reason {
	case IssuanceReasonRenewal:
		return StatusRenewing
	case IssuanceReasonKeyRotation:
		return StatusRotatingKey
	case IssuanceReasonReissue:
		return StatusIssuing
	default:
		return StatusIssuing
	}
}

func stringPtr(value sql.NullString) *string {
	if !value.Valid {
		return nil
	}
	return &value.String
}

func timePtr(value sql.NullTime) *time.Time {
	if !value.Valid {
		return nil
	}
	return &value.Time
}
