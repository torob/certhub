package issuers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/vaultpki"
)

type Type string

const (
	TypeACME  Type = "acme"
	TypeVault Type = "vault"
)

type Status string

const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
)

type ACMEAccountStatus string

const (
	ACMEAccountStatusActive   ACMEAccountStatus = "active"
	ACMEAccountStatusDisabled ACMEAccountStatus = "disabled"
)

type Issuer struct {
	ID                   string
	Name                 string
	Type                 Type
	DirectoryURL         string
	IsDefault            bool
	Status               Status
	RenewalWindowSeconds int
	ContactEmail         string
	CreatedAt            time.Time
	UpdatedAt            time.Time
	ACMEAccountCount     int64
	ActiveACMEAccount    bool
	// CertificateCount is the number of certificates (not deleted) that use
	// this issuer.
	CertificateCount int64
	// Vault is set only for TypeVault issuers.
	Vault *VaultConfig
}

// VaultConfig is the Vault PKI configuration of a vault issuer. The AppRole
// credentials are not part of it: they are write-only and only
// GetVaultAuthEncrypted reads them.
type VaultConfig struct {
	Address       string
	Mount         string
	Role          string
	AuthMount     string
	AuthUpdatedAt time.Time
}

type ACMEAccount struct {
	ID                     string
	IssuerID               string
	Email                  string
	AccountURL             string
	PrivateKeyPEMEncrypted string
	Status                 ACMEAccountStatus
	CreatedAt              time.Time
	UpdatedAt              time.Time
}

type Repository struct {
	db storage.DBTX
}

func NewRepository(db storage.DBTX) Repository {
	return Repository{db: db}
}

type CreateIssuerParams struct {
	ID                   string
	Name                 string
	Type                 Type
	DirectoryURL         string
	IsDefault            bool
	Status               Status
	RenewalWindowSeconds int
	ContactEmail         string
	// Vault is required for TypeVault issuers and must be nil for ACME issuers.
	Vault *CreateVaultParams
}

// CreateVaultParams are the Vault fields of a new vault issuer.
// AuthEncrypted is the sealed AppRole credentials envelope that the
// repository stores. Credentials is the plain input of Service.CreateIssuer;
// the service seals it into AuthEncrypted and clears it, and the repository
// never stores it.
type CreateVaultParams struct {
	Address       string
	Mount         string
	Role          string
	AuthMount     string
	AuthEncrypted string
	Credentials   vaultpki.Credentials
}

type UpdateIssuerParams struct {
	IsDefault            storage.OptionalBool
	Status               storage.OptionalString
	RenewalWindowSeconds storage.OptionalInt
	ContactEmail         storage.OptionalString
	VaultAddress         storage.OptionalString
	VaultAuthMount       storage.OptionalString
	// VaultRole changes the Vault PKI role of a vault issuer. The Vault mount
	// is immutable.
	VaultRole storage.OptionalString
	// VaultCredentials replaces the role_id and secret_id together. Only
	// Service.UpdateIssuer reads it; the repository ignores it.
	VaultCredentials *vaultpki.Credentials
}

type ListIssuersParams struct {
	storage.ListOptions
	Status *Status
	Search string
}

type CreateACMEAccountParams struct {
	ID                     string
	IssuerID               string
	Email                  string
	AccountURL             string
	PrivateKeyPEMEncrypted string
	Status                 ACMEAccountStatus
}

type ListACMEAccountsParams struct {
	storage.ListOptions
	Status *ACMEAccountStatus
}

func (r Repository) Create(ctx context.Context, params CreateIssuerParams) (Issuer, error) {
	if r.db == nil {
		return Issuer{}, errors.New("issuers repository storage is required")
	}
	if params.ID == "" {
		id, err := storage.NewUUID()
		if err != nil {
			return Issuer{}, err
		}
		params.ID = id
	}
	if err := validateCreateIssuer(&params); err != nil {
		return Issuer{}, err
	}
	var directoryURL, contactEmail, vaultAddress, vaultMount, vaultRole, vaultAuthMount, vaultAuth *string
	if params.Type == TypeVault {
		vaultAddress = &params.Vault.Address
		vaultMount = &params.Vault.Mount
		vaultRole = &params.Vault.Role
		vaultAuthMount = &params.Vault.AuthMount
		vaultAuth = &params.Vault.AuthEncrypted
	} else {
		directoryURL = &params.DirectoryURL
		contactEmail = &params.ContactEmail
	}
	issuer, err := scanIssuer(r.db.QueryRow(ctx, `
insert into issuers (
    id, name, type, directory_url, is_default,
    status, renewal_window_seconds, contact_email,
    vault_address, vault_mount, vault_role, vault_auth_mount, vault_auth_encrypted,
    vault_auth_updated_at
) values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, case when $13::text is null then null else now() end)
returning `+issuerReturningSQL(),
		params.ID, params.Name, string(params.Type), directoryURL, params.IsDefault,
		string(params.Status), params.RenewalWindowSeconds, contactEmail,
		vaultAddress, vaultMount, vaultRole, vaultAuthMount, vaultAuth))
	if err != nil {
		return Issuer{}, fmt.Errorf("create issuer: %w", err)
	}
	return issuer, nil
}

func (r Repository) Get(ctx context.Context, id string) (Issuer, error) {
	if err := storage.ValidateUUID(id, "issuer_id"); err != nil {
		return Issuer{}, err
	}
	return r.getWhere(ctx, "i.id = $1", id)
}

// GetForUpdate reads an issuer and locks its row until the transaction ends.
// An update reads the old values with it, so that the audit event shows the
// correct old values when two updates run at the same time.
func (r Repository) GetForUpdate(ctx context.Context, id string) (Issuer, error) {
	if err := storage.ValidateUUID(id, "issuer_id"); err != nil {
		return Issuer{}, err
	}
	return r.getWhere(ctx, "i.id = $1 for update of i", id)
}

func (r Repository) GetByName(ctx context.Context, name string) (Issuer, error) {
	if err := storage.ValidateMachineName(name, "issuer_name"); err != nil {
		return Issuer{}, err
	}
	return r.getWhere(ctx, "i.name = $1", name)
}

func (r Repository) GetActiveDefault(ctx context.Context) (Issuer, error) {
	return r.getWhere(ctx, "i.status = 'active' and i.is_default")
}

func (r Repository) List(ctx context.Context, params ListIssuersParams) ([]Issuer, error) {
	query, args, err := r.listQuery(params)
	if err != nil {
		return nil, err
	}
	rows, err := r.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list issuers: %w", err)
	}
	defer rows.Close()
	var issuers []Issuer
	for rows.Next() {
		issuer, err := scanIssuer(rows)
		if err != nil {
			return nil, fmt.Errorf("list issuers: %w", err)
		}
		issuers = append(issuers, issuer)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list issuers: %w", err)
	}
	return issuers, nil
}

func (r Repository) Count(ctx context.Context, params ListIssuersParams) (int64, error) {
	query, args, err := r.countQuery(params)
	if err != nil {
		return 0, err
	}
	var total int64
	if err := r.db.QueryRow(ctx, query, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("count issuers: %w", err)
	}
	return total, nil
}

func (r Repository) Update(ctx context.Context, id string, params UpdateIssuerParams) (Issuer, error) {
	if err := storage.ValidateUUID(id, "issuer_id"); err != nil {
		return Issuer{}, err
	}
	if err := validateUpdateIssuer(&params); err != nil {
		return Issuer{}, err
	}
	var sets []string
	var args []any
	add := func(column string, value any) {
		args = append(args, value)
		sets = append(sets, fmt.Sprintf("%s = $%d", column, len(args)))
	}
	if params.IsDefault.Set {
		add("is_default", params.IsDefault.Value)
	}
	if params.Status.Set {
		add("status", *params.Status.Value)
	}
	if params.RenewalWindowSeconds.Set {
		add("renewal_window_seconds", params.RenewalWindowSeconds.Value)
	}
	if params.ContactEmail.Set {
		add("contact_email", *params.ContactEmail.Value)
	}
	if params.VaultAddress.Set {
		add("vault_address", *params.VaultAddress.Value)
	}
	if params.VaultAuthMount.Set {
		add("vault_auth_mount", *params.VaultAuthMount.Value)
	}
	if params.VaultRole.Set {
		add("vault_role", *params.VaultRole.Value)
	}
	if len(sets) == 0 {
		return r.Get(ctx, id)
	}
	if params.Status.Set && Status(*params.Status.Value) == StatusActive {
		current, err := r.Get(ctx, id)
		if err != nil {
			return Issuer{}, err
		}
		// Only ACME issuers need an active ACME account.
		if current.Type == TypeACME {
			if _, err := r.GetActiveACMEAccount(ctx, id); err != nil {
				if errors.Is(err, storage.ErrNoRows) {
					return Issuer{}, errors.New("active issuers require an active ACME account")
				}
				return Issuer{}, err
			}
		}
	}
	sets = append(sets, "updated_at = now()")
	args = append(args, id)
	issuer, err := scanIssuer(r.db.QueryRow(ctx, fmt.Sprintf(`
update issuers
set %s
where id = $%d
returning `+issuerReturningSQL(), strings.Join(sets, ", "), len(args)), args...))
	if err != nil {
		return Issuer{}, fmt.Errorf("update issuer: %w", err)
	}
	return issuer, nil
}

// GetVaultAuthEncrypted returns the sealed AppRole credentials of a vault
// issuer. It is the only query that reads vault_auth_encrypted.
func (r Repository) GetVaultAuthEncrypted(ctx context.Context, id string) (string, error) {
	if err := storage.ValidateUUID(id, "issuer_id"); err != nil {
		return "", err
	}
	var encrypted sql.NullString
	if err := r.db.QueryRow(ctx, `select vault_auth_encrypted from issuers where id = $1 and type = 'vault'`, id).Scan(&encrypted); err != nil {
		return "", fmt.Errorf("get vault issuer credentials: %w", err)
	}
	if !encrypted.Valid {
		return "", storage.ErrNoRows
	}
	return encrypted.String, nil
}

// ReplaceVaultAuth replaces the sealed AppRole credentials of a vault issuer.
func (r Repository) ReplaceVaultAuth(ctx context.Context, id, encrypted string) (Issuer, error) {
	if err := storage.ValidateUUID(id, "issuer_id"); err != nil {
		return Issuer{}, err
	}
	if err := storage.ValidateEncryptedEnvelope(&encrypted, "vault_auth_encrypted"); err != nil {
		return Issuer{}, err
	}
	issuer, err := scanIssuer(r.db.QueryRow(ctx, `
update issuers
set vault_auth_encrypted = $1, vault_auth_updated_at = now(), updated_at = now()
where id = $2 and type = 'vault'
returning `+issuerReturningSQL(), encrypted, id))
	if err != nil {
		return Issuer{}, fmt.Errorf("replace vault issuer credentials: %w", err)
	}
	return issuer, nil
}

func (r Repository) CreateACMEAccount(ctx context.Context, params CreateACMEAccountParams) (ACMEAccount, error) {
	if params.ID == "" {
		id, err := storage.NewUUID()
		if err != nil {
			return ACMEAccount{}, err
		}
		params.ID = id
	}
	if err := validateCreateACMEAccount(&params); err != nil {
		return ACMEAccount{}, err
	}
	account, err := scanACMEAccount(r.db.QueryRow(ctx, `
insert into acme_accounts (id, issuer_id, email, account_url, private_key_pem, status)
values ($1, $2, $3, $4, $5, $6)
returning `+acmeAccountReturningSQL(),
		params.ID, params.IssuerID, params.Email, params.AccountURL, params.PrivateKeyPEMEncrypted, string(params.Status)))
	if err != nil {
		return ACMEAccount{}, fmt.Errorf("create acme account: %w", err)
	}
	return account, nil
}

func (r Repository) EnsureACMEAccount(ctx context.Context, params CreateACMEAccountParams) (ACMEAccount, error) {
	if params.ID == "" {
		id, err := storage.NewUUID()
		if err != nil {
			return ACMEAccount{}, err
		}
		params.ID = id
	}
	if err := validateCreateACMEAccount(&params); err != nil {
		return ACMEAccount{}, err
	}
	account, err := scanACMEAccount(r.db.QueryRow(ctx, `
insert into acme_accounts (id, issuer_id, email, account_url, private_key_pem, status)
values ($1, $2, $3, $4, $5, $6)
on conflict (account_url) do update
set updated_at = acme_accounts.updated_at
returning `+acmeAccountReturningSQL(),
		params.ID, params.IssuerID, params.Email, params.AccountURL, params.PrivateKeyPEMEncrypted, string(params.Status)))
	if err != nil {
		return ACMEAccount{}, fmt.Errorf("ensure acme account: %w", err)
	}
	return account, nil
}

func (r Repository) GetActiveACMEAccount(ctx context.Context, issuerID string) (ACMEAccount, error) {
	if err := storage.ValidateUUID(issuerID, "issuer_id"); err != nil {
		return ACMEAccount{}, err
	}
	account, err := scanACMEAccount(r.db.QueryRow(ctx, `
select `+acmeAccountReturningSQL()+`
from acme_accounts
where issuer_id = $1
  and status = 'active'`, issuerID))
	if err != nil {
		return ACMEAccount{}, fmt.Errorf("get active acme account: %w", err)
	}
	return account, nil
}

func (r Repository) ListACMEAccounts(ctx context.Context, issuerID string, params ListACMEAccountsParams) ([]ACMEAccount, error) {
	if err := storage.ValidateUUID(issuerID, "issuer_id"); err != nil {
		return nil, err
	}
	opts, err := storage.NormalizeListOptions(params.ListOptions)
	if err != nil {
		return nil, err
	}
	var args []any
	var where []string
	args = append(args, issuerID)
	where = append(where, fmt.Sprintf("issuer_id = $%d", len(args)))
	if params.Status != nil {
		if err := validateACMEAccountStatus(*params.Status); err != nil {
			return nil, err
		}
		args = append(args, string(*params.Status))
		where = append(where, fmt.Sprintf("status = $%d", len(args)))
	}
	args = append(args, opts.Limit, opts.Offset)
	rows, err := r.db.Query(ctx, `
select `+acmeAccountReturningSQL()+`
from acme_accounts
where `+strings.Join(where, " and ")+fmt.Sprintf(`
order by created_at desc, id desc
limit $%d offset $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("list acme accounts: %w", err)
	}
	defer rows.Close()
	var accounts []ACMEAccount
	for rows.Next() {
		account, err := scanACMEAccount(rows)
		if err != nil {
			return nil, fmt.Errorf("list acme accounts: %w", err)
		}
		accounts = append(accounts, account)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list acme accounts: %w", err)
	}
	return accounts, nil
}

func (r Repository) UpdateACMEAccountStatus(ctx context.Context, accountID string, status ACMEAccountStatus) (ACMEAccount, error) {
	if err := storage.ValidateUUID(accountID, "acme_account_id"); err != nil {
		return ACMEAccount{}, err
	}
	if err := validateACMEAccountStatus(status); err != nil {
		return ACMEAccount{}, err
	}
	account, err := scanACMEAccount(r.db.QueryRow(ctx, `
update acme_accounts
set status = $1,
    updated_at = now()
where id = $2
returning `+acmeAccountReturningSQL(), string(status), accountID))
	if err != nil {
		return ACMEAccount{}, fmt.Errorf("update acme account status: %w", err)
	}
	return account, nil
}

func (r Repository) getWhere(ctx context.Context, predicate string, args ...any) (Issuer, error) {
	issuer, err := scanIssuer(r.db.QueryRow(ctx, `select `+issuerSelectColumnsSQL()+` from issuers i where `+predicate, args...))
	if err != nil {
		return Issuer{}, fmt.Errorf("get issuer: %w", err)
	}
	return issuer, nil
}

func (r Repository) listQuery(params ListIssuersParams) (string, []any, error) {
	opts, err := storage.NormalizeListOptions(params.ListOptions)
	if err != nil {
		return "", nil, err
	}
	var args []any
	var where []string
	if params.Status != nil {
		if err := validateStatus(*params.Status); err != nil {
			return "", nil, err
		}
		args = append(args, string(*params.Status))
		where = append(where, fmt.Sprintf("i.status = $%d", len(args)))
	}
	if params.Search != "" {
		if err := storage.ValidateHumanString(params.Search, "search", 1, 255); err != nil {
			return "", nil, err
		}
		args = append(args, "%"+strings.ToLower(params.Search)+"%")
		where = append(where, fmt.Sprintf("(i.name like $%d or lower(i.contact_email) like $%d)", len(args), len(args)))
	}
	args = append(args, opts.Limit, opts.Offset)
	query := `select ` + issuerSelectColumnsSQL() + ` from issuers i`
	if len(where) > 0 {
		query += " where " + strings.Join(where, " and ")
	}
	query += fmt.Sprintf(" order by i.created_at desc, i.id desc limit $%d offset $%d", len(args)-1, len(args))
	return query, args, nil
}

func (r Repository) countQuery(params ListIssuersParams) (string, []any, error) {
	if _, err := storage.NormalizeListOptions(params.ListOptions); err != nil {
		return "", nil, err
	}
	var args []any
	var where []string
	if params.Status != nil {
		if err := validateStatus(*params.Status); err != nil {
			return "", nil, err
		}
		args = append(args, string(*params.Status))
		where = append(where, fmt.Sprintf("i.status = $%d", len(args)))
	}
	if params.Search != "" {
		if err := storage.ValidateHumanString(params.Search, "search", 1, 255); err != nil {
			return "", nil, err
		}
		args = append(args, "%"+strings.ToLower(params.Search)+"%")
		where = append(where, fmt.Sprintf("(i.name like $%d or lower(i.contact_email) like $%d)", len(args), len(args)))
	}
	query := `select count(*)::bigint from issuers i`
	if len(where) > 0 {
		query += " where " + strings.Join(where, " and ")
	}
	return query, args, nil
}

// issuerSelectColumnsSQL never selects vault_auth_encrypted.
func issuerSelectColumnsSQL() string {
	return `i.id, i.name, i.type, i.directory_url, i.is_default, i.status,
    i.renewal_window_seconds, i.contact_email, i.created_at, i.updated_at,
    (select count(*) from acme_accounts where issuer_id = i.id)::bigint,
    exists(select 1 from acme_accounts where issuer_id = i.id and status = 'active'),
    i.vault_address, i.vault_mount, i.vault_role, i.vault_auth_mount, i.vault_auth_updated_at,
    (select count(*) from certificates where issuer_id = i.id and deleted_at is null)::bigint`
}

// issuerReturningSQL never returns vault_auth_encrypted.
func issuerReturningSQL() string {
	return `id, name, type, directory_url, is_default, status,
    renewal_window_seconds, contact_email, created_at, updated_at,
    (select count(*) from acme_accounts where issuer_id = issuers.id)::bigint,
    exists(select 1 from acme_accounts where issuer_id = issuers.id and status = 'active'),
    vault_address, vault_mount, vault_role, vault_auth_mount, vault_auth_updated_at,
    (select count(*) from certificates where issuer_id = issuers.id and deleted_at is null)::bigint`
}

func acmeAccountReturningSQL() string {
	return `id, issuer_id, email, account_url, private_key_pem, status, created_at, updated_at`
}

type scanner interface {
	Scan(...any) error
}

func scanIssuer(row scanner) (Issuer, error) {
	var issuer Issuer
	var typ, status string
	var directoryURL, contactEmail, vaultAddress, vaultMount, vaultRole, vaultAuthMount sql.NullString
	var vaultAuthUpdatedAt sql.NullTime
	if err := row.Scan(
		&issuer.ID,
		&issuer.Name,
		&typ,
		&directoryURL,
		&issuer.IsDefault,
		&status,
		&issuer.RenewalWindowSeconds,
		&contactEmail,
		&issuer.CreatedAt,
		&issuer.UpdatedAt,
		&issuer.ACMEAccountCount,
		&issuer.ActiveACMEAccount,
		&vaultAddress,
		&vaultMount,
		&vaultRole,
		&vaultAuthMount,
		&vaultAuthUpdatedAt,
		&issuer.CertificateCount,
	); err != nil {
		return Issuer{}, err
	}
	issuer.Type = Type(typ)
	issuer.Status = Status(status)
	issuer.DirectoryURL = directoryURL.String
	issuer.ContactEmail = contactEmail.String
	if issuer.Type == TypeVault {
		issuer.Vault = &VaultConfig{
			Address:       vaultAddress.String,
			Mount:         vaultMount.String,
			Role:          vaultRole.String,
			AuthMount:     vaultAuthMount.String,
			AuthUpdatedAt: vaultAuthUpdatedAt.Time,
		}
	}
	return issuer, nil
}

func scanACMEAccount(row scanner) (ACMEAccount, error) {
	var account ACMEAccount
	var status string
	if err := row.Scan(
		&account.ID,
		&account.IssuerID,
		&account.Email,
		&account.AccountURL,
		&account.PrivateKeyPEMEncrypted,
		&status,
		&account.CreatedAt,
		&account.UpdatedAt,
	); err != nil {
		return ACMEAccount{}, err
	}
	account.Status = ACMEAccountStatus(status)
	return account, nil
}

func validateCreateIssuer(params *CreateIssuerParams) error {
	if err := storage.ValidateUUID(params.ID, "issuer_id"); err != nil {
		return err
	}
	if err := storage.ValidateMachineName(params.Name, "issuer_name"); err != nil {
		return err
	}
	if params.Type == "" {
		params.Type = TypeACME
	}
	switch params.Type {
	case TypeACME:
		return validateCreateACMEIssuer(params)
	case TypeVault:
		return validateCreateVaultIssuer(params)
	default:
		return errors.New("issuer type is invalid")
	}
}

func validateCreateACMEIssuer(params *CreateIssuerParams) error {
	if params.Vault != nil {
		return errors.New("vault fields are not allowed for an acme issuer")
	}
	if params.DirectoryURL == "" {
		return errors.New("directory_url is required")
	}
	if err := storage.ValidatePublicHTTPSURL(&params.DirectoryURL, "directory_url"); err != nil {
		return err
	}
	if params.Status == "" {
		params.Status = StatusDisabled
	}
	if err := validateStatus(params.Status); err != nil {
		return err
	}
	if params.Status == StatusActive {
		return errors.New("active issuer creation requires an active ACME account; create disabled, add account, then activate")
	}
	if params.RenewalWindowSeconds == 0 {
		params.RenewalWindowSeconds = 2592000
	}
	if params.RenewalWindowSeconds < 86400 {
		return errors.New("renewal_window_seconds must be at least 86400")
	}
	email, err := storage.NormalizeEmail(params.ContactEmail)
	if err != nil {
		return err
	}
	params.ContactEmail = email
	return nil
}

// validateCreateVaultIssuer checks a vault issuer. It has no directory URL,
// no contact email, and is never the default. Its renewal window has no
// default, because it must fit the Vault role ttl.
func validateCreateVaultIssuer(params *CreateIssuerParams) error {
	if params.DirectoryURL != "" || params.ContactEmail != "" {
		return errors.New("directory_url and contact_email are not allowed for a vault issuer")
	}
	if params.IsDefault {
		return errors.New("a vault issuer cannot be the default issuer")
	}
	if params.Vault == nil {
		return errors.New("vault fields are required")
	}
	if err := validateVaultAddress(params.Vault.Address); err != nil {
		return err
	}
	if !vaultpki.ValidPathSegment(params.Vault.Mount) {
		return errors.New("vault.mount is invalid")
	}
	if !vaultpki.ValidPathSegment(params.Vault.Role) {
		return errors.New("vault.role is invalid")
	}
	if params.Vault.AuthMount == "" {
		params.Vault.AuthMount = vaultpki.DefaultAuthMount
	}
	if !vaultpki.ValidPathSegment(params.Vault.AuthMount) {
		return errors.New("vault.auth.mount is invalid")
	}
	if err := storage.ValidateEncryptedEnvelope(&params.Vault.AuthEncrypted, "vault_auth_encrypted"); err != nil {
		return err
	}
	if params.Status == "" {
		params.Status = StatusDisabled
	}
	if err := validateStatus(params.Status); err != nil {
		return err
	}
	if params.RenewalWindowSeconds == 0 {
		return errors.New("renewal_window_seconds is required for a vault issuer")
	}
	if params.RenewalWindowSeconds < 86400 {
		return errors.New("renewal_window_seconds must be at least 86400")
	}
	return nil
}

func validateVaultAddress(address string) error {
	if address == "" {
		return errors.New("vault.address is required")
	}
	return storage.ValidatePublicHTTPSURL(&address, "vault.address")
}

func validateUpdateIssuer(params *UpdateIssuerParams) error {
	if params.Status.Set {
		if params.Status.Value == nil {
			return errors.New("status cannot be null")
		}
		if err := validateStatus(Status(*params.Status.Value)); err != nil {
			return err
		}
	}
	if params.RenewalWindowSeconds.Set && params.RenewalWindowSeconds.Value < 86400 {
		return errors.New("renewal_window_seconds must be at least 86400")
	}
	if params.ContactEmail.Set {
		if params.ContactEmail.Value == nil {
			return errors.New("contact_email cannot be null")
		}
		email, err := storage.NormalizeEmail(*params.ContactEmail.Value)
		if err != nil {
			return err
		}
		*params.ContactEmail.Value = email
	}
	if params.VaultAddress.Set {
		if params.VaultAddress.Value == nil {
			return errors.New("vault.address cannot be null")
		}
		if err := validateVaultAddress(*params.VaultAddress.Value); err != nil {
			return err
		}
	}
	if params.VaultAuthMount.Set {
		if params.VaultAuthMount.Value == nil || !vaultpki.ValidPathSegment(*params.VaultAuthMount.Value) {
			return errors.New("vault.auth.mount is invalid")
		}
	}
	if params.VaultRole.Set {
		if params.VaultRole.Value == nil || !vaultpki.ValidPathSegment(*params.VaultRole.Value) {
			return errors.New("vault.role is invalid")
		}
	}
	return nil
}

func validateCreateACMEAccount(params *CreateACMEAccountParams) error {
	if err := storage.ValidateUUID(params.ID, "acme_account_id"); err != nil {
		return err
	}
	if err := storage.ValidateUUID(params.IssuerID, "issuer_id"); err != nil {
		return err
	}
	email, err := storage.NormalizeEmail(params.Email)
	if err != nil {
		return err
	}
	params.Email = email
	if params.AccountURL == "" {
		return errors.New("account_url is required")
	}
	if err := storage.ValidatePublicHTTPSURL(&params.AccountURL, "account_url"); err != nil {
		return err
	}
	if err := storage.ValidateEncryptedEnvelope(&params.PrivateKeyPEMEncrypted, "private_key_pem"); err != nil {
		return err
	}
	if params.Status == "" {
		params.Status = ACMEAccountStatusActive
	}
	return validateACMEAccountStatus(params.Status)
}

func validateStatus(status Status) error {
	switch status {
	case StatusActive, StatusDisabled:
		return nil
	default:
		return errors.New("issuer status is invalid")
	}
}

func validateACMEAccountStatus(status ACMEAccountStatus) error {
	switch status {
	case ACMEAccountStatusActive, ACMEAccountStatusDisabled:
		return nil
	default:
		return errors.New("acme account status is invalid")
	}
}

func stringPtr(value sql.NullString) *string {
	if !value.Valid {
		return nil
	}
	return &value.String
}
