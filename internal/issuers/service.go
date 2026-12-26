package issuers

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/torob/certhub/internal/acme"
	"github.com/torob/certhub/internal/audit"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/users"
)

var (
	ErrIssuerServiceUnavailable = errors.New("issuer service unavailable")
	ErrForbidden                = errors.New("forbidden")
	ErrNotFound                 = errors.New("not found")
	ErrConflict                 = errors.New("conflict")
	ErrInvalidRequest           = errors.New("invalid request")
	ErrUpstreamDependency       = errors.New("upstream dependency failed")
)

// acmeRegistrationTimeout bounds the whole ACME account registration. Without
// it, the CA decides how long the request waits: it chooses the Retry-After
// time between the attempts.
const acmeRegistrationTimeout = time.Minute

type Store interface {
	Create(context.Context, CreateIssuerParams) (Issuer, error)
	Get(context.Context, string) (Issuer, error)
	GetByName(context.Context, string) (Issuer, error)
	GetForUpdate(context.Context, string) (Issuer, error)
	List(context.Context, ListIssuersParams) ([]Issuer, error)
	Count(context.Context, ListIssuersParams) (int64, error)
	Update(context.Context, string, UpdateIssuerParams) (Issuer, error)
	EnsureACMEAccount(context.Context, CreateACMEAccountParams) (ACMEAccount, error)
	GetVaultAuthEncrypted(context.Context, string) (string, error)
	ReplaceVaultAuth(context.Context, string, string) (Issuer, error)
}

type AuditRepository interface {
	Append(context.Context, audit.AppendEventParams) (audit.Event, error)
}

type Actor struct {
	ID         string
	GlobalRole users.GlobalRole
	System     bool
	// SessionID is the session of an authenticated User. A write checks that
	// it is still active. System actors have no session.
	SessionID string
}

type AuditContext struct {
	CorrelationID string
	SourceIP      string
	Command       string
}

type ServiceConfig struct {
	Repository       Store
	AuditRepository  AuditRepository
	AccountRegistrar acme.AccountRegistrar
	// VaultAuthenticator tests the AppRole login of vault issuers.
	VaultAuthenticator VaultAuthenticator
	KeySet             *security.KeySet
	Storage            storage.Beginner
}

type Service struct {
	repo      Store
	auditRepo AuditRepository
	accounts  acme.AccountRegistrar
	vault     VaultAuthenticator
	keys      *security.KeySet
	tx        storage.Beginner
}

type ListIssuersResult struct {
	Issuers []Issuer
	Limit   int
	Offset  int
	Total   int64
}

func NewService(cfg ServiceConfig) *Service {
	return &Service{repo: cfg.Repository, auditRepo: cfg.AuditRepository, accounts: cfg.AccountRegistrar, vault: cfg.VaultAuthenticator, keys: cfg.KeySet, tx: cfg.Storage}
}

func (s *Service) ListIssuers(ctx context.Context, actor Actor, params ListIssuersParams) (ListIssuersResult, error) {
	if err := s.ready(); err != nil {
		return ListIssuersResult{}, err
	}
	if !actor.admin() {
		return ListIssuersResult{}, ErrForbidden
	}
	opts, err := storage.NormalizeListOptions(params.ListOptions)
	if err != nil {
		return ListIssuersResult{}, ErrInvalidRequest
	}
	params.ListOptions = opts
	items, err := s.repo.List(ctx, params)
	if err != nil {
		return ListIssuersResult{}, classifyReadError(err)
	}
	total, err := s.repo.Count(ctx, params)
	if err != nil {
		return ListIssuersResult{}, classifyReadError(err)
	}
	return ListIssuersResult{Issuers: items, Limit: opts.Limit, Offset: opts.Offset, Total: total}, nil
}

func (s *Service) GetIssuer(ctx context.Context, actor Actor, id string) (Issuer, error) {
	if err := s.ready(); err != nil {
		return Issuer{}, err
	}
	if !actor.admin() {
		return Issuer{}, ErrForbidden
	}
	issuer, err := s.repo.Get(ctx, id)
	if err != nil {
		return Issuer{}, classifyReadError(err)
	}
	return issuer, nil
}

func (s *Service) CreateIssuer(ctx context.Context, actor Actor, params CreateIssuerParams, auditCtx AuditContext) (Issuer, error) {
	var account CreateACMEAccountParams
	var err error
	switch {
	case params.Type == TypeVault:
		err = s.prepareVaultCreate(ctx, actor, &params)
	case params.Vault != nil:
		err = ErrInvalidRequest
	default:
		account, err = s.prepareACMECreate(ctx, actor, &params)
	}
	if err != nil {
		return Issuer{}, err
	}
	var result Issuer
	err = s.withWriteTx(ctx, actor, func(txsvc *Service, actor Actor) error {
		issuer, err := txsvc.createIssuer(ctx, actor, params, account, auditCtx)
		if err == nil {
			result = issuer
		}
		return err
	})
	return result, err
}

// prepareACMECreate checks a new ACME issuer, registers its account at the CA,
// and seals the account key. It runs before the write transaction, so no
// database connection waits for a CA that the caller chooses.
func (s *Service) prepareACMECreate(ctx context.Context, actor Actor, params *CreateIssuerParams) (CreateACMEAccountParams, error) {
	if err := s.ready(); err != nil {
		return CreateACMEAccountParams{}, err
	}
	if s.accounts == nil || s.keys == nil {
		return CreateACMEAccountParams{}, ErrIssuerServiceUnavailable
	}
	if !actor.admin() {
		return CreateACMEAccountParams{}, ErrForbidden
	}
	if params.ID == "" {
		id, err := newIssuerID()
		if err != nil {
			return CreateACMEAccountParams{}, err
		}
		params.ID = id
	}
	if params.Status == "" {
		params.Status = StatusActive
	}
	if err := validateStatus(params.Status); err != nil {
		return CreateACMEAccountParams{}, ErrInvalidRequest
	}
	// Check all fields before the network call. createIssuer stores the issuer
	// with the same status and default value first.
	check := *params
	check.Status = StatusDisabled
	check.IsDefault = false
	if err := validateCreateIssuer(&check); err != nil {
		return CreateACMEAccountParams{}, ErrInvalidRequest
	}
	// A taken name is the usual conflict. Find it before the CA creates an
	// account that no issuer uses. The unique index still decides a race.
	if err := s.withWriteTx(ctx, actor, func(txsvc *Service, actor Actor) error {
		if !actor.admin() {
			return ErrForbidden
		}
		_, err := txsvc.repo.GetByName(ctx, check.Name)
		if err == nil {
			return ErrConflict
		}
		if err := classifyReadError(err); !errors.Is(err, ErrNotFound) {
			return err
		}
		return nil
	}); err != nil {
		return CreateACMEAccountParams{}, err
	}
	registerCtx, cancel := context.WithTimeout(ctx, acmeRegistrationTimeout)
	defer cancel()
	reg, err := s.accounts.RegisterOrReuseAccount(registerCtx, acme.AccountRegistrationParams{
		DirectoryURL: check.DirectoryURL,
		Email:        check.ContactEmail,
	})
	if err != nil {
		return CreateACMEAccountParams{}, ErrUpstreamDependency
	}
	accountID, err := storage.NewUUID()
	if err != nil {
		return CreateACMEAccountParams{}, err
	}
	encrypted, err := s.keys.SealDatabaseValue(reg.PrivateKeyPEM, acmeAccountPrivateKeyAAD(accountID))
	if err != nil {
		return CreateACMEAccountParams{}, err
	}
	return CreateACMEAccountParams{
		ID:                     accountID,
		IssuerID:               params.ID,
		Email:                  check.ContactEmail,
		AccountURL:             reg.AccountURL,
		PrivateKeyPEMEncrypted: encrypted,
		Status:                 ACMEAccountStatusActive,
	}, nil
}

// createIssuer stores an issuer that prepareVaultCreate or prepareACMECreate
// checked. account is the registered account of an ACME issuer.
func (s *Service) createIssuer(ctx context.Context, actor Actor, params CreateIssuerParams, account CreateACMEAccountParams, auditCtx AuditContext) (Issuer, error) {
	if err := s.ready(); err != nil {
		return Issuer{}, err
	}
	if params.Type == TypeVault {
		return s.createVaultIssuer(ctx, actor, params, auditCtx)
	}
	if !actor.admin() {
		return Issuer{}, ErrForbidden
	}
	requestedStatus := params.Status
	requestedDefault := params.IsDefault
	params.Status = StatusDisabled
	params.IsDefault = false
	issuer, err := s.repo.Create(ctx, params)
	if err != nil {
		return Issuer{}, classifyWriteError(err)
	}
	if _, err := s.repo.EnsureACMEAccount(ctx, account); err != nil {
		return Issuer{}, classifyWriteError(err)
	}
	issuer, err = s.repo.Update(ctx, issuer.ID, UpdateIssuerParams{
		IsDefault: storage.SetBool(requestedDefault),
		Status:    storage.SetString(string(requestedStatus)),
	})
	if err != nil {
		return Issuer{}, classifyWriteError(err)
	}
	if err := s.auditIssuerEvent(ctx, actor, "issuer_created", &issuer.ID, auditCtx, map[string]any{
		"name":    issuer.Name,
		"type":    string(issuer.Type),
		"default": issuer.IsDefault,
		"status":  string(issuer.Status),
	}); err != nil {
		return Issuer{}, err
	}
	return issuer, nil
}

func (s *Service) UpdateIssuer(ctx context.Context, actor Actor, id string, params UpdateIssuerParams, auditCtx AuditContext) (Issuer, error) {
	vault, err := s.prepareVaultUpdate(ctx, actor, id, &params)
	if err != nil {
		return Issuer{}, err
	}
	var result Issuer
	err = s.withWriteTx(ctx, actor, func(txsvc *Service, actor Actor) error {
		issuer, err := txsvc.updateIssuer(ctx, actor, id, params, vault, auditCtx)
		if err == nil {
			result = issuer
		}
		return err
	})
	return result, err
}

func (s *Service) updateIssuer(ctx context.Context, actor Actor, id string, params UpdateIssuerParams, vault vaultUpdate, auditCtx AuditContext) (Issuer, error) {
	if err := s.ready(); err != nil {
		return Issuer{}, err
	}
	if !actor.admin() {
		return Issuer{}, ErrForbidden
	}
	fieldsChanged := params.IsDefault.Set || params.Status.Set || params.RenewalWindowSeconds.Set ||
		params.ContactEmail.Set || params.VaultAddress.Set || params.VaultAuthMount.Set || params.VaultRole.Set
	var issuer Issuer
	if fieldsChanged || vault.sealedCredentials == "" {
		// Lock the row first, so that the old values in the audit event are
		// the values that this update replaces.
		before, err := s.repo.GetForUpdate(ctx, id)
		if err != nil {
			return Issuer{}, classifyReadError(err)
		}
		updated, err := s.repo.Update(ctx, id, params)
		if err != nil {
			return Issuer{}, classifyWriteError(err)
		}
		issuer = updated
		if err := s.auditIssuerEvent(ctx, actor, "issuer_updated", &issuer.ID, auditCtx, map[string]any{
			"name":    issuer.Name,
			"default": issuer.IsDefault,
			"status":  string(issuer.Status),
			"changes": issuerChanges(before, issuer),
		}); err != nil {
			return Issuer{}, err
		}
	}
	if vault.sealedCredentials != "" {
		replaced, err := s.repo.ReplaceVaultAuth(ctx, id, vault.sealedCredentials)
		if err != nil {
			return Issuer{}, classifyWriteError(err)
		}
		issuer = replaced
		// The metadata never holds the credentials.
		if err := s.auditIssuerEvent(ctx, actor, "issuer_credentials_replaced", &issuer.ID, auditCtx, map[string]any{
			"name": issuer.Name,
			"type": string(issuer.Type),
		}); err != nil {
			return Issuer{}, err
		}
	}
	return issuer, nil
}

// issuerChanges returns the old and new value of each mutable issuer field
// that an update changed, keyed like the issuer_created metadata. Unchanged
// fields are not in the result. The AppRole credentials are never part of it:
// issuer_credentials_replaced records their replacement.
func issuerChanges(before, after Issuer) map[string]any {
	changes := map[string]any{}
	record := func(key string, oldValue, newValue any) {
		if oldValue != newValue {
			changes[key] = map[string]any{"old": oldValue, "new": newValue}
		}
	}
	record("default", before.IsDefault, after.IsDefault)
	record("status", string(before.Status), string(after.Status))
	record("renewal_window_seconds", before.RenewalWindowSeconds, after.RenewalWindowSeconds)
	record("contact_email", before.ContactEmail, after.ContactEmail)
	if before.Vault != nil && after.Vault != nil {
		record("vault_address", before.Vault.Address, after.Vault.Address)
		record("vault_auth_mount", before.Vault.AuthMount, after.Vault.AuthMount)
		record("vault_role", before.Vault.Role, after.Vault.Role)
	}
	return changes
}

// createVaultIssuer stores a vault issuer that prepareVaultCreate checked.
func (s *Service) createVaultIssuer(ctx context.Context, actor Actor, params CreateIssuerParams, auditCtx AuditContext) (Issuer, error) {
	if !actor.admin() {
		return Issuer{}, ErrForbidden
	}
	if params.Vault == nil || params.Vault.AuthEncrypted == "" {
		return Issuer{}, ErrInvalidRequest
	}
	issuer, err := s.repo.Create(ctx, params)
	if err != nil {
		return Issuer{}, classifyWriteError(err)
	}
	metadata := map[string]any{
		"name":    issuer.Name,
		"type":    string(issuer.Type),
		"default": issuer.IsDefault,
		"status":  string(issuer.Status),
	}
	if issuer.Vault != nil {
		metadata["vault_mount"] = issuer.Vault.Mount
		metadata["vault_role"] = issuer.Vault.Role
	}
	if err := s.auditIssuerEvent(ctx, actor, "issuer_created", &issuer.ID, auditCtx, metadata); err != nil {
		return Issuer{}, err
	}
	return issuer, nil
}

func newIssuerID() (string, error) {
	return storage.NewUUID()
}

func (s *Service) ready() error {
	if s == nil || s.repo == nil {
		return ErrIssuerServiceUnavailable
	}
	return nil
}

// withWriteTx runs fn in a transaction. fn must use the actor that it gets: it
// has the role that the User has now, not the role at the authentication of
// the request.
func (s *Service) withWriteTx(ctx context.Context, actor Actor, fn func(*Service, Actor) error) error {
	if s.tx == nil {
		return fn(s, actor)
	}
	return storage.WithTx(ctx, s.tx, func(ctx context.Context, tx storage.Tx) error {
		current, err := reloadActor(ctx, tx, actor)
		if err != nil {
			return err
		}
		txsvc := *s
		txsvc.repo = NewRepository(tx)
		if s.auditRepo != nil {
			txsvc.auditRepo = audit.NewRepository(tx)
		}
		return fn(&txsvc, current)
	})
}

func reloadActor(ctx context.Context, tx storage.Tx, actor Actor) (Actor, error) {
	if actor.System {
		return actor, nil
	}
	role, err := users.ReloadActor(ctx, tx, actor.ID, actor.SessionID)
	if errors.Is(err, users.ErrActorRevoked) {
		return Actor{}, ErrForbidden
	}
	if err != nil {
		return Actor{}, err
	}
	actor.GlobalRole = role
	return actor, nil
}

func (s *Service) auditIssuerEvent(ctx context.Context, actor Actor, action string, targetID *string, auditCtx AuditContext, metadata map[string]any) error {
	if s.auditRepo == nil {
		return nil
	}
	metadata = auditMetadataWithCommand(metadata, auditCtx.Command)
	identityType := audit.IdentityTypeUser
	var identityID *string
	if actor.System {
		identityType = audit.IdentityTypeSystem
	} else {
		identityID = &actor.ID
	}
	_, err := s.auditRepo.Append(ctx, audit.AppendEventParams{
		IdentityType:  identityType,
		IdentityID:    identityID,
		Action:        action,
		TargetType:    "issuer",
		TargetID:      targetID,
		Result:        audit.ResultSuccess,
		CorrelationID: optionalString(auditCtx.CorrelationID),
		SourceIP:      optionalString(auditCtx.SourceIP),
		Metadata:      metadataJSON(metadata),
	})
	return err
}

func auditMetadataWithCommand(metadata map[string]any, command string) map[string]any {
	if command == "" {
		return metadata
	}
	out := map[string]any{}
	for key, value := range metadata {
		out[key] = value
	}
	out["command"] = command
	return out
}

func (a Actor) admin() bool {
	return a.System || a.GlobalRole == users.GlobalRoleAdmin
}

func acmeAccountPrivateKeyAAD(accountID string) string {
	return "v1:table=acme_accounts:column=private_key_pem:row_id=" + accountID
}

func classifyReadError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, storage.ErrNoRows) {
		return ErrNotFound
	}
	if !strings.Contains(err.Error(), "postgresql") {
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
	if strings.Contains(err.Error(), "active ACME account") {
		return ErrConflict
	}
	if strings.Contains(err.Error(), "SQLSTATE 23505") || strings.Contains(err.Error(), "constraint violation") {
		return ErrConflict
	}
	if strings.Contains(err.Error(), "SQLSTATE 23503") {
		return ErrNotFound
	}
	if !strings.Contains(err.Error(), "postgresql") {
		return ErrInvalidRequest
	}
	return err
}

func metadataJSON(metadata map[string]any) json.RawMessage {
	if metadata == nil {
		return json.RawMessage(`{}`)
	}
	data, err := json.Marshal(metadata)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return data
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}
