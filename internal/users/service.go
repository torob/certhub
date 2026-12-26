package users

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/config"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/storage"
)

const (
	userTOTPSecretBytes   = 20
	userTOTPIssuer        = "Certhub"
	userTOTPDigits        = 6
	userTOTPPeriodSecond  = 30
	userInviteTokenPrefix = "cth_inv_v1_"
	userInviteTokenBytes  = 32
	// disableTimeout is long, because a disable revokes all sessions of the
	// User and there can be many.
	disableTimeout = 2 * time.Minute
)

var (
	ErrForbidden              = errors.New("forbidden")
	ErrNotFound               = errors.New("not found")
	ErrConflict               = errors.New("conflict")
	ErrInvalidRequest         = errors.New("invalid request")
	ErrPassword2FARequired    = errors.New("password 2fa required")
	ErrPasswordAuthDisabled   = errors.New("password auth disabled")
	ErrInvalid2FACode         = errors.New("invalid 2fa code")
	ErrInvalidInvite          = errors.New("invalid invite")
	ErrUserServiceUnavailable = errors.New("user service unavailable")
)

type AuditRepository interface {
	Append(context.Context, audit.AppendEventParams) (audit.Event, error)
}

type Store interface {
	Create(context.Context, CreateUserParams) (User, error)
	List(context.Context, ListUsersParams) ([]User, error)
	Count(context.Context, ListUsersParams) (int64, error)
	Get(context.Context, string) (User, error)
	Update(context.Context, string, UpdateUserParams) (User, error)
	LookupActiveByNormalizedEmail(context.Context, string) (User, error)
	CreateInvite(context.Context, CreateUserInviteParams) (UserInvite, error)
	LookupActiveInviteByEmail(context.Context, string) (UserInvite, error)
	GetActiveInviteByTokenHash(context.Context, string) (UserInvite, error)
	GetActiveInviteForUpdate(context.Context, string) (UserInvite, error)
	SetInvitePendingSignup(context.Context, SetInvitePendingSignupParams) (UserInvite, error)
	ConsumeInvite(context.Context, string, string) (UserInvite, error)
	ExpireInvitesCreatedBy(context.Context, string) error
	SupersedePasswordResets(ctx context.Context, userID string, ownPassword bool) error
}

type GrantLookupReader interface {
	CanManageApplication(context.Context, string, string) error
	LookupUserGrant(context.Context, string, string) (LookupGrant, error)
}

type LookupGrant struct {
	AlreadyGranted bool
	Role           *string
}

// PasswordHasher hashes a new password. An implementation can limit the number
// of parallel Argon2id hashes. It returns the context error when the context
// ends before the hash starts.
type PasswordHasher interface {
	HashPassword(ctx context.Context, password string) (string, error)
}

// SessionRevoker ends the sessions and the unfinished logins of a User that an
// admin disables.
type SessionRevoker interface {
	RevokeDisabledUserSessions(ctx context.Context, userID string) error
}

type Service struct {
	repo              Store
	auditRepo         AuditRepository
	grantReader       GrantLookupReader
	keys              *security.KeySet
	cfg               config.AuthConfig
	hasher            PasswordHasher
	newSessionRevoker func(storage.DBTX) SessionRevoker
	tx                storage.Beginner
	// db is the transaction of a transaction-scoped copy of the Service.
	db storage.DBTX
	// signups holds the IDs of the invites that have a signup in progress. The
	// transaction-scoped copies of the Service share it.
	signups *sync.Map
}

type ServiceConfig struct {
	Repository      Store
	AuditRepository AuditRepository
	GrantReader     GrantLookupReader
	KeySet          *security.KeySet
	Config          config.AuthConfig
	Storage         storage.Beginner
	// PasswordHasher is optional. The default hashes without a limit.
	PasswordHasher PasswordHasher
	// NewSessionRevoker returns the SessionRevoker that writes in the given
	// transaction. Without it, UpdateUser refuses to disable a User.
	NewSessionRevoker func(storage.DBTX) SessionRevoker
}

type Actor struct {
	ID         string
	GlobalRole GlobalRole
	// SessionID is the login session of the request. A write checks that it is
	// still active.
	SessionID string
}

type AuditContext struct {
	CorrelationID string
	SourceIP      string
	Command       string
}

type TOTPProvisioning struct {
	Issuer          string
	AccountLabel    string
	Secret          string
	ProvisioningURI string
}

type CreateUserServiceParams struct {
	Email                string
	DisplayName          string
	GlobalRole           GlobalRole
	Status               Status
	Password             *string
	ProvisionPassword2FA bool
}

type CreateUserResult struct {
	User        User
	Password2FA *TOTPProvisioning
}

type CreateUserInviteServiceParams struct {
	Email      string
	GlobalRole GlobalRole
	InviteURL  func(string) string
}

type CreateUserInviteResult struct {
	Invite    UserInvite
	InviteURL string
}

type UserInvitePreviewResult struct {
	Invite              UserInvite
	Password2FARequired bool
}

type SignupUserInviteParams struct {
	DisplayName string
	Password    string
}

type SignupUserInviteResult struct {
	Status      string
	User        *User
	Password2FA *TOTPProvisioning
}

type BootstrapCreateAdminParams struct {
	Email              string
	DisplayName        string
	Password           *string
	AllowExistingAdmin bool
	ConfirmPassword2FA func(TOTPProvisioning) (string, error)
}

type UpdateUserServiceParams struct {
	DisplayName *string
	GlobalRole  *GlobalRole
	Status      *Status
}

type UpdateUserResult struct {
	User User
}

type ListUsersResult struct {
	Users  []User
	Limit  int
	Offset int
	Total  int64
}

type LookupUserResult struct {
	User           User
	AlreadyGranted bool
	GrantRole      *string
}

func NewService(cfg ServiceConfig) *Service {
	s := &Service{
		repo:              cfg.Repository,
		auditRepo:         cfg.AuditRepository,
		grantReader:       cfg.GrantReader,
		keys:              cfg.KeySet,
		cfg:               cfg.Config,
		hasher:            cfg.PasswordHasher,
		newSessionRevoker: cfg.NewSessionRevoker,
		tx:                cfg.Storage,
		signups:           &sync.Map{},
	}
	if s.hasher == nil {
		s.hasher = argon2idHasher{}
	}
	return s
}

type argon2idHasher struct{}

func (argon2idHasher) HashPassword(_ context.Context, password string) (string, error) {
	return security.HashPassword(password)
}

func (s *Service) CreateUser(ctx context.Context, actor Actor, params CreateUserServiceParams, auditCtx AuditContext) (CreateUserResult, error) {
	if err := s.ready(); err != nil {
		return CreateUserResult{}, err
	}
	if !actor.admin() {
		return CreateUserResult{}, ErrForbidden
	}
	passwordHash, err := s.hashNewPassword(ctx, params.Password, params.Email)
	if err != nil {
		return CreateUserResult{}, err
	}
	var result CreateUserResult
	err = s.withWriteTx(ctx, func(txsvc *Service) error {
		var err error
		result, err = txsvc.createUser(ctx, actor, params, passwordHash, auditCtx)
		return err
	})
	return result, err
}

// hashNewPassword checks and hashes an optional password. Call it before the
// write transaction: the Argon2id hash is slow, and it must not hold a
// database connection.
func (s *Service) hashNewPassword(ctx context.Context, password *string, email string) (*string, error) {
	if password == nil {
		return nil, nil
	}
	normalizedEmail, err := storage.NormalizeEmail(email)
	if err != nil {
		return nil, ErrInvalidRequest
	}
	if err := security.ValidatePasswordPolicy(*password, normalizedEmail); err != nil {
		return nil, ErrInvalidRequest
	}
	hash, err := s.hasher.HashPassword(ctx, *password)
	if err != nil {
		return nil, err
	}
	return &hash, nil
}

func (s *Service) CreateUserInvite(ctx context.Context, actor Actor, params CreateUserInviteServiceParams, auditCtx AuditContext) (CreateUserInviteResult, error) {
	var result CreateUserInviteResult
	err := s.withWriteTx(ctx, func(txsvc *Service) error {
		var err error
		result, err = txsvc.createUserInvite(ctx, actor, params, auditCtx)
		return err
	})
	return result, err
}

func (s *Service) createUserInvite(ctx context.Context, actor Actor, params CreateUserInviteServiceParams, auditCtx AuditContext) (CreateUserInviteResult, error) {
	if err := s.ready(); err != nil {
		return CreateUserInviteResult{}, err
	}
	if err := s.requireAdmin(ctx, actor); err != nil {
		return CreateUserInviteResult{}, err
	}
	normalizedEmail, err := storage.NormalizeEmail(params.Email)
	if err != nil {
		return CreateUserInviteResult{}, ErrInvalidRequest
	}
	if params.GlobalRole != "" && params.GlobalRole != GlobalRoleUser && params.GlobalRole != GlobalRoleAdmin {
		return CreateUserInviteResult{}, ErrInvalidRequest
	}
	if _, err := s.repo.LookupActiveByNormalizedEmail(ctx, normalizedEmail); err == nil {
		return CreateUserInviteResult{}, ErrConflict
	}
	if _, err := s.repo.LookupActiveInviteByEmail(ctx, normalizedEmail); err == nil {
		return CreateUserInviteResult{}, ErrConflict
	}
	token, err := randomInviteToken()
	if err != nil {
		return CreateUserInviteResult{}, err
	}
	expiresAt := time.Now().UTC().Add(time.Duration(s.cfg.UserInviteTTLSeconds) * time.Second)
	invite, err := s.repo.CreateInvite(ctx, CreateUserInviteParams{
		Email:           normalizedEmail,
		GlobalRole:      params.GlobalRole,
		TokenHash:       s.keys.HashToken(token),
		CreatedByUserID: actor.ID,
		ExpiresAt:       expiresAt,
	})
	if err != nil {
		return CreateUserInviteResult{}, classifyWriteError(err)
	}
	if err := s.auditUserEvent(ctx, actor.ID, "user_invite_created", nil, auditCtx, map[string]any{"email": invite.Email, "global_role": string(invite.GlobalRole)}); err != nil {
		return CreateUserInviteResult{}, err
	}
	inviteURL := token
	if params.InviteURL != nil {
		inviteURL = params.InviteURL(token)
	}
	return CreateUserInviteResult{Invite: invite, InviteURL: inviteURL}, nil
}

func (s *Service) PreviewUserInvite(ctx context.Context, token string) (UserInvitePreviewResult, error) {
	if err := s.ready(); err != nil {
		return UserInvitePreviewResult{}, err
	}
	if err := validatePresentedInviteToken(token); err != nil {
		return UserInvitePreviewResult{}, ErrInvalidInvite
	}
	invite, err := s.repo.GetActiveInviteByTokenHash(ctx, s.keys.HashToken(token))
	if err != nil {
		return UserInvitePreviewResult{}, ErrInvalidInvite
	}
	return UserInvitePreviewResult{Invite: invite, Password2FARequired: s.cfg.Password.TwoFARequired}, nil
}

// SignupUserInvite hashes the password before the write transaction, because
// the endpoint is public and a hash must not hold a database connection.
func (s *Service) SignupUserInvite(ctx context.Context, token string, params SignupUserInviteParams, auditCtx AuditContext) (SignupUserInviteResult, error) {
	if err := s.ready(); err != nil {
		return SignupUserInviteResult{}, err
	}
	if !s.cfg.Password.Enabled {
		return SignupUserInviteResult{}, ErrPasswordAuthDisabled
	}
	if err := validatePresentedInviteToken(token); err != nil {
		return SignupUserInviteResult{}, ErrInvalidInvite
	}
	tokenHash := s.keys.HashToken(token)
	invite, err := s.repo.GetActiveInviteByTokenHash(ctx, tokenHash)
	if err != nil {
		return SignupUserInviteResult{}, ErrInvalidInvite
	}
	if err := storage.ValidateHumanString(params.DisplayName, "display_name", 1, 255); err != nil {
		return SignupUserInviteResult{}, ErrInvalidRequest
	}
	if err := security.ValidatePasswordPolicy(params.Password, invite.Email); err != nil {
		return SignupUserInviteResult{}, ErrInvalidRequest
	}
	// The holder of one link must not start many Argon2id hashes in parallel.
	if _, busy := s.signups.LoadOrStore(invite.ID, struct{}{}); busy {
		return SignupUserInviteResult{}, ErrConflict
	}
	defer s.signups.Delete(invite.ID)
	passwordHash, err := s.hasher.HashPassword(ctx, params.Password)
	if err != nil {
		return SignupUserInviteResult{}, err
	}
	var result SignupUserInviteResult
	err = s.withWriteTx(ctx, func(txsvc *Service) error {
		var err error
		result, err = txsvc.signupUserInvite(ctx, tokenHash, params.DisplayName, passwordHash, auditCtx)
		return err
	})
	return result, err
}

func (s *Service) signupUserInvite(ctx context.Context, tokenHash, displayName, passwordHash string, auditCtx AuditContext) (SignupUserInviteResult, error) {
	invite, err := s.repo.GetActiveInviteForUpdate(ctx, tokenHash)
	if err != nil {
		return SignupUserInviteResult{}, ErrInvalidInvite
	}
	if s.cfg.Password.TwoFARequired {
		pendingUserID, err := storage.NewUUID()
		if err != nil {
			return SignupUserInviteResult{}, err
		}
		provisioning, encrypted, err := s.newTOTPProvisioning(pendingUserID, invite.Email)
		if err != nil {
			return SignupUserInviteResult{}, err
		}
		if _, err := s.repo.SetInvitePendingSignup(ctx, SetInvitePendingSignupParams{
			TokenHash:                  tokenHash,
			PendingUserID:              pendingUserID,
			PendingDisplayName:         displayName,
			PendingPasswordHash:        passwordHash,
			PendingTOTPSecretEncrypted: encrypted,
		}); err != nil {
			return SignupUserInviteResult{}, ErrInvalidInvite
		}
		if err := s.auditUserEvent(ctx, invite.CreatedByUserID, "user_invite_signup_started", nil, auditCtx, map[string]any{"email": invite.Email, "password_2fa_required": true}); err != nil {
			return SignupUserInviteResult{}, err
		}
		return SignupUserInviteResult{Status: "password_2fa_required", Password2FA: &provisioning}, nil
	}
	user, err := s.createInvitedUser(ctx, invite, CreateUserParams{
		Email:        invite.Email,
		DisplayName:  displayName,
		GlobalRole:   invite.GlobalRole,
		Status:       StatusActive,
		PasswordHash: &passwordHash,
	}, tokenHash, auditCtx)
	if err != nil {
		return SignupUserInviteResult{}, err
	}
	return SignupUserInviteResult{Status: "completed", User: &user}, nil
}

func (s *Service) ConfirmUserInvite2FA(ctx context.Context, token, code string, auditCtx AuditContext) (SignupUserInviteResult, error) {
	var result SignupUserInviteResult
	err := s.withWriteTx(ctx, func(txsvc *Service) error {
		var err error
		result, err = txsvc.confirmUserInvite2FA(ctx, token, code, auditCtx)
		return err
	})
	return result, err
}

func (s *Service) confirmUserInvite2FA(ctx context.Context, token, code string, auditCtx AuditContext) (SignupUserInviteResult, error) {
	if err := s.ready(); err != nil {
		return SignupUserInviteResult{}, err
	}
	if err := validatePresentedInviteToken(token); err != nil {
		return SignupUserInviteResult{}, ErrInvalidInvite
	}
	tokenHash := s.keys.HashToken(token)
	invite, err := s.repo.GetActiveInviteForUpdate(ctx, tokenHash)
	if err != nil {
		return SignupUserInviteResult{}, ErrInvalidInvite
	}
	if invite.PendingUserID == nil || invite.PendingDisplayName == nil || invite.PendingPasswordHash == nil || invite.PendingTOTPSecretEncrypted == nil {
		return SignupUserInviteResult{}, ErrInvalidInvite
	}
	secret, err := s.keys.DecryptTOTPSecret(*invite.PendingTOTPSecretEncrypted, totpAAD(*invite.PendingUserID))
	if err != nil {
		return SignupUserInviteResult{}, err
	}
	if !verifyUserTOTP(secret, code, time.Now().UTC()) {
		return SignupUserInviteResult{}, ErrInvalid2FACode
	}
	user, err := s.createInvitedUser(ctx, invite, CreateUserParams{
		ID:                  *invite.PendingUserID,
		Email:               invite.Email,
		DisplayName:         *invite.PendingDisplayName,
		GlobalRole:          invite.GlobalRole,
		Status:              StatusActive,
		PasswordHash:        invite.PendingPasswordHash,
		Password2FAEnabled:  true,
		TOTPSecretEncrypted: invite.PendingTOTPSecretEncrypted,
	}, tokenHash, auditCtx)
	if err != nil {
		return SignupUserInviteResult{}, err
	}
	return SignupUserInviteResult{Status: "completed", User: &user}, nil
}

func (s *Service) createInvitedUser(ctx context.Context, invite UserInvite, create CreateUserParams, tokenHash string, auditCtx AuditContext) (User, error) {
	user, err := s.repo.Create(ctx, create)
	if err != nil {
		return User{}, classifyWriteError(err)
	}
	if _, err := s.repo.ConsumeInvite(ctx, tokenHash, user.ID); err != nil {
		return User{}, ErrInvalidInvite
	}
	if err := s.auditUserEvent(ctx, invite.CreatedByUserID, "user_created", &user.ID, auditCtx, map[string]any{"global_role": string(user.GlobalRole), "status": string(user.Status), "source": "invite"}); err != nil {
		return User{}, err
	}
	if user.Password2FAEnabled {
		if err := s.auditUserEvent(ctx, invite.CreatedByUserID, "password_2fa_enabled", &user.ID, auditCtx, map[string]any{"source": "invite_signup"}); err != nil {
			return User{}, err
		}
	}
	if err := s.auditUserEvent(ctx, invite.CreatedByUserID, "user_invite_consumed", &user.ID, auditCtx, map[string]any{"email": invite.Email}); err != nil {
		return User{}, err
	}
	return user, nil
}

func (s *Service) createUser(ctx context.Context, actor Actor, params CreateUserServiceParams, passwordHash *string, auditCtx AuditContext) (CreateUserResult, error) {
	if err := s.requireAdmin(ctx, actor); err != nil {
		return CreateUserResult{}, err
	}
	normalizedEmail, err := storage.NormalizeEmail(params.Email)
	if err != nil {
		return CreateUserResult{}, ErrInvalidRequest
	}
	if err := storage.ValidateHumanString(params.DisplayName, "display_name", 1, 255); err != nil {
		return CreateUserResult{}, ErrInvalidRequest
	}
	if params.GlobalRole != "" && params.GlobalRole != GlobalRoleUser && params.GlobalRole != GlobalRoleAdmin {
		return CreateUserResult{}, ErrInvalidRequest
	}
	if params.Status != "" && params.Status != StatusActive && params.Status != StatusDisabled {
		return CreateUserResult{}, ErrInvalidRequest
	}
	if params.Password == nil && !s.cfg.OIDC.Enabled {
		return CreateUserResult{}, ErrInvalidRequest
	}
	create := CreateUserParams{
		Email:        params.Email,
		DisplayName:  params.DisplayName,
		PasswordHash: passwordHash,
		GlobalRole:   params.GlobalRole,
		Status:       params.Status,
	}
	var provisioning *TOTPProvisioning
	if params.Password != nil {
		if s.cfg.Password.TwoFARequired && !params.ProvisionPassword2FA {
			return CreateUserResult{}, ErrPassword2FARequired
		}
		if params.ProvisionPassword2FA {
			id, err := storage.NewUUID()
			if err != nil {
				return CreateUserResult{}, err
			}
			create.ID = id
			p, encrypted, err := s.newTOTPProvisioning(create.ID, normalizedEmail)
			if err != nil {
				return CreateUserResult{}, err
			}
			create.Password2FAEnabled = true
			create.TOTPSecretEncrypted = &encrypted
			provisioning = &p
		}
	}
	user, err := s.repo.Create(ctx, create)
	if err != nil {
		return CreateUserResult{}, classifyWriteError(err)
	}
	if err := s.auditUserEvent(ctx, actor.ID, "user_created", &user.ID, auditCtx, map[string]any{"global_role": string(user.GlobalRole), "status": string(user.Status)}); err != nil {
		return CreateUserResult{}, err
	}
	if provisioning != nil {
		if err := s.auditUserEvent(ctx, actor.ID, "password_2fa_enabled", &user.ID, auditCtx, map[string]any{"provisioned_by_admin": true}); err != nil {
			return CreateUserResult{}, err
		}
	}
	return CreateUserResult{User: user, Password2FA: provisioning}, nil
}

func (s *Service) BootstrapCreateAdmin(ctx context.Context, params BootstrapCreateAdminParams, auditCtx AuditContext) (CreateUserResult, error) {
	if err := s.ready(); err != nil {
		return CreateUserResult{}, err
	}
	passwordHash, err := s.hashNewPassword(ctx, params.Password, params.Email)
	if err != nil {
		return CreateUserResult{}, err
	}
	var result CreateUserResult
	err = s.withWriteTx(ctx, func(txsvc *Service) error {
		var err error
		result, err = txsvc.bootstrapCreateAdmin(ctx, params, passwordHash, auditCtx)
		return err
	})
	return result, err
}

func (s *Service) bootstrapCreateAdmin(ctx context.Context, params BootstrapCreateAdminParams, passwordHash *string, auditCtx AuditContext) (CreateUserResult, error) {
	if params.Password == nil && !s.cfg.OIDC.Enabled {
		return CreateUserResult{}, ErrInvalidRequest
	}
	if !params.AllowExistingAdmin {
		status := StatusActive
		role := GlobalRoleAdmin
		count, err := s.repo.Count(ctx, ListUsersParams{Status: &status, GlobalRole: &role})
		if err != nil {
			return CreateUserResult{}, classifyWriteError(err)
		}
		if count > 0 {
			return CreateUserResult{}, ErrConflict
		}
	}
	normalizedEmail, err := storage.NormalizeEmail(params.Email)
	if err != nil {
		return CreateUserResult{}, ErrInvalidRequest
	}
	if err := storage.ValidateHumanString(params.DisplayName, "display_name", 1, 255); err != nil {
		return CreateUserResult{}, ErrInvalidRequest
	}
	create := CreateUserParams{
		Email:        params.Email,
		DisplayName:  params.DisplayName,
		PasswordHash: passwordHash,
		GlobalRole:   GlobalRoleAdmin,
		Status:       StatusActive,
	}
	var provisioning *TOTPProvisioning
	if params.Password != nil {
		if s.cfg.Password.TwoFARequired {
			id, err := storage.NewUUID()
			if err != nil {
				return CreateUserResult{}, err
			}
			create.ID = id
			p, encrypted, err := s.newTOTPProvisioning(create.ID, normalizedEmail)
			if err != nil {
				return CreateUserResult{}, err
			}
			if params.ConfirmPassword2FA != nil {
				code, err := params.ConfirmPassword2FA(p)
				if err != nil {
					return CreateUserResult{}, ErrInvalidRequest
				}
				if !verifyUserTOTP(p.Secret, code, time.Now().UTC()) {
					return CreateUserResult{}, ErrInvalidRequest
				}
			}
			create.Password2FAEnabled = true
			create.TOTPSecretEncrypted = &encrypted
			provisioning = &p
		}
	}
	user, err := s.repo.Create(ctx, create)
	if err != nil {
		return CreateUserResult{}, classifyWriteError(err)
	}
	metadata := map[string]any{
		"email":         user.Email,
		"global_role":   string(user.GlobalRole),
		"status":        string(user.Status),
		"password_auth": params.Password != nil,
		"oidc_auth":     params.Password == nil && s.cfg.OIDC.Enabled,
		"password_2fa":  provisioning != nil,
	}
	if auditCtx.Command != "" {
		metadata["command"] = auditCtx.Command
	}
	_, err = s.auditRepo.Append(ctx, audit.AppendEventParams{
		IdentityType:  audit.IdentityTypeSystem,
		Action:        "bootstrap_admin_created",
		TargetType:    "user",
		TargetID:      &user.ID,
		ScopeUserID:   &user.ID,
		Result:        audit.ResultSuccess,
		CorrelationID: optionalString(auditCtx.CorrelationID),
		SourceIP:      optionalString(auditCtx.SourceIP),
		Metadata:      metadataJSON(metadata),
	})
	if err != nil {
		return CreateUserResult{}, err
	}
	return CreateUserResult{User: user, Password2FA: provisioning}, nil
}

func (s *Service) ListUsers(ctx context.Context, actor Actor, params ListUsersParams) (ListUsersResult, error) {
	if err := s.ready(); err != nil {
		return ListUsersResult{}, err
	}
	if !actor.admin() {
		return ListUsersResult{}, ErrForbidden
	}
	opts, err := storage.NormalizeListOptions(params.ListOptions)
	if err != nil {
		return ListUsersResult{}, err
	}
	params.ListOptions = opts
	users, err := s.repo.List(ctx, params)
	if err != nil {
		return ListUsersResult{}, err
	}
	total, err := s.repo.Count(ctx, params)
	if err != nil {
		return ListUsersResult{}, err
	}
	return ListUsersResult{Users: users, Limit: opts.Limit, Offset: opts.Offset, Total: total}, nil
}

func (s *Service) GetUser(ctx context.Context, actor Actor, id string) (User, error) {
	if err := s.ready(); err != nil {
		return User{}, err
	}
	if !actor.admin() {
		return User{}, ErrForbidden
	}
	user, err := s.repo.Get(ctx, id)
	if err != nil {
		return User{}, ErrNotFound
	}
	return user, nil
}

func (s *Service) UpdateUser(ctx context.Context, actor Actor, id string, params UpdateUserServiceParams, auditCtx AuditContext) (UpdateUserResult, error) {
	if params.Status != nil && *params.Status == StatusDisabled {
		// A User can have many sessions. The disable must not fail because the
		// client or a proxy does not wait until all of them are revoked.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), disableTimeout)
		defer cancel()
	}
	var result UpdateUserResult
	err := s.withWriteTx(ctx, func(txsvc *Service) error {
		var err error
		result, err = txsvc.updateUser(ctx, actor, id, params, auditCtx)
		return err
	})
	return result, err
}

func (s *Service) updateUser(ctx context.Context, actor Actor, id string, params UpdateUserServiceParams, auditCtx AuditContext) (UpdateUserResult, error) {
	if err := s.ready(); err != nil {
		return UpdateUserResult{}, err
	}
	if err := s.requireAdminAndLockUser(ctx, actor, id); err != nil {
		return UpdateUserResult{}, err
	}
	update := UpdateUserParams{}
	if params.DisplayName != nil {
		update.DisplayName = storage.SetString(*params.DisplayName)
	}
	if params.GlobalRole != nil {
		update.GlobalRole = storage.SetString(string(*params.GlobalRole))
	}
	if params.Status != nil {
		update.Status = storage.SetString(string(*params.Status))
	}
	user, err := s.repo.Update(ctx, id, update)
	if err != nil {
		return UpdateUserResult{}, classifyWriteError(err)
	}
	if err := s.endLostAccess(ctx, user); err != nil {
		return UpdateUserResult{}, err
	}
	if err := s.auditUserEvent(ctx, actor.ID, "user_updated", &user.ID, auditCtx, map[string]any{"status": string(user.Status), "global_role": string(user.GlobalRole)}); err != nil {
		return UpdateUserResult{}, err
	}
	return UpdateUserResult{User: user}, nil
}

// requireAdmin checks in the write transaction that the actor is still an
// active admin. The role from the authenticated request can be out of date.
func (s *Service) requireAdmin(ctx context.Context, actor Actor) error {
	if !actor.admin() {
		return ErrForbidden
	}
	if s.db == nil {
		return nil
	}
	role, err := ReloadActor(ctx, s.db, actor.ID, actor.SessionID)
	return adminReloadError(role, err)
}

// requireAdminAndLockUser is requireAdmin for a write that changes the User id.
// It also locks this User.
func (s *Service) requireAdminAndLockUser(ctx context.Context, actor Actor, id string) error {
	if !actor.admin() {
		return ErrForbidden
	}
	if s.db == nil {
		if _, err := s.repo.Get(ctx, id); err != nil {
			return ErrNotFound
		}
		return nil
	}
	if err := storage.ValidateUUID(id, "user_id"); err != nil {
		return ErrNotFound
	}
	role, _, err := ReloadActorAndLockUser(ctx, s.db, actor.ID, actor.SessionID, id)
	if errors.Is(err, storage.ErrNoRows) {
		return ErrNotFound
	}
	return adminReloadError(role, err)
}

func adminReloadError(role GlobalRole, err error) error {
	if errors.Is(err, ErrActorRevoked) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	if role != GlobalRoleAdmin {
		return ErrForbidden
	}
	return nil
}

// endLostAccess ends what an updated User must not use any more. Invites and
// password reset links carry the rights of the admin who made them, so they
// end with the admin role. A disabled User also loses all sessions, because
// they would work again when an admin enables the User.
func (s *Service) endLostAccess(ctx context.Context, user User) error {
	disabled := user.Status != StatusActive
	if !disabled && user.GlobalRole == GlobalRoleAdmin {
		return nil
	}
	if err := s.repo.ExpireInvitesCreatedBy(ctx, user.ID); err != nil {
		return err
	}
	if err := s.repo.SupersedePasswordResets(ctx, user.ID, disabled); err != nil {
		return err
	}
	if !disabled {
		return nil
	}
	if s.newSessionRevoker == nil {
		return ErrUserServiceUnavailable
	}
	return s.newSessionRevoker(s.db).RevokeDisabledUserSessions(ctx, user.ID)
}

func (s *Service) LookupUser(ctx context.Context, actor Actor, email string, applicationID *string) (LookupUserResult, error) {
	if err := s.ready(); err != nil {
		return LookupUserResult{}, err
	}
	if !actor.admin() {
		if applicationID == nil || *applicationID == "" || s.grantReader == nil {
			return LookupUserResult{}, ErrForbidden
		}
		if err := s.grantReader.CanManageApplication(ctx, *applicationID, actor.ID); err != nil {
			return LookupUserResult{}, ErrForbidden
		}
	}
	user, err := s.repo.LookupActiveByNormalizedEmail(ctx, email)
	if err != nil {
		return LookupUserResult{}, ErrNotFound
	}
	result := LookupUserResult{User: user}
	if applicationID != nil && *applicationID != "" && s.grantReader != nil {
		grant, err := s.grantReader.LookupUserGrant(ctx, *applicationID, user.ID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return LookupUserResult{}, err
		}
		result.AlreadyGranted = grant.AlreadyGranted
		result.GrantRole = grant.Role
	}
	return result, nil
}

func (s *Service) withWriteTx(ctx context.Context, fn func(*Service) error) error {
	if s.tx == nil {
		return fn(s)
	}
	return storage.WithTx(ctx, s.tx, func(ctx context.Context, tx storage.Tx) error {
		txsvc := *s
		txsvc.repo = NewRepository(tx)
		txsvc.auditRepo = audit.NewRepository(tx)
		txsvc.tx = nil
		txsvc.db = tx
		return fn(&txsvc)
	})
}

func (s *Service) ready() error {
	if s == nil || s.repo == nil || s.auditRepo == nil || s.keys == nil {
		return ErrUserServiceUnavailable
	}
	return nil
}

func (s *Service) newTOTPProvisioning(userID, email string) (TOTPProvisioning, string, error) {
	secret, err := newTOTPSecret()
	if err != nil {
		return TOTPProvisioning{}, "", err
	}
	aad := totpAAD(userID)
	if userID == "" {
		aad = "user:pending-create:totp_secret"
	}
	encrypted, err := s.keys.EncryptTOTPSecret(secret, aad)
	if err != nil {
		return TOTPProvisioning{}, "", err
	}
	provisioning := TOTPProvisioning{
		Issuer:          userTOTPIssuer,
		AccountLabel:    email,
		Secret:          secret,
		ProvisioningURI: userProvisioningURI(userTOTPIssuer, email, secret),
	}
	return provisioning, encrypted, nil
}

func (s *Service) auditUserEvent(ctx context.Context, actorID, action string, targetID *string, auditCtx AuditContext, metadata map[string]any) error {
	_, err := s.auditRepo.Append(ctx, audit.AppendEventParams{
		IdentityType:  audit.IdentityTypeUser,
		IdentityID:    &actorID,
		Action:        action,
		TargetType:    "user",
		TargetID:      targetID,
		Result:        audit.ResultSuccess,
		CorrelationID: optionalString(auditCtx.CorrelationID),
		SourceIP:      optionalString(auditCtx.SourceIP),
		Metadata:      metadataJSON(metadata),
	})
	return err
}

func (a Actor) admin() bool {
	return a.GlobalRole == GlobalRoleAdmin
}

func classifyWriteError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, storage.ErrNoRows) {
		return ErrNotFound
	}
	if strings.Contains(err.Error(), "SQLSTATE 23505") || strings.Contains(err.Error(), "constraint violation") {
		return ErrConflict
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

func newTOTPSecret() (string, error) {
	buf := make([]byte, userTOTPSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

func userProvisioningURI(issuer, accountLabel, secret string) string {
	label := url.PathEscape(issuer + ":" + accountLabel)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", strconv.Itoa(userTOTPDigits))
	q.Set("period", strconv.Itoa(userTOTPPeriodSecond))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func totpAAD(userID string) string {
	return "user:" + userID + ":totp_secret"
}

func verifyUserTOTP(secret, code string, now time.Time) bool {
	if len(code) != userTOTPDigits {
		return false
	}
	if _, err := strconv.Atoi(code); err != nil {
		return false
	}
	counter := now.Unix() / userTOTPPeriodSecond
	for skew := -1; skew <= 1; skew++ {
		if generateUserTOTP(secret, counter+int64(skew), userTOTPDigits) == code {
			return true
		}
	}
	return false
}

func randomInviteToken() (string, error) {
	buf := make([]byte, userInviteTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return userInviteTokenPrefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

func validatePresentedInviteToken(token string) error {
	if !strings.HasPrefix(token, userInviteTokenPrefix) {
		return ErrInvalidRequest
	}
	if len(token) != len(userInviteTokenPrefix)+43 {
		return ErrInvalidRequest
	}
	for _, r := range strings.TrimPrefix(token, userInviteTokenPrefix) {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return ErrInvalidRequest
	}
	return nil
}

func generateUserTOTP(secret string, counter int64, digits int) string {
	if counter < 0 || digits <= 0 || digits > 8 {
		return ""
	}
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secret))
	if err != nil {
		return ""
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	mac := hmac.New(sha1.New, decoded)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)
	modulo := uint32(math.Pow10(digits))
	return fmt.Sprintf("%0*d", digits, binCode%modulo)
}
