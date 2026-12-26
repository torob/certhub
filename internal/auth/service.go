package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/config"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/users"
	"github.com/torob/certhub/pkg/netretry"
)

const (
	UserAccessTokenPrefix  = "cth_uat_v1_"
	OIDCHandoffPrefix      = "cth_oidc_handoff_"
	PasswordResetPrefix    = "cth_pwd_reset_v1_"
	Password2FASetupPrefix = "cth_pwd_2fa_setup_v1_"

	oidcStatePrefix         = "cth_oidc_state_"
	tokenSecretBytes        = 32
	oidcStateSecretBytes    = 32
	oidcHandoffTTL          = 5 * time.Minute
	oidcLoginStateTTL       = 10 * time.Minute
	password2FASetupTTL     = 10 * time.Minute
	defaultPasswordResetTTL = time.Hour
	// recoveryWriteTimeout is long, because an account recovery revokes all
	// sessions of the User and there can be many.
	recoveryWriteTimeout = 2 * time.Minute
	failureEventTimeout  = 5 * time.Second
	// defaultOIDCProviderTimeout is the time for all provider requests of one
	// login step together, with their retries and Retry-After delays.
	defaultOIDCProviderTimeout = 30 * time.Second
	oidcDiscoveryTTL           = 5 * time.Minute
	oidcCleanupTimeout         = 5 * time.Second
	oidcHandoffCleanupBatch    = 1000
	oidcStateCleanupBatch      = 100

	totpIssuer            = "Certhub"
	totpDigits            = 6
	totpPeriodSeconds     = 30
	totpAllowedSkewWindow = 1
)

var (
	ErrInvalidCredentials         = errors.New("invalid credentials")
	ErrPasswordAuthDisabled       = errors.New("password auth disabled")
	ErrPassword2FARequired        = errors.New("password 2fa required")
	ErrInvalid2FACode             = errors.New("invalid 2fa code")
	ErrInvalidToken               = errors.New("invalid token")
	ErrUserTokenRequired          = errors.New("user token required")
	ErrSessionExpired             = errors.New("session expired")
	ErrConflict                   = errors.New("conflict")
	ErrNotFound                   = errors.New("not found")
	ErrForbidden                  = errors.New("forbidden")
	ErrInvalidRequest             = errors.New("invalid request")
	ErrUserDisabled               = errors.New("user disabled")
	ErrOIDCDisabled               = errors.New("oidc disabled")
	ErrOIDCValidationFailed       = errors.New("oidc validation failed")
	ErrOIDCUserNotProvisioned     = errors.New("oidc user not provisioned")
	ErrIdentityServiceUnavailable = errors.New("identity service unavailable")
	ErrInvalidPasswordReset       = errors.New("invalid password reset")

	// errCredentialsChanged reports that the User row changed between the
	// password check and the write transaction.
	errCredentialsChanged = errors.New("credentials changed during login")
)

type SessionRepository interface {
	CreateSession(context.Context, CreateSessionParams) (Session, error)
	GetSessionByAccessTokenHash(context.Context, string) (Session, error)
	MarkSessionUsed(context.Context, string) error
	RevokeSession(context.Context, string, SessionRevokedReason) (bool, error)
	RevokeUserSessions(context.Context, string, SessionRevokedReason) (int64, error)
	RotateAccessToken(context.Context, RotateAccessTokenParams) (Session, error)
	CreateOIDCState(context.Context, CreateOIDCStateParams) (OIDCLoginState, error)
	ConsumeOIDCState(context.Context, string) (OIDCLoginState, error)
	CreateOIDCHandoff(context.Context, CreateOIDCHandoffParams) (OIDCLoginHandoff, error)
	GetActiveOIDCHandoffByHash(context.Context, string) (OIDCLoginHandoff, error)
	ConsumeOIDCHandoff(context.Context, string) (OIDCLoginHandoff, error)
	CreatePasswordReset(context.Context, CreatePasswordResetParams) (PasswordResetToken, error)
	GetActivePasswordResetByHash(context.Context, string) (PasswordResetToken, error)
	ConsumePasswordReset(context.Context, string) (PasswordResetToken, error)
	CreatePassword2FASetup(context.Context, CreatePassword2FASetupParams) (Password2FALoginSetup, error)
	GetActivePassword2FASetupByHash(context.Context, string) (Password2FALoginSetup, error)
	ConsumePassword2FASetup(context.Context, string) (Password2FALoginSetup, error)
}

type UserRepository interface {
	Get(context.Context, string) (users.User, error)
	GetForUpdate(context.Context, string) (users.User, error)
	LookupByNormalizedEmail(context.Context, string) (users.User, error)
	LookupByOIDC(context.Context, string, string) (users.User, error)
	Update(context.Context, string, users.UpdateUserParams) (users.User, error)
}

type AuditRepository interface {
	Append(context.Context, audit.AppendEventParams) (audit.Event, error)
}

type Service struct {
	authRepo  SessionRepository
	userRepo  UserRepository
	auditRepo AuditRepository
	keys      *security.KeySet
	cfg       config.AuthConfig
	tx        storage.Beginner
	// db is the open transaction. It is set only in the copies that
	// withWriteTx makes.
	db     storage.DBTX
	http   *http.Client
	retry  netretry.Policy
	client netretry.Doer
	// The fields below are shared by transaction-scoped copies of the Service.
	loginLimiter *LoginRateLimiter
	auditLimiter *anonymousAuditLimiter
	discovery    *oidcDiscoveryCache
	oidcCleanup  *sync.Mutex
	// resets has the IDs of the reset links that are being used.
	resets *sync.Map

	oidcProviderTimeout time.Duration
}

type ServiceConfig struct {
	AuthRepository  SessionRepository
	UserRepository  UserRepository
	AuditRepository AuditRepository
	KeySet          *security.KeySet
	Config          config.AuthConfig
	Storage         storage.Beginner
	HTTPClient      *http.Client
	RetryPolicy     netretry.Policy
}

type AuditContext struct {
	CorrelationID string
	SourceIP      string
	UserAgent     string
}

type AuthenticatedUser struct {
	User    users.User
	Session Session
}

type Tokens struct {
	AccessToken      string
	AccessExpiresAt  time.Time
	SessionExpiresAt time.Time
}

type LoginResult struct {
	Status                  string
	User                    users.User
	Tokens                  Tokens
	Password2FASetupToken   string
	Password2FAProvisioning *TOTPProvisioning
}

type PasswordLoginParams struct {
	Email    string
	Password string
	TOTPCode string
	Audit    AuditContext
}

type RefreshResult struct {
	Tokens Tokens
}

type TOTPProvisioning struct {
	Issuer          string
	AccountLabel    string
	Secret          string
	ProvisioningURI string
}

type OIDCLoginStart struct {
	AuthorizationURL string
}

type OIDCCallbackResult struct {
	RedirectURL string
}

type PasswordResetLinkResult struct {
	Email     string
	ExpiresAt time.Time
	ResetURL  string
}

type PasswordResetPreviewResult struct {
	Email     string
	ExpiresAt time.Time
}

type ServiceOption func(*Service)

func NewService(cfg ServiceConfig, opts ...ServiceOption) *Service {
	s := &Service{
		authRepo:  cfg.AuthRepository,
		userRepo:  cfg.UserRepository,
		auditRepo: cfg.AuditRepository,
		keys:      cfg.KeySet,
		cfg:       cfg.Config,
		tx:        cfg.Storage,
		http:      cfg.HTTPClient,
		retry:     cfg.RetryPolicy,

		loginLimiter: NewLoginRateLimiter(LoginRateLimitConfig{}),
		auditLimiter: newAnonymousAuditLimiter(),
		discovery:    &oidcDiscoveryCache{lock: make(chan struct{}, 1)},
		oidcCleanup:  &sync.Mutex{},
		resets:       &sync.Map{},

		oidcProviderTimeout: defaultOIDCProviderTimeout,
	}
	if s.http == nil {
		s.http = http.DefaultClient
	}
	s.client = netretry.NewClient(s.http, s.retry)
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// PasswordLogin applies the login rate limit before any lookup or Argon2id
// work. Unknown and known emails use the same keys and counters, and the same
// steps up to the result of the password check.
func (s *Service) PasswordLogin(ctx context.Context, params PasswordLoginParams) (LoginResult, error) {
	if err := s.ready(); err != nil {
		return LoginResult{}, err
	}
	attempt, err := s.loginLimiter.begin(params.Email, params.Audit.SourceIP)
	if err != nil {
		s.auditRateLimitedLogin(ctx, params.Audit)
		return LoginResult{}, err
	}
	var result LoginResult
	user, err := s.findLoginUser(ctx, params)
	if err == nil {
		var matched bool
		result, matched, err = s.loginWithPassword(ctx, user, params)
		if !matched && errors.Is(err, ErrRateLimited) {
			s.auditRateLimitedLogin(ctx, params.Audit)
		}
	}
	attempt.finishWith(err, err == nil && result.Status == "completed")
	return result, err
}

// findLoginUser returns nil for an unknown email.
func (s *Service) findLoginUser(ctx context.Context, params PasswordLoginParams) (*users.User, error) {
	if !s.cfg.Password.Enabled {
		s.auditAnonymousFailure(ctx, "user_login_failed", "user", nil, params.Audit, "password_auth_disabled", map[string]any{"method": string(AuthMethodPassword)})
		return nil, ErrPasswordAuthDisabled
	}
	user, err := s.userRepo.LookupByNormalizedEmail(ctx, params.Email)
	if errors.Is(err, storage.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// loginWithPassword checks the password and then logs the User in. The bool
// result reports whether the password was right.
//
// No transaction is open during the check. A login that waits for a slot must
// not hold a database connection, and a row lock would make parallel logins
// slower only for emails that have a User.
func (s *Service) loginWithPassword(ctx context.Context, user *users.User, params PasswordLoginParams) (LoginResult, bool, error) {
	for range 2 {
		match, needsRehash, err := s.checkLoginPassword(ctx, user, params.Password)
		if err != nil {
			return LoginResult{}, false, err
		}
		if !match {
			break
		}
		var rehash storage.OptionalString
		if needsRehash {
			// The old hash still works, so a failure here waits for the next login.
			if hash, err := s.loginLimiter.HashPassword(ctx, params.Password); err == nil {
				rehash = storage.SetString(hash)
			}
		}
		result, current, err := s.finishPasswordLogin(ctx, *user, rehash, params)
		if !errors.Is(err, errCredentialsChanged) {
			return result, true, err
		}
		// A password reset, or the rehash of a parallel login, was faster. Only
		// a check against the new hash can tell which one it was.
		user = &current
	}
	var targetID *string
	if user != nil {
		targetID = &user.ID
	}
	_ = s.auditSystemFailure(ctx, "user_login_failed", "user", targetID, params.Audit, map[string]any{"method": string(AuthMethodPassword), "reason": "invalid_credentials"})
	return LoginResult{}, false, ErrInvalidCredentials
}

// checkLoginPassword spends the same Argon2id work for an unknown email, a
// disabled User, and a User without a password.
func (s *Service) checkLoginPassword(ctx context.Context, user *users.User, password string) (match, needsRehash bool, err error) {
	if user == nil || user.Status != users.StatusActive || user.PasswordHash == nil {
		return false, false, s.verifyDummyPasswordWithSlot(ctx, password)
	}
	return s.verifyPasswordWithSlot(ctx, password, *user.PasswordHash)
}

// finishPasswordLogin logs in the User whose password was checked. It returns
// errCredentialsChanged and the current User when the check does not hold for
// the locked row any more.
func (s *Service) finishPasswordLogin(ctx context.Context, checked users.User, rehash storage.OptionalString, params PasswordLoginParams) (LoginResult, users.User, error) {
	var result LoginResult
	var current users.User
	err := s.withWriteTx(ctx, func(txsvc *Service) error {
		var err error
		current, err = txsvc.userRepo.GetForUpdate(ctx, checked.ID)
		if err != nil {
			return err
		}
		if current.Status != users.StatusActive || current.PasswordHash == nil || *current.PasswordHash != *checked.PasswordHash {
			return errCredentialsChanged
		}
		result, err = txsvc.createPasswordLogin(ctx, current, rehash, params)
		return err
	})
	if err != nil {
		reason := ""
		switch {
		case errors.Is(err, ErrPassword2FARequired):
			reason = "password_2fa_required"
		case errors.Is(err, ErrInvalid2FACode):
			reason = "invalid_2fa_code"
		case errors.Is(err, context.Canceled):
			// The client learned nothing, but its password was right.
			reason = "request_canceled"
		}
		if reason != "" {
			_ = s.auditSystemFailure(ctx, "user_login_failed", "user", &checked.ID, params.Audit, map[string]any{"method": string(AuthMethodPassword), "reason": reason})
		}
		return LoginResult{}, current, err
	}
	return result, current, nil
}

// createPasswordLogin runs in the write transaction, after the password check
// and with the User row locked.
func (s *Service) createPasswordLogin(ctx context.Context, user users.User, rehash storage.OptionalString, params PasswordLoginParams) (LoginResult, error) {
	if s.cfg.Password.TwoFARequired && (!user.Password2FAEnabled || user.TOTPSecretEncrypted == nil) {
		result, err := s.startPassword2FARequiredLoginSetup(ctx, user, params.Audit)
		if err != nil {
			return LoginResult{}, err
		}
		if rehash.Set {
			if _, err := s.userRepo.Update(ctx, user.ID, users.UpdateUserParams{PasswordHash: rehash}); err != nil {
				return LoginResult{}, err
			}
		}
		return result, nil
	}
	if err := s.verifyPasswordTOTP(user, params.TOTPCode); err != nil {
		return LoginResult{}, err
	}
	tokens, session, err := s.createSession(ctx, user.ID, AuthMethodPassword, params.Audit)
	if err != nil {
		return LoginResult{}, err
	}
	updated, err := s.userRepo.Update(ctx, user.ID, users.UpdateUserParams{
		LastLoginAt:  storage.SetTime(time.Now().UTC()),
		PasswordHash: rehash,
	})
	if err != nil {
		return LoginResult{}, err
	}
	if err := s.auditUserEvent(ctx, updated.ID, "user_session_created", "user_session", &session.ID, params.Audit, audit.ResultSuccess, map[string]any{"method": string(AuthMethodPassword)}); err != nil {
		return LoginResult{}, err
	}
	if err := s.auditUserEvent(ctx, updated.ID, "user_login_succeeded", "user", &updated.ID, params.Audit, audit.ResultSuccess, map[string]any{"method": string(AuthMethodPassword)}); err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Status: "completed", User: updated, Tokens: tokens}, nil
}

// auditRateLimitedLogin does not name a User: the event must not depend on
// whether the email has one.
func (s *Service) auditRateLimitedLogin(ctx context.Context, auditCtx AuditContext) {
	s.auditAnonymousFailure(ctx, "user_login_failed", "user", nil, auditCtx, "rate_limited", map[string]any{"method": string(AuthMethodPassword)})
}

func (s *Service) ValidateUserAccessToken(ctx context.Context, token string) (AuthenticatedUser, error) {
	if err := s.ready(); err != nil {
		return AuthenticatedUser{}, err
	}
	if err := validatePresentedUserAccessToken(token); err != nil {
		return AuthenticatedUser{}, err
	}
	session, err := s.authRepo.GetSessionByAccessTokenHash(ctx, s.keys.HashToken(token))
	if err != nil {
		return AuthenticatedUser{}, ErrInvalidToken
	}
	now := time.Now().UTC()
	if session.Status != SessionStatusActive || !session.AccessExpiresAt.After(now) || !session.SessionExpiresAt.After(now) {
		return AuthenticatedUser{}, ErrInvalidToken
	}
	user, err := s.userRepo.Get(ctx, session.UserID)
	if err != nil {
		return AuthenticatedUser{}, ErrInvalidToken
	}
	if user.Status != users.StatusActive {
		return AuthenticatedUser{}, ErrUserDisabled
	}
	if err := s.authRepo.MarkSessionUsed(ctx, session.ID); err != nil {
		return AuthenticatedUser{}, err
	}
	return AuthenticatedUser{User: user, Session: session}, nil
}

func (s *Service) Refresh(ctx context.Context, accessToken string, auditCtx AuditContext) (RefreshResult, error) {
	if err := s.ready(); err != nil {
		return RefreshResult{}, err
	}
	if err := validatePresentedUserAccessToken(accessToken); err != nil {
		s.auditAnonymousFailure(ctx, "user_session_refreshed", "user_session", nil, auditCtx, "invalid_token", nil)
		return RefreshResult{}, ErrInvalidToken
	}
	newAccessToken, err := randomPrefixedToken(UserAccessTokenPrefix)
	if err != nil {
		return RefreshResult{}, err
	}
	now := time.Now().UTC()
	accessExpiresAt := now.Add(time.Duration(s.cfg.UserAccessTokenTTLSeconds) * time.Second)
	params := RotateAccessTokenParams{
		CurrentAccessTokenHash: s.keys.HashToken(accessToken),
		NewAccessTokenHash:     s.keys.HashToken(newAccessToken),
		AccessExpiresAt:        accessExpiresAt,
	}
	if s.tx != nil {
		return s.refreshWithTx(ctx, params, newAccessToken, auditCtx)
	}
	session, err := s.authRepo.RotateAccessToken(ctx, params)
	if err != nil {
		s.auditRefreshFailure(ctx, err, auditCtx)
		if errors.Is(err, ErrSessionExpired) {
			return RefreshResult{}, ErrSessionExpired
		}
		return RefreshResult{}, ErrInvalidToken
	}
	user, err := s.userRepo.Get(ctx, session.UserID)
	if err != nil || user.Status != users.StatusActive {
		return RefreshResult{}, ErrInvalidToken
	}
	if err := s.auditUserEvent(ctx, user.ID, "user_session_refreshed", "user_session", &session.ID, auditCtx, audit.ResultSuccess, map[string]any{}); err != nil {
		return RefreshResult{}, err
	}
	return RefreshResult{Tokens: Tokens{
		AccessToken:      newAccessToken,
		AccessExpiresAt:  session.AccessExpiresAt,
		SessionExpiresAt: session.SessionExpiresAt,
	}}, nil
}

// auditRefreshFailure writes the event of a refused refresh. An unknown token
// and an old token of an ended session can be sent again and again. All other
// failures end the token or the session, so each of them occurs only once.
func (s *Service) auditRefreshFailure(ctx context.Context, err error, auditCtx AuditContext) {
	reason := "invalid_token"
	if errors.Is(err, ErrSessionExpired) {
		reason = "session_expired"
	}
	if errors.Is(err, ErrAccessTokenReused) {
		reason = "token_reuse"
	}
	if errors.Is(err, storage.ErrNoRows) || errors.Is(err, errSessionAlreadyEnded) {
		s.auditAnonymousFailure(ctx, "user_session_refreshed", "user_session", nil, auditCtx, reason, nil)
		return
	}
	_ = s.auditSystemFailure(ctx, "user_session_refreshed", "user_session", nil, auditCtx, map[string]any{"reason": reason})
}

// LogoutWithAccessToken ends the session of the presented access token. It
// refuses a token that was rotated before, but ends that session too, as
// Refresh does: one session must not continue with two clients.
func (s *Service) LogoutWithAccessToken(ctx context.Context, accessToken string, auditCtx AuditContext) error {
	current, err := s.ValidateUserAccessToken(ctx, accessToken)
	if err == nil {
		return s.Logout(ctx, current, auditCtx)
	}
	if errors.Is(err, ErrInvalidToken) && validatePresentedUserAccessToken(accessToken) == nil {
		if err := s.endReusedSession(ctx, accessToken, auditCtx); err != nil {
			return err
		}
	}
	return err
}

func (s *Service) endReusedSession(ctx context.Context, accessToken string, auditCtx AuditContext) error {
	return s.withWriteTx(ctx, func(txsvc *Service) error {
		if txsvc.db == nil {
			return nil
		}
		sessionID, err := revokeReusedAccessToken(ctx, txsvc.db, txsvc.keys.HashToken(accessToken))
		if err != nil || sessionID == "" {
			return err
		}
		return txsvc.auditSystemEvent(ctx, "user_session_revoked", "user_session", &sessionID, auditCtx, audit.ResultSuccess, map[string]any{"reason": string(SessionRevokedTokenReuse)})
	})
}

func (s *Service) Logout(ctx context.Context, current AuthenticatedUser, auditCtx AuditContext) error {
	return s.withWriteTx(ctx, func(txsvc *Service) error {
		return txsvc.logout(ctx, current, auditCtx)
	})
}

func (s *Service) logout(ctx context.Context, current AuthenticatedUser, auditCtx AuditContext) error {
	if err := s.ready(); err != nil {
		return err
	}
	revoked, err := s.authRepo.RevokeSession(ctx, current.Session.ID, SessionRevokedLogout)
	if err != nil {
		return err
	}
	if !revoked {
		return ErrInvalidToken
	}
	return s.auditUserEvent(ctx, current.User.ID, "user_session_revoked", "user_session", &current.Session.ID, auditCtx, audit.ResultSuccess, map[string]any{"reason": string(SessionRevokedLogout)})
}

func (s *Service) SetupPassword2FA(ctx context.Context, current AuthenticatedUser, auditCtx AuditContext) (TOTPProvisioning, error) {
	var result TOTPProvisioning
	err := s.withWriteTx(ctx, func(txsvc *Service) error {
		var err error
		result, err = txsvc.setupPassword2FA(ctx, current, auditCtx)
		return err
	})
	return result, err
}

func (s *Service) setupPassword2FA(ctx context.Context, current AuthenticatedUser, auditCtx AuditContext) (TOTPProvisioning, error) {
	if err := s.ready(); err != nil {
		return TOTPProvisioning{}, err
	}
	user, err := s.lockCurrentUser(ctx, current)
	if err != nil {
		return TOTPProvisioning{}, err
	}
	if user.Password2FAEnabled || user.TOTPSecretEncrypted != nil || user.PendingTOTPSecretEncrypted != nil {
		return TOTPProvisioning{}, ErrConflict
	}
	provisioning, encrypted, err := s.newTOTPProvisioning(user.ID, user.Email)
	if err != nil {
		return TOTPProvisioning{}, err
	}
	_, err = s.userRepo.Update(ctx, user.ID, users.UpdateUserParams{
		PendingTOTPSecretEncrypted: storage.SetString(encrypted),
	})
	if err != nil {
		return TOTPProvisioning{}, err
	}
	if err := s.auditUserEvent(ctx, user.ID, "password_2fa_setup_started", "user", &user.ID, auditCtx, audit.ResultSuccess, map[string]any{}); err != nil {
		return TOTPProvisioning{}, err
	}
	return provisioning, nil
}

// lockCurrentUser reloads the User of the request and keeps the row locked
// until the transaction ends. A credential reset after the authentication of
// the request ends the session, and this User must then not write any more.
func (s *Service) lockCurrentUser(ctx context.Context, current AuthenticatedUser) (users.User, error) {
	if s.db == nil {
		return s.userRepo.GetForUpdate(ctx, current.User.ID)
	}
	_, user, err := users.ReloadActorAndLockUser(ctx, s.db, current.User.ID, current.Session.ID, current.User.ID)
	if errors.Is(err, users.ErrActorRevoked) {
		return users.User{}, ErrInvalidToken
	}
	return user, err
}

func (s *Service) ConfirmPassword2FA(ctx context.Context, current AuthenticatedUser, code string, auditCtx AuditContext) (err error) {
	if err := s.ready(); err != nil {
		return err
	}
	attempt, err := s.loginLimiter.begin(current.User.Email, auditCtx.SourceIP)
	if err != nil {
		return err
	}
	defer func() { attempt.finishWith(err, false) }()
	return s.withWriteTx(ctx, func(txsvc *Service) error {
		return txsvc.confirmPassword2FA(ctx, current, code, auditCtx)
	})
}

func (s *Service) confirmPassword2FA(ctx context.Context, current AuthenticatedUser, code string, auditCtx AuditContext) error {
	user, err := s.lockCurrentUser(ctx, current)
	if err != nil {
		return err
	}
	if user.PendingTOTPSecretEncrypted == nil {
		return ErrNotFound
	}
	secret, err := s.keys.DecryptTOTPSecret(*user.PendingTOTPSecretEncrypted, totpAAD(user.ID))
	if err != nil {
		return err
	}
	if !VerifyTOTP(secret, code, time.Now().UTC()) {
		return ErrInvalid2FACode
	}
	_, err = s.userRepo.Update(ctx, user.ID, users.UpdateUserParams{
		TOTPSecretEncrypted:        storage.SetString(*user.PendingTOTPSecretEncrypted),
		PendingTOTPSecretEncrypted: storage.ClearString(),
		Password2FAEnabled:         storage.SetBool(true),
	})
	if err != nil {
		return err
	}
	return s.auditUserEvent(ctx, user.ID, "password_2fa_enabled", "user", &user.ID, auditCtx, audit.ResultSuccess, map[string]any{})
}

func (s *Service) DisablePassword2FA(ctx context.Context, current AuthenticatedUser, password, code string, auditCtx AuditContext) (err error) {
	if err := s.ready(); err != nil {
		return err
	}
	attempt, err := s.loginLimiter.begin(current.User.Email, auditCtx.SourceIP)
	if err != nil {
		return err
	}
	defer func() { attempt.finishWith(err, false) }()
	if err := s.password2FACanBeDisabled(current.User); err != nil {
		return err
	}
	if code == "" {
		// The Argon2id run needs no transaction. The transaction then checks
		// that this is still the hash of the User.
		if password == "" || current.User.PasswordHash == nil {
			return ErrInvalidCredentials
		}
		match, _, err := s.verifyPasswordWithSlot(ctx, password, *current.User.PasswordHash)
		if err != nil {
			return err
		}
		if !match {
			return ErrInvalidCredentials
		}
	}
	return s.withWriteTx(ctx, func(txsvc *Service) error {
		return txsvc.disablePassword2FA(ctx, current, code, auditCtx)
	})
}

func (s *Service) password2FACanBeDisabled(user users.User) error {
	if s.cfg.Password.TwoFARequired && user.PasswordHash != nil {
		return ErrPassword2FARequired
	}
	if user.TOTPSecretEncrypted == nil || !user.Password2FAEnabled {
		return ErrNotFound
	}
	return nil
}

func (s *Service) disablePassword2FA(ctx context.Context, current AuthenticatedUser, code string, auditCtx AuditContext) error {
	user, err := s.lockCurrentUser(ctx, current)
	if err != nil {
		return err
	}
	if err := s.password2FACanBeDisabled(user); err != nil {
		return err
	}
	if code != "" {
		if err := s.checkTOTPCode(user, code); err != nil {
			return err
		}
	} else if user.PasswordHash == nil || *user.PasswordHash != *current.User.PasswordHash {
		return ErrInvalidCredentials
	}
	_, err = s.userRepo.Update(ctx, user.ID, users.UpdateUserParams{
		Password2FAEnabled:         storage.SetBool(false),
		TOTPSecretEncrypted:        storage.ClearString(),
		PendingTOTPSecretEncrypted: storage.ClearString(),
	})
	if err != nil {
		return err
	}
	return s.auditUserEvent(ctx, user.ID, "password_2fa_disabled", "user", &user.ID, auditCtx, audit.ResultSuccess, map[string]any{})
}

func (s *Service) AdminCreatePasswordResetLink(ctx context.Context, current AuthenticatedUser, userID string, resetURL func(string) string, auditCtx AuditContext) (PasswordResetLinkResult, error) {
	var result PasswordResetLinkResult
	err := s.withWriteTx(ctx, func(txsvc *Service) error {
		var err error
		result, err = txsvc.adminCreatePasswordResetLink(ctx, current, userID, resetURL, auditCtx)
		return err
	})
	return result, err
}

func (s *Service) adminCreatePasswordResetLink(ctx context.Context, current AuthenticatedUser, userID string, resetURL func(string) string, auditCtx AuditContext) (PasswordResetLinkResult, error) {
	if err := s.ready(); err != nil {
		return PasswordResetLinkResult{}, err
	}
	target, err := s.lockAdminTarget(ctx, current, userID)
	if err != nil {
		return PasswordResetLinkResult{}, err
	}
	token, err := randomPrefixedToken(PasswordResetPrefix)
	if err != nil {
		return PasswordResetLinkResult{}, err
	}
	expiresAt := time.Now().UTC().Add(s.passwordResetTTL())
	reset, err := s.authRepo.CreatePasswordReset(ctx, CreatePasswordResetParams{
		UserID:          target.ID,
		TokenHash:       s.keys.HashToken(token),
		CreatedByUserID: current.User.ID,
		ExpiresAt:       expiresAt,
	})
	if err != nil {
		return PasswordResetLinkResult{}, err
	}
	if err := s.auditUserEvent(ctx, current.User.ID, "password_reset_link_created", "user", &target.ID, auditCtx, audit.ResultSuccess, map[string]any{"email": target.Email}); err != nil {
		return PasswordResetLinkResult{}, err
	}
	rawURL := token
	if resetURL != nil {
		rawURL = resetURL(token)
	}
	return PasswordResetLinkResult{Email: target.Email, ExpiresAt: reset.ExpiresAt, ResetURL: rawURL}, nil
}

// lockAdminTarget locks the User that an admin changes. It checks in the same
// transaction that the acting User is still an admin with an active session.
func (s *Service) lockAdminTarget(ctx context.Context, current AuthenticatedUser, userID string) (users.User, error) {
	if current.User.GlobalRole != users.GlobalRoleAdmin {
		return users.User{}, ErrForbidden
	}
	if storage.ValidateUUID(userID, "user_id") != nil {
		return users.User{}, ErrNotFound
	}
	if s.db == nil {
		target, err := s.userRepo.GetForUpdate(ctx, userID)
		if err != nil {
			return users.User{}, ErrNotFound
		}
		return target, nil
	}
	role, target, err := users.ReloadActorAndLockUser(ctx, s.db, current.User.ID, current.Session.ID, userID)
	switch {
	case errors.Is(err, users.ErrActorRevoked):
		return users.User{}, ErrForbidden
	case errors.Is(err, storage.ErrNoRows):
		return users.User{}, ErrNotFound
	case err != nil:
		return users.User{}, err
	case role != users.GlobalRoleAdmin:
		return users.User{}, ErrForbidden
	}
	return target, nil
}

func (s *Service) PreviewPasswordReset(ctx context.Context, token string) (PasswordResetPreviewResult, error) {
	if err := s.ready(); err != nil {
		return PasswordResetPreviewResult{}, err
	}
	reset, user, err := s.usablePasswordReset(ctx, token)
	if err != nil {
		return PasswordResetPreviewResult{}, err
	}
	return PasswordResetPreviewResult{Email: user.Email, ExpiresAt: reset.ExpiresAt}, nil
}

// usablePasswordReset returns the reset of a link and its target User. A link
// gives the right to set a password only as long as the admin who created it
// has this right.
func (s *Service) usablePasswordReset(ctx context.Context, token string) (PasswordResetToken, users.User, error) {
	if err := validatePresentedPasswordResetToken(token); err != nil {
		return PasswordResetToken{}, users.User{}, ErrInvalidPasswordReset
	}
	reset, err := s.authRepo.GetActivePasswordResetByHash(ctx, s.keys.HashToken(token))
	if err != nil {
		return PasswordResetToken{}, users.User{}, ErrInvalidPasswordReset
	}
	creator, err := s.userRepo.Get(ctx, reset.CreatedByUserID)
	if err != nil || creator.Status != users.StatusActive || creator.GlobalRole != users.GlobalRoleAdmin {
		return PasswordResetToken{}, users.User{}, ErrInvalidPasswordReset
	}
	user, err := s.userRepo.Get(ctx, reset.UserID)
	if err != nil || user.Status != users.StatusActive {
		return PasswordResetToken{}, users.User{}, ErrInvalidPasswordReset
	}
	return reset, user, nil
}

func (s *Service) CompletePasswordReset(ctx context.Context, token, password string, auditCtx AuditContext) error {
	if err := s.ready(); err != nil {
		return err
	}
	reset, user, err := s.usablePasswordReset(ctx, token)
	if err != nil {
		return err
	}
	if err := security.ValidatePasswordPolicy(password, user.Email); err != nil {
		return ErrInvalidRequest
	}
	// Parallel requests with one link would only wait for each other, each with
	// a database connection.
	if _, busy := s.resets.LoadOrStore(reset.ID, struct{}{}); busy {
		return ErrInvalidPasswordReset
	}
	defer s.resets.Delete(reset.ID)
	hash, err := s.loginLimiter.HashPassword(ctx, password)
	if err != nil {
		return err
	}
	// The hash is done, so use up the link also when the client has gone.
	// Otherwise one link could cost any number of Argon2id runs.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recoveryWriteTimeout)
	defer cancel()
	return s.withWriteTx(writeCtx, func(txsvc *Service) error {
		return txsvc.completePasswordReset(writeCtx, reset, hash, auditCtx)
	})
}

func (s *Service) completePasswordReset(ctx context.Context, reset PasswordResetToken, passwordHash string, auditCtx AuditContext) error {
	if s.db != nil {
		role, user, err := users.ReloadActorAndLockUser(ctx, s.db, reset.CreatedByUserID, "", reset.UserID)
		if err != nil && !errors.Is(err, users.ErrActorRevoked) {
			return err
		}
		if err != nil || role != users.GlobalRoleAdmin || user.Status != users.StatusActive {
			return ErrInvalidPasswordReset
		}
	}
	consumed, err := s.authRepo.ConsumePasswordReset(ctx, reset.TokenHash)
	if err != nil || consumed.ID != reset.ID {
		return ErrInvalidPasswordReset
	}
	updated, err := s.userRepo.Update(ctx, reset.UserID, users.UpdateUserParams{
		PasswordHash: storage.SetString(passwordHash),
		// A 2FA setup that started before the reset must not be completed.
		PendingTOTPSecretEncrypted: storage.ClearString(),
	})
	if err != nil {
		return err
	}
	if err := s.endRecoveredAccess(ctx, updated.ID, SessionRevokedPasswordReset); err != nil {
		return err
	}
	return s.auditUserEvent(ctx, updated.ID, "password_reset_completed", "user", &updated.ID, auditCtx, audit.ResultSuccess, map[string]any{})
}

// endRecoveredAccess ends what the account made before its recovery: sessions,
// unfinished logins, invites, and reset links for other Users.
func (s *Service) endRecoveredAccess(ctx context.Context, userID string, reason SessionRevokedReason) error {
	if s.db != nil {
		userRepo := users.NewRepository(s.db)
		if err := userRepo.ExpireInvitesCreatedBy(ctx, userID); err != nil {
			return err
		}
		// Keep a link that another admin created for this User, because it is
		// part of the recovery.
		if err := userRepo.SupersedePasswordResets(ctx, userID, false); err != nil {
			return err
		}
	}
	_, err := s.authRepo.RevokeUserSessions(ctx, userID, reason)
	return err
}

func (s *Service) AdminResetPassword2FA(ctx context.Context, current AuthenticatedUser, userID string, auditCtx AuditContext) (users.User, error) {
	// A User can have many sessions. The recovery must not fail because the
	// client or a proxy does not wait until all of them are revoked.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recoveryWriteTimeout)
	defer cancel()
	var result users.User
	err := s.withWriteTx(ctx, func(txsvc *Service) error {
		var err error
		result, err = txsvc.adminResetPassword2FA(ctx, current, userID, auditCtx)
		return err
	})
	return result, err
}

func (s *Service) adminResetPassword2FA(ctx context.Context, current AuthenticatedUser, userID string, auditCtx AuditContext) (users.User, error) {
	if err := s.ready(); err != nil {
		return users.User{}, err
	}
	target, err := s.lockAdminTarget(ctx, current, userID)
	if err != nil {
		return users.User{}, err
	}
	updated, err := s.userRepo.Update(ctx, target.ID, users.UpdateUserParams{
		Password2FAEnabled:         storage.SetBool(false),
		TOTPSecretEncrypted:        storage.ClearString(),
		PendingTOTPSecretEncrypted: storage.ClearString(),
	})
	if err != nil {
		return users.User{}, err
	}
	if err := s.endRecoveredAccess(ctx, updated.ID, SessionRevokedPassword2FAReset); err != nil {
		return users.User{}, err
	}
	if err := s.auditUserEvent(ctx, current.User.ID, "password_2fa_reset", "user", &updated.ID, auditCtx, audit.ResultSuccess, map[string]any{}); err != nil {
		return users.User{}, err
	}
	return updated, nil
}

func (s *Service) ConfirmPassword2FALoginSetup(ctx context.Context, setupToken, code string, auditCtx AuditContext) (LoginResult, error) {
	var result LoginResult
	err := s.withWriteTx(ctx, func(txsvc *Service) error {
		var err error
		result, err = txsvc.confirmPassword2FALoginSetup(ctx, setupToken, code, auditCtx)
		return err
	})
	return result, err
}

func (s *Service) confirmPassword2FALoginSetup(ctx context.Context, setupToken, code string, auditCtx AuditContext) (result LoginResult, err error) {
	if err := s.ready(); err != nil {
		return LoginResult{}, err
	}
	if !s.cfg.Password.Enabled {
		return LoginResult{}, ErrPasswordAuthDisabled
	}
	if err := validatePresentedPassword2FASetupToken(setupToken); err != nil {
		return LoginResult{}, ErrInvalidToken
	}
	setupHash := s.keys.HashToken(setupToken)
	setup, err := s.authRepo.GetActivePassword2FASetupByHash(ctx, setupHash)
	if err != nil {
		return LoginResult{}, ErrInvalidToken
	}
	user, err := s.userRepo.GetForUpdate(ctx, setup.UserID)
	if err != nil || user.Status != users.StatusActive {
		return LoginResult{}, ErrUserDisabled
	}
	attempt, err := s.loginLimiter.begin(user.Email, auditCtx.SourceIP)
	if err != nil {
		return LoginResult{}, err
	}
	defer func() { attempt.finishWith(err, err == nil) }()
	if user.PasswordHash == nil || user.Password2FAEnabled || user.TOTPSecretEncrypted != nil {
		return LoginResult{}, ErrInvalidToken
	}
	// A credential reset may have invalidated the setup while we waited for
	// the user lock. Always recheck it after acquiring that lock.
	setup, err = s.authRepo.GetActivePassword2FASetupByHash(ctx, setupHash)
	if err != nil {
		return LoginResult{}, ErrInvalidToken
	}
	secret, err := s.keys.DecryptTOTPSecret(setup.PendingTOTPSecretEncrypted, totpAAD(user.ID))
	if err != nil {
		return LoginResult{}, err
	}
	if !VerifyTOTP(secret, code, time.Now().UTC()) {
		return LoginResult{}, ErrInvalid2FACode
	}
	if _, err := s.authRepo.ConsumePassword2FASetup(ctx, setupHash); err != nil {
		return LoginResult{}, ErrInvalidToken
	}
	tokens, session, err := s.createSession(ctx, user.ID, AuthMethodPassword, auditCtx)
	if err != nil {
		return LoginResult{}, err
	}
	updated, err := s.userRepo.Update(ctx, user.ID, users.UpdateUserParams{
		TOTPSecretEncrypted:        storage.SetString(setup.PendingTOTPSecretEncrypted),
		PendingTOTPSecretEncrypted: storage.ClearString(),
		Password2FAEnabled:         storage.SetBool(true),
		LastLoginAt:                storage.SetTime(time.Now().UTC()),
	})
	if err != nil {
		return LoginResult{}, err
	}
	if err := s.auditUserEvent(ctx, updated.ID, "password_2fa_login_setup_completed", "user", &updated.ID, auditCtx, audit.ResultSuccess, map[string]any{}); err != nil {
		return LoginResult{}, err
	}
	if err := s.auditUserEvent(ctx, updated.ID, "user_session_created", "user_session", &session.ID, auditCtx, audit.ResultSuccess, map[string]any{"method": string(AuthMethodPassword)}); err != nil {
		return LoginResult{}, err
	}
	if err := s.auditUserEvent(ctx, updated.ID, "user_login_succeeded", "user", &updated.ID, auditCtx, audit.ResultSuccess, map[string]any{"method": string(AuthMethodPassword), "phase": "password_2fa_setup"}); err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Status: "completed", User: updated, Tokens: tokens}, nil
}

func (s *Service) StartOIDCLogin(ctx context.Context, returnURL string, auditCtx AuditContext) (OIDCLoginStart, error) {
	if err := s.ready(); err != nil {
		return OIDCLoginStart{}, err
	}
	if !s.cfg.OIDC.Enabled {
		return OIDCLoginStart{}, ErrOIDCDisabled
	}
	frontendReturnURL, err := s.normalizeReturnURL(returnURL)
	if err != nil {
		return OIDCLoginStart{}, err
	}
	providerCtx, cancel := context.WithTimeout(ctx, s.oidcProviderTimeout)
	defer cancel()
	discovery, err := s.cachedOIDCDiscovery(providerCtx)
	if err != nil {
		return OIDCLoginStart{}, err
	}
	state, err := randomPrefixedBytes(oidcStatePrefix, oidcStateSecretBytes)
	if err != nil {
		return OIDCLoginStart{}, err
	}
	nonce, err := randomBase64URL(tokenSecretBytes)
	if err != nil {
		return OIDCLoginStart{}, err
	}
	codeVerifier, err := randomBase64URL(tokenSecretBytes)
	if err != nil {
		return OIDCLoginStart{}, err
	}
	stateID, err := storage.NewUUID()
	if err != nil {
		return OIDCLoginStart{}, err
	}
	encryptedVerifier, err := s.keys.SealDatabaseValue([]byte(codeVerifier), oidcVerifierAAD(stateID))
	if err != nil {
		return OIDCLoginStart{}, err
	}
	expiresAt := time.Now().UTC().Add(oidcLoginStateTTL)
	_, err = s.authRepo.CreateOIDCState(ctx, CreateOIDCStateParams{
		ID:                    stateID,
		StateHash:             s.keys.HashOIDCState(state),
		Nonce:                 nonce,
		CodeVerifierEncrypted: encryptedVerifier,
		ProviderCallbackURL:   s.cfg.OIDC.RedirectURL,
		FrontendReturnURL:     frontendReturnURL,
		ExpiresAt:             expiresAt,
		SourceIP:              optionalString(auditCtx.SourceIP),
		UserAgent:             optionalString(auditCtx.UserAgent),
	})
	if err != nil {
		return OIDCLoginStart{}, err
	}
	s.startOIDCCleanup()
	return OIDCLoginStart{AuthorizationURL: s.authorizationURL(discovery.AuthorizationEndpoint, state, nonce, codeVerifier)}, nil
}

// startOIDCCleanup deletes expired states and handoffs, because anyone can
// create states. It runs outside of the request, one run at a time.
func (s *Service) startOIDCCleanup() {
	if s.tx == nil || !s.oidcCleanup.TryLock() {
		return
	}
	go func() {
		defer s.oidcCleanup.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), oidcCleanupTimeout)
		defer cancel()
		// The handoffs go first. The foreign key to the states has no index, so
		// each deleted state is slow while there are many handoffs.
		s.deleteInBatches(ctx, oidcHandoffCleanupBatch, deleteExpiredOIDCHandoffs)
		s.deleteInBatches(ctx, oidcStateCleanupBatch, deleteExpiredOIDCStates)
	}()
}

// deleteInBatches stops when no more rows are left, or at the first error. The
// next login start then continues.
func (s *Service) deleteInBatches(ctx context.Context, limit int, deleteBatch func(context.Context, storage.DBTX, int) (int64, error)) {
	for {
		var deleted int64
		err := s.withWriteTx(ctx, func(txsvc *Service) error {
			var err error
			deleted, err = deleteBatch(ctx, txsvc.db, limit)
			return err
		})
		if err != nil || deleted < int64(limit) {
			return
		}
	}
}

func (s *Service) CompleteOIDCCallback(ctx context.Context, code, state string, auditCtx AuditContext) (OIDCCallbackResult, error) {
	if err := s.ready(); err != nil {
		return OIDCCallbackResult{}, err
	}
	if !s.cfg.OIDC.Enabled {
		return OIDCCallbackResult{}, ErrOIDCDisabled
	}
	if code == "" || state == "" {
		return OIDCCallbackResult{}, ErrOIDCValidationFailed
	}
	// The consumption is committed before any other step. A state then works
	// once, also when the login fails, and cannot start more provider requests.
	loginState, err := s.authRepo.ConsumeOIDCState(ctx, s.keys.HashOIDCState(state))
	if err != nil {
		s.auditOIDCLoginFailure(ctx, "invalid_oidc_state", nil, auditCtx)
		return OIDCCallbackResult{}, ErrOIDCValidationFailed
	}
	handoffID, err := s.finishOIDCCallback(ctx, code, loginState, auditCtx)
	if err != nil {
		return OIDCCallbackResult{}, err
	}
	redirectURL, err := appendHandoffID(s.callbackReturnURL(loginState.FrontendReturnURL), handoffID)
	if err != nil {
		return OIDCCallbackResult{}, err
	}
	return OIDCCallbackResult{RedirectURL: redirectURL}, nil
}

// finishOIDCCallback redeems the code for a consumed state and returns the raw
// ID of the new handoff. The provider requests run without a transaction and
// without a database connection, because the provider decides how long they
// take.
func (s *Service) finishOIDCCallback(ctx context.Context, code string, loginState OIDCLoginState, auditCtx AuditContext) (string, error) {
	verifier, err := s.keys.OpenDatabaseValue(loginState.CodeVerifierEncrypted, oidcVerifierAAD(loginState.ID))
	if err != nil {
		s.auditOIDCLoginFailure(ctx, "invalid_code_verifier", nil, auditCtx)
		return "", ErrOIDCValidationFailed
	}
	claims, err := s.validateOIDCCode(ctx, code, string(verifier), loginState.Nonce)
	if err != nil {
		s.auditOIDCLoginFailure(ctx, "oidc_validation_failed", nil, auditCtx)
		return "", ErrOIDCValidationFailed
	}
	handoffID, err := randomPrefixedToken(OIDCHandoffPrefix)
	if err != nil {
		return "", err
	}
	var targetID *string
	err = s.withWriteTx(ctx, func(txsvc *Service) error {
		user, linked, err := txsvc.resolveOIDCUser(ctx, claims)
		if user.ID != "" {
			targetID = &user.ID
		}
		if err != nil {
			return err
		}
		if user.Status != users.StatusActive {
			return ErrOIDCUserNotProvisioned
		}
		if linked {
			if err := txsvc.auditUserEvent(ctx, user.ID, "user_updated", "user", &user.ID, auditCtx, audit.ResultSuccess, map[string]any{"oidc_linked": true}); err != nil {
				return err
			}
		}
		if _, err := txsvc.authRepo.CreateOIDCHandoff(ctx, CreateOIDCHandoffParams{
			HandoffHash:       txsvc.keys.HashToken(handoffID),
			UserID:            user.ID,
			OIDCLoginStateID:  &loginState.ID,
			FrontendReturnURL: loginState.FrontendReturnURL,
			ExpiresAt:         time.Now().UTC().Add(oidcHandoffTTL),
			SourceIP:          optionalString(auditCtx.SourceIP),
			UserAgent:         optionalString(auditCtx.UserAgent),
		}); err != nil {
			return err
		}
		return txsvc.auditUserEvent(ctx, user.ID, "user_login_succeeded", "user", &user.ID, auditCtx, audit.ResultSuccess, map[string]any{"method": string(AuthMethodOIDC), "phase": "callback"})
	})
	// The transaction has ended, so this event needs no second connection while
	// the first one is in use.
	switch {
	case errors.Is(err, ErrOIDCValidationFailed):
		s.auditOIDCLoginFailure(ctx, "oidc_email_mismatch", targetID, auditCtx)
	case errors.Is(err, ErrOIDCUserNotProvisioned):
		s.auditOIDCLoginFailure(ctx, "user_not_provisioned", targetID, auditCtx)
	}
	if err != nil {
		return "", err
	}
	return handoffID, nil
}

// auditOIDCLoginFailure limits its events, because a client gets all these
// failures without a Certhub account.
func (s *Service) auditOIDCLoginFailure(ctx context.Context, reason string, targetID *string, auditCtx AuditContext) {
	s.auditAnonymousFailure(ctx, "user_login_failed", "user", targetID, auditCtx, reason, map[string]any{"method": string(AuthMethodOIDC)})
}

func (s *Service) ExchangeOIDCHandoff(ctx context.Context, handoffID string, auditCtx AuditContext) (LoginResult, error) {
	var result LoginResult
	err := s.withWriteTx(ctx, func(txsvc *Service) error {
		var err error
		result, err = txsvc.exchangeOIDCHandoff(ctx, handoffID, auditCtx)
		return err
	})
	if errors.Is(err, ErrInvalidCredentials) {
		s.auditOIDCLoginFailure(ctx, "invalid_handoff", nil, auditCtx)
	}
	return result, err
}

func (s *Service) exchangeOIDCHandoff(ctx context.Context, handoffID string, auditCtx AuditContext) (LoginResult, error) {
	if err := s.ready(); err != nil {
		return LoginResult{}, err
	}
	if !s.cfg.OIDC.Enabled {
		return LoginResult{}, ErrOIDCDisabled
	}
	if !strings.HasPrefix(handoffID, OIDCHandoffPrefix) {
		return LoginResult{}, ErrInvalidCredentials
	}
	handoffHash := s.keys.HashToken(handoffID)
	handoff, err := s.authRepo.GetActiveOIDCHandoffByHash(ctx, handoffHash)
	if err != nil {
		return LoginResult{}, ErrInvalidCredentials
	}
	user, err := s.userRepo.GetForUpdate(ctx, handoff.UserID)
	if err != nil || user.Status != users.StatusActive {
		return LoginResult{}, ErrUserDisabled
	}
	if _, err := s.authRepo.ConsumeOIDCHandoff(ctx, handoffHash); err != nil {
		return LoginResult{}, ErrInvalidCredentials
	}
	tokens, session, err := s.createSession(ctx, user.ID, AuthMethodOIDC, auditCtx)
	if err != nil {
		return LoginResult{}, err
	}
	updated, err := s.userRepo.Update(ctx, user.ID, users.UpdateUserParams{LastLoginAt: storage.SetTime(time.Now().UTC())})
	if err != nil {
		return LoginResult{}, err
	}
	if err := s.auditUserEvent(ctx, updated.ID, "user_session_created", "user_session", &session.ID, auditCtx, audit.ResultSuccess, map[string]any{"method": string(AuthMethodOIDC)}); err != nil {
		return LoginResult{}, err
	}
	if err := s.auditUserEvent(ctx, updated.ID, "user_login_succeeded", "user", &updated.ID, auditCtx, audit.ResultSuccess, map[string]any{"method": string(AuthMethodOIDC), "phase": "handoff"}); err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Status: "completed", User: updated, Tokens: tokens}, nil
}

// resolveOIDCUser returns the User of the provider identity and whether it
// linked them now. The User row stays locked, so a recovery that ends the
// unfinished logins of the User waits for the handoff, or comes before it.
func (s *Service) resolveOIDCUser(ctx context.Context, claims oidcClaims) (users.User, bool, error) {
	user, err := s.userRepo.LookupByOIDC(ctx, claims.Issuer, claims.Subject)
	known := err == nil
	if err != nil && !errors.Is(err, storage.ErrNoRows) {
		return users.User{}, false, err
	}
	if !known {
		if claims.Email == "" || !claims.EmailVerified {
			return users.User{}, false, ErrOIDCUserNotProvisioned
		}
		if user, err = s.userRepo.LookupByNormalizedEmail(ctx, claims.Email); err != nil {
			return users.User{}, false, ErrOIDCUserNotProvisioned
		}
	}
	user, err = s.userRepo.GetForUpdate(ctx, user.ID)
	if err != nil {
		return users.User{}, false, err
	}
	// A parallel first login of the same identity can have written the link
	// while this one waited for the lock.
	if user.OIDCIssuer != nil && *user.OIDCIssuer == claims.Issuer && user.OIDCSubject != nil && *user.OIDCSubject == claims.Subject {
		if claims.Email != "" && !strings.EqualFold(claims.Email, user.Email) {
			return user, false, ErrOIDCValidationFailed
		}
		return user, false, nil
	}
	if known || user.OIDCIssuer != nil || user.OIDCSubject != nil {
		return user, false, ErrOIDCUserNotProvisioned
	}
	if user.Status != users.StatusActive {
		return users.User{}, false, ErrOIDCUserNotProvisioned
	}
	updated, err := s.userRepo.Update(ctx, user.ID, users.UpdateUserParams{
		OIDCIssuer:  storage.SetString(claims.Issuer),
		OIDCSubject: storage.SetString(claims.Subject),
	})
	if err != nil {
		return user, false, ErrOIDCUserNotProvisioned
	}
	return updated, true, nil
}

func (s *Service) createSession(ctx context.Context, userID string, method AuthMethod, auditCtx AuditContext) (Tokens, Session, error) {
	accessToken, err := randomPrefixedToken(UserAccessTokenPrefix)
	if err != nil {
		return Tokens{}, Session{}, err
	}
	now := time.Now().UTC()
	sessionExpiresAt := now.Add(time.Duration(s.cfg.UserSessionTTLSeconds) * time.Second)
	tokens := Tokens{
		AccessToken:      accessToken,
		AccessExpiresAt:  minTime(now.Add(time.Duration(s.cfg.UserAccessTokenTTLSeconds)*time.Second), sessionExpiresAt),
		SessionExpiresAt: sessionExpiresAt,
	}
	session, err := s.authRepo.CreateSession(ctx, CreateSessionParams{
		UserID:              userID,
		AuthMethod:          method,
		AccessTokenHash:     s.keys.HashToken(accessToken),
		AccessExpiresAt:     tokens.AccessExpiresAt,
		SessionExpiresAt:    tokens.SessionExpiresAt,
		UserAgent:           optionalString(auditCtx.UserAgent),
		SourceIP:            optionalString(auditCtx.SourceIP),
		AccessTokenIssuedAt: now,
	})
	if err != nil {
		return Tokens{}, Session{}, err
	}
	return tokens, session, nil
}

func (s *Service) startPassword2FARequiredLoginSetup(ctx context.Context, user users.User, auditCtx AuditContext) (LoginResult, error) {
	setupToken, err := randomPrefixedToken(Password2FASetupPrefix)
	if err != nil {
		return LoginResult{}, err
	}
	provisioning, encrypted, err := s.newTOTPProvisioning(user.ID, user.Email)
	if err != nil {
		return LoginResult{}, err
	}
	setup, err := s.authRepo.CreatePassword2FASetup(ctx, CreatePassword2FASetupParams{
		SetupHash:                  s.keys.HashToken(setupToken),
		UserID:                     user.ID,
		PendingTOTPSecretEncrypted: encrypted,
		ExpiresAt:                  time.Now().UTC().Add(password2FASetupTTL),
		SourceIP:                   optionalString(auditCtx.SourceIP),
		UserAgent:                  optionalString(auditCtx.UserAgent),
	})
	if err != nil {
		return LoginResult{}, err
	}
	if err := s.auditUserEvent(ctx, user.ID, "password_2fa_login_setup_started", "user", &user.ID, auditCtx, audit.ResultSuccess, map[string]any{"expires_at": setup.ExpiresAt}); err != nil {
		return LoginResult{}, err
	}
	return LoginResult{
		Status:                  "password_2fa_setup_required",
		User:                    user,
		Password2FASetupToken:   setupToken,
		Password2FAProvisioning: &provisioning,
	}, nil
}

func (s *Service) verifyPasswordTOTP(user users.User, code string) error {
	if !user.Password2FAEnabled && !s.cfg.Password.TwoFARequired {
		return nil
	}
	if user.TOTPSecretEncrypted == nil {
		return ErrPassword2FARequired
	}
	if code == "" {
		return ErrPassword2FARequired
	}
	return s.checkTOTPCode(user, code)
}

// checkTOTPCode compares the code with the active secret of the User.
func (s *Service) checkTOTPCode(user users.User, code string) error {
	secret, err := s.keys.DecryptTOTPSecret(*user.TOTPSecretEncrypted, totpAAD(user.ID))
	if err != nil {
		return err
	}
	if !VerifyTOTP(secret, code, time.Now().UTC()) {
		return ErrInvalid2FACode
	}
	return nil
}

func (s *Service) newTOTPProvisioning(userID, email string) (TOTPProvisioning, string, error) {
	secret, err := newTOTPSecret()
	if err != nil {
		return TOTPProvisioning{}, "", err
	}
	encrypted, err := s.keys.EncryptTOTPSecret(secret, totpAAD(userID))
	if err != nil {
		return TOTPProvisioning{}, "", err
	}
	provisioning := TOTPProvisioning{
		Issuer:          totpIssuer,
		AccountLabel:    email,
		Secret:          secret,
		ProvisioningURI: provisioningURI(totpIssuer, email, secret),
	}
	return provisioning, encrypted, nil
}

func (s *Service) ready() error {
	if s == nil || s.authRepo == nil || s.userRepo == nil || s.auditRepo == nil || s.keys == nil {
		return ErrIdentityServiceUnavailable
	}
	if s.cfg.UserAccessTokenTTLSeconds <= 0 || s.cfg.UserSessionTTLSeconds <= s.cfg.UserAccessTokenTTLSeconds {
		return ErrIdentityServiceUnavailable
	}
	return nil
}

func (s *Service) passwordResetTTL() time.Duration {
	if s.cfg.PasswordResetTTLSeconds <= 0 {
		return defaultPasswordResetTTL
	}
	return time.Duration(s.cfg.PasswordResetTTLSeconds) * time.Second
}

func (s *Service) normalizeReturnURL(raw string) (*string, error) {
	if raw == "" {
		return nil, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, ErrForbidden
	}
	for _, allowed := range s.cfg.OIDC.AllowedReturnURLs {
		if raw == allowed || addsOnlyLoginID(raw, allowed) {
			return &raw, nil
		}
	}
	if len(s.cfg.OIDC.AllowedReturnURLs) == 0 {
		redirect, err := url.Parse(s.cfg.OIDC.RedirectURL)
		if err != nil {
			return nil, ErrForbidden
		}
		if parsed.Scheme == redirect.Scheme && parsed.Host == redirect.Host {
			return &raw, nil
		}
	}
	return nil, ErrForbidden
}

const (
	maxLoginIDLength = 64
	loginIDAlphabet  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)

// addsOnlyLoginID reports whether raw is the listed URL allowed with only the
// query parameter login_id added at the end. The web UI adds this random ID to
// recognize the return of a login that it started (web/src/oidc-login.ts).
func addsOnlyLoginID(raw, allowed string) bool {
	separator := "?"
	if strings.Contains(allowed, "?") {
		separator = "&"
	}
	id, ok := strings.CutPrefix(raw, allowed+separator+"login_id=")
	return ok && id != "" && len(id) <= maxLoginIDLength && strings.Trim(id, loginIDAlphabet) == ""
}

func (s *Service) callbackReturnURL(stored *string) string {
	if stored != nil && *stored != "" {
		return *stored
	}
	if len(s.cfg.OIDC.AllowedReturnURLs) > 0 {
		return s.cfg.OIDC.AllowedReturnURLs[0]
	}
	// redirect_url is the provider-facing callback endpoint, not a frontend
	// route. Fall back to the web UI root on the same origin.
	redirect, err := url.Parse(s.cfg.OIDC.RedirectURL)
	if err != nil || redirect.Scheme == "" || redirect.Host == "" {
		return s.cfg.OIDC.RedirectURL
	}
	return (&url.URL{Scheme: redirect.Scheme, Host: redirect.Host, Path: "/"}).String()
}

func (s *Service) authorizationURL(authorizationEndpoint, state, nonce, codeVerifier string) string {
	u, err := url.Parse(authorizationEndpoint)
	if err != nil {
		return authorizationEndpoint
	}
	u.RawQuery = ""
	u.Fragment = ""
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", s.cfg.OIDC.ClientID)
	q.Set("redirect_uri", s.cfg.OIDC.RedirectURL)
	q.Set("scope", "openid email profile")
	q.Set("state", state)
	q.Set("nonce", nonce)
	sum := sha256.Sum256([]byte(codeVerifier))
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *Service) refreshWithTx(ctx context.Context, params RotateAccessTokenParams, accessToken string, auditCtx AuditContext) (result RefreshResult, err error) {
	tx, err := s.tx.Begin(ctx)
	if err != nil {
		return RefreshResult{}, err
	}
	commit := false
	defer func() {
		if !commit {
			rollbackTx(ctx, tx)
		}
	}()
	txAuth := NewRepository(tx)
	session, err := txAuth.RotateAccessToken(ctx, params)
	if err != nil {
		if errors.Is(err, ErrAccessTokenReused) || errors.Is(err, ErrAccessTokenExpired) || errors.Is(err, ErrSessionExpired) {
			if commitErr := tx.Commit(ctx); commitErr != nil {
				return RefreshResult{}, commitErr
			}
			commit = true
			s.auditRefreshFailure(ctx, err, auditCtx)
			if errors.Is(err, ErrSessionExpired) {
				return RefreshResult{}, ErrSessionExpired
			}
			return RefreshResult{}, ErrInvalidToken
		}
		if errors.Is(err, storage.ErrNoRows) {
			// Unknown token: end the transaction first so the failure audit,
			// written through the outer service, cannot be rolled back with it.
			rollbackTx(ctx, tx)
			s.auditRefreshFailure(ctx, err, auditCtx)
			return RefreshResult{}, ErrInvalidToken
		}
		return RefreshResult{}, err
	}
	txUsers := users.NewRepository(tx)
	user, err := txUsers.Get(ctx, session.UserID)
	if err != nil || user.Status != users.StatusActive {
		return RefreshResult{}, ErrInvalidToken
	}
	txAudit := audit.NewRepository(tx)
	txsvc := *s
	txsvc.authRepo = txAuth
	txsvc.userRepo = txUsers
	txsvc.auditRepo = txAudit
	txsvc.tx = nil
	if err := txsvc.auditUserEvent(ctx, user.ID, "user_session_refreshed", "user_session", &session.ID, auditCtx, audit.ResultSuccess, map[string]any{}); err != nil {
		return RefreshResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RefreshResult{}, err
	}
	commit = true
	return RefreshResult{Tokens: Tokens{
		AccessToken:      accessToken,
		AccessExpiresAt:  session.AccessExpiresAt,
		SessionExpiresAt: session.SessionExpiresAt,
	}}, nil
}

func (s *Service) withWriteTx(ctx context.Context, fn func(*Service) error) error {
	if s.tx == nil {
		return fn(s)
	}
	return storage.WithTx(ctx, s.tx, func(ctx context.Context, tx storage.Tx) error {
		txsvc := *s
		txsvc.authRepo = NewRepository(tx)
		txsvc.userRepo = users.NewRepository(tx)
		txsvc.auditRepo = audit.NewRepository(tx)
		txsvc.tx = nil
		txsvc.db = tx
		return fn(&txsvc)
	})
}

func rollbackTx(ctx context.Context, tx storage.Tx) {
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	if rollbackCtx.Err() != nil {
		cancel()
		rollbackCtx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	}
	defer cancel()
	_ = tx.Rollback(rollbackCtx)
}

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type oidcTokenResponse struct {
	IDToken string `json:"id_token"`
}

type oidcJWTHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
}

type oidcClaims struct {
	Issuer        string          `json:"iss"`
	Subject       string          `json:"sub"`
	Audience      json.RawMessage `json:"aud"`
	Expiry        int64           `json:"exp"`
	NotBefore     int64           `json:"nbf"`
	IssuedAt      int64           `json:"iat"`
	Nonce         string          `json:"nonce"`
	Email         string          `json:"email"`
	EmailVerified bool            `json:"email_verified"`
}

type oidcJWKS struct {
	Keys []oidcJWK `json:"keys"`
}

type oidcJWK struct {
	KeyType   string `json:"kty"`
	KeyID     string `json:"kid"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	Modulus   string `json:"n"`
	Exponent  string `json:"e"`
}

func (s *Service) validateOIDCCode(ctx context.Context, code, codeVerifier, nonce string) (oidcClaims, error) {
	ctx, cancel := context.WithTimeout(ctx, s.oidcProviderTimeout)
	defer cancel()
	discovery, err := s.cachedOIDCDiscovery(ctx)
	if err != nil {
		return oidcClaims{}, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", s.cfg.OIDC.RedirectURL)
	form.Set("client_id", s.cfg.OIDC.ClientID)
	form.Set("code_verifier", codeVerifier)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, discovery.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return oidcClaims{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req) // Authorization codes are one-use; POST is not configured as replay-safe.
	if err != nil {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	var tokenResponse oidcTokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokenResponse); err != nil || tokenResponse.IDToken == "" {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	claims, err := s.validateIDToken(ctx, tokenResponse.IDToken, discovery, nonce)
	if err != nil {
		return oidcClaims{}, err
	}
	return claims, nil
}

// oidcDiscoveryCache keeps the discovery document, so that anonymous login
// starts do not each cause a provider request.
type oidcDiscoveryCache struct {
	// lock has capacity 1. It allows one provider request at a time, and a
	// caller that waits for it can still stop with its context.
	lock     chan struct{}
	document oidcDiscovery
	expires  time.Time
}

func (s *Service) cachedOIDCDiscovery(ctx context.Context) (oidcDiscovery, error) {
	cache := s.discovery
	select {
	case cache.lock <- struct{}{}:
		defer func() { <-cache.lock }()
	case <-ctx.Done():
		return oidcDiscovery{}, ErrOIDCValidationFailed
	}
	if time.Now().Before(cache.expires) {
		return cache.document, nil
	}
	document, err := s.fetchOIDCDiscovery(ctx)
	if err != nil {
		return oidcDiscovery{}, err
	}
	cache.document, cache.expires = document, time.Now().Add(oidcDiscoveryTTL)
	return document, nil
}

func (s *Service) fetchOIDCDiscovery(ctx context.Context) (oidcDiscovery, error) {
	u := strings.TrimRight(s.cfg.OIDC.IssuerURL, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return oidcDiscovery{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return oidcDiscovery{}, ErrOIDCValidationFailed
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return oidcDiscovery{}, ErrOIDCValidationFailed
	}
	var discovery oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&discovery); err != nil {
		return oidcDiscovery{}, ErrOIDCValidationFailed
	}
	if discovery.Issuer != strings.TrimRight(s.cfg.OIDC.IssuerURL, "/") || discovery.AuthorizationEndpoint == "" || discovery.TokenEndpoint == "" || discovery.JWKSURI == "" {
		return oidcDiscovery{}, ErrOIDCValidationFailed
	}
	if !isCleanHTTPSURL(discovery.AuthorizationEndpoint) || !isCleanHTTPSURL(discovery.TokenEndpoint) || !isCleanHTTPSURL(discovery.JWKSURI) {
		return oidcDiscovery{}, ErrOIDCValidationFailed
	}
	return discovery, nil
}

func (s *Service) validateIDToken(ctx context.Context, raw string, discovery oidcDiscovery, nonce string) (oidcClaims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	var header oidcJWTHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	if header.Algorithm != "RS256" || header.KeyID == "" {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	key, err := s.fetchRS256Key(ctx, discovery.JWKSURI, header.KeyID)
	if err != nil {
		return oidcClaims{}, err
	}
	signed := []byte(parts[0] + "." + parts[1])
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	digest := sha256.Sum256(signed)
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	var claims oidcClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	now := time.Now().UTC().Unix()
	if claims.Issuer != discovery.Issuer || claims.Subject == "" || claims.Nonce != nonce || claims.Expiry <= now {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	if claims.NotBefore != 0 && claims.NotBefore > now+60 {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	if claims.IssuedAt != 0 && claims.IssuedAt > now+60 {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	if !claimsHasAudience(claims.Audience, s.cfg.OIDC.ClientID) {
		return oidcClaims{}, ErrOIDCValidationFailed
	}
	return claims, nil
}

func (s *Service) fetchRS256Key(ctx context.Context, jwksURI, keyID string) (*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, ErrOIDCValidationFailed
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil, ErrOIDCValidationFailed
	}
	var jwks oidcJWKS
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&jwks); err != nil {
		return nil, ErrOIDCValidationFailed
	}
	for _, key := range jwks.Keys {
		if key.KeyID != keyID || key.KeyType != "RSA" || (key.Use != "" && key.Use != "sig") || (key.Algorithm != "" && key.Algorithm != "RS256") {
			continue
		}
		return rsaPublicKeyFromJWK(key)
	}
	return nil, ErrOIDCValidationFailed
}

func rsaPublicKeyFromJWK(key oidcJWK) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(key.Modulus)
	if err != nil || len(nBytes) == 0 {
		return nil, ErrOIDCValidationFailed
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(key.Exponent)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
		return nil, ErrOIDCValidationFailed
	}
	var exponent int
	for _, b := range eBytes {
		exponent = exponent<<8 + int(b)
	}
	if exponent < 3 {
		return nil, ErrOIDCValidationFailed
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: exponent}, nil
}

func claimsHasAudience(raw json.RawMessage, clientID string) bool {
	var audience string
	if err := json.Unmarshal(raw, &audience); err == nil {
		return audience == clientID
	}
	var audiences []string
	if err := json.Unmarshal(raw, &audiences); err != nil {
		return false
	}
	for _, value := range audiences {
		if value == clientID {
			return true
		}
	}
	return false
}

func isHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

func isCleanHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

func (s *Service) auditUserEvent(ctx context.Context, userID, action, targetType string, targetID *string, auditCtx AuditContext, result audit.Result, metadata map[string]any) error {
	_, err := s.auditRepo.Append(ctx, audit.AppendEventParams{
		IdentityType:  audit.IdentityTypeUser,
		IdentityID:    &userID,
		Action:        action,
		TargetType:    targetType,
		TargetID:      targetID,
		Result:        result,
		CorrelationID: optionalString(auditCtx.CorrelationID),
		SourceIP:      optionalString(auditCtx.SourceIP),
		Metadata:      metadataJSON(metadata),
	})
	return err
}

// auditSystemFailure writes the event also when the client has closed the
// request, so that each checked password leaves an event.
func (s *Service) auditSystemFailure(ctx context.Context, action, targetType string, targetID *string, auditCtx AuditContext, metadata map[string]any) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureEventTimeout)
	defer cancel()
	return s.auditSystemEvent(ctx, action, targetType, targetID, auditCtx, audit.ResultFailure, metadata)
}

func (s *Service) auditSystemEvent(ctx context.Context, action, targetType string, targetID *string, auditCtx AuditContext, result audit.Result, metadata map[string]any) error {
	_, err := s.auditRepo.Append(ctx, audit.AppendEventParams{
		IdentityType:  audit.IdentityTypeSystem,
		Action:        action,
		TargetType:    targetType,
		TargetID:      targetID,
		Result:        result,
		CorrelationID: optionalString(auditCtx.CorrelationID),
		SourceIP:      optionalString(auditCtx.SourceIP),
		Metadata:      metadataJSON(metadata),
	})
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

func validatePresentedUserAccessToken(token string) error {
	switch {
	case strings.HasPrefix(token, UserAccessTokenPrefix):
		if len(token) != len(UserAccessTokenPrefix)+43 {
			return ErrInvalidToken
		}
		return nil
	case strings.HasPrefix(token, "cth_app_v1_"):
		return ErrUserTokenRequired
	default:
		return ErrInvalidToken
	}
}

func validatePresentedPasswordResetToken(token string) error {
	if !strings.HasPrefix(token, PasswordResetPrefix) || len(token) != len(PasswordResetPrefix)+43 {
		return ErrInvalidPasswordReset
	}
	return nil
}

func validatePresentedPassword2FASetupToken(token string) error {
	if !strings.HasPrefix(token, Password2FASetupPrefix) || len(token) != len(Password2FASetupPrefix)+43 {
		return ErrInvalidToken
	}
	return nil
}

func randomPrefixedToken(prefix string) (string, error) {
	secret, err := randomBase64URL(tokenSecretBytes)
	if err != nil {
		return "", err
	}
	return prefix + secret, nil
}

func randomPrefixedBytes(prefix string, n int) (string, error) {
	secret, err := randomBase64URL(n)
	if err != nil {
		return "", err
	}
	return prefix + secret, nil
}

func randomBase64URL(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func minTime(a, b time.Time) time.Time {
	if a.After(b) {
		return b
	}
	return a
}

func totpAAD(userID string) string {
	return "user:" + userID + ":totp_secret"
}

func oidcVerifierAAD(stateID string) string {
	return "oidc_login_state:" + stateID + ":code_verifier"
}

func appendHandoffID(rawURL, handoffID string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("handoff_id", handoffID)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// dummyPasswordHash is made without an Argon2id run, so that the first login
// with an unknown email does not take longer than the others.
var dummyPasswordHash = sync.OnceValues(security.UnmatchablePasswordHash)

func verifyDummyPassword(password string) error {
	hash, err := dummyPasswordHash()
	if err != nil {
		return err
	}
	_, _, err = security.VerifyPassword(password, hash)
	return err
}

func newTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}
