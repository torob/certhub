package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/auth"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/storage"
	userdomain "github.com/torob/certhub/internal/users"
)

func TestIdentityTokenClassRouting(t *testing.T) {
	handler := New(testConfig(t, ""), WithIdentityServices(testAuthService(t, fakeUser()), nil)).Handler()

	req := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer cth_urt_v1_"+strings.Repeat("A", 43))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assertErrorCode(t, rec, http.StatusUnauthorized, "invalid_token")

	req = httptest.NewRequest(http.MethodPost, "/v1/auth/refresh", strings.NewReader(`{"refresh_token":"cth_urt_v1_`+strings.Repeat("B", 43)+`"}`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assertErrorCode(t, rec, http.StatusBadRequest, "invalid_request")
}

func TestUserEndpointRejectsApplicationTokenByPrefix(t *testing.T) {
	authSvc := testAuthService(t, fakeUser())
	userSvc := userdomain.NewService(userdomain.ServiceConfig{
		Repository:      &identityFakeUserRepo{user: fakeUser()},
		AuditRepository: identityFakeAudit{},
		KeySet:          testKeySet(t),
		Config:          testConfig(t, "").Auth,
	})
	handler := New(testConfig(t, ""), WithIdentityServices(authSvc, userSvc)).Handler()

	req := httptest.NewRequest(http.MethodGet, "/v1/users", nil)
	req.Header.Set("Authorization", "Bearer cth_app_v1_"+strings.Repeat("A", 43))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assertErrorCode(t, rec, http.StatusForbidden, "user_token_required")
}

func TestAuthMeWithUserAccessToken(t *testing.T) {
	user := fakeUser()
	user.PasswordHash = ptrString("hashed-password")
	user.Password2FAEnabled = true
	token := auth.UserAccessTokenPrefix + strings.Repeat("A", 43)
	repo := &identityFakeAuthRepo{session: auth.Session{
		ID:               "22345678-1234-4234-9234-123456789abc",
		UserID:           user.ID,
		AuthMethod:       auth.AuthMethodPassword,
		AccessTokenHash:  testKeySet(t).HashToken(token),
		Status:           auth.SessionStatusActive,
		AccessExpiresAt:  time.Now().Add(time.Minute),
		SessionExpiresAt: time.Now().Add(time.Hour),
	}}
	authSvc := auth.NewService(auth.ServiceConfig{
		AuthRepository:  repo,
		UserRepository:  &identityFakeUserRepo{user: user},
		AuditRepository: identityFakeAudit{},
		KeySet:          testKeySet(t),
		Config:          testConfig(t, "").Auth,
	})
	handler := New(testConfig(t, ""), WithIdentityServices(authSvc, nil)).Handler()

	req := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if repo.markedSessionID != repo.session.ID {
		t.Fatalf("session last-used was not marked: %q", repo.markedSessionID)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["identity_type"] != "user" || strings.Contains(rec.Body.String(), "password_hash") || strings.Contains(rec.Body.String(), token) {
		t.Fatalf("body = %s", rec.Body.String())
	}
	identity, ok := body["identity"].(map[string]any)
	if !ok {
		t.Fatalf("identity missing from body: %#v", body)
	}
	if identity["password_login_enabled"] != true || identity["password_2fa_enabled"] != true || identity["password_2fa_disable_allowed"] != false {
		t.Fatalf("unexpected password capability flags: %#v", identity)
	}
}

func TestAuthMePassword2FADisableAllowedReflectsPolicy(t *testing.T) {
	user := fakeUser()
	user.PasswordHash = ptrString("hashed-password")
	user.Password2FAEnabled = true
	token := auth.UserAccessTokenPrefix + strings.Repeat("A", 43)
	cfg := testConfig(t, `
auth:
  password:
    2fa_required: false
`)
	authSvc := auth.NewService(auth.ServiceConfig{
		AuthRepository: &identityFakeAuthRepo{session: auth.Session{
			ID:               "22345678-1234-4234-9234-123456789abc",
			UserID:           user.ID,
			AuthMethod:       auth.AuthMethodPassword,
			AccessTokenHash:  testKeySet(t).HashToken(token),
			Status:           auth.SessionStatusActive,
			AccessExpiresAt:  time.Now().Add(time.Minute),
			SessionExpiresAt: time.Now().Add(time.Hour),
		}},
		UserRepository:  &identityFakeUserRepo{user: user},
		AuditRepository: identityFakeAudit{},
		KeySet:          testKeySet(t),
		Config:          cfg.Auth,
	})
	handler := New(cfg, WithIdentityServices(authSvc, nil)).Handler()

	req := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Identity struct {
			Password2FADisableAllowed bool `json:"password_2fa_disable_allowed"`
		} `json:"identity"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.Identity.Password2FADisableAllowed {
		t.Fatalf("password_2fa_disable_allowed was false: %s", rec.Body.String())
	}
}

func TestUserResponsesExposeOnlyOIDCLinkedStatus(t *testing.T) {
	user := fakeUser()
	user.OIDCIssuer = ptrString("https://issuer.example.com")
	user.OIDCSubject = ptrString("subject-canary")
	token := auth.UserAccessTokenPrefix + strings.Repeat("A", 43)
	authSvc := auth.NewService(auth.ServiceConfig{
		AuthRepository: &identityFakeAuthRepo{session: auth.Session{
			ID:               "22345678-1234-4234-9234-123456789abc",
			UserID:           user.ID,
			AuthMethod:       auth.AuthMethodPassword,
			AccessTokenHash:  testKeySet(t).HashToken(token),
			Status:           auth.SessionStatusActive,
			AccessExpiresAt:  time.Now().Add(time.Minute),
			SessionExpiresAt: time.Now().Add(time.Hour),
		}},
		UserRepository:  &identityFakeUserRepo{user: user},
		AuditRepository: identityFakeAudit{},
		KeySet:          testKeySet(t),
		Config:          testConfig(t, "").Auth,
	})
	handler := New(testConfig(t, ""), WithIdentityServices(authSvc, userdomain.NewService(userdomain.ServiceConfig{
		Repository:      &identityFakeUserRepo{user: user},
		AuditRepository: identityFakeAudit{},
		KeySet:          testKeySet(t),
		Config:          testConfig(t, "").Auth,
	}))).Handler()

	req := httptest.NewRequest(http.MethodGet, "/v1/users/"+user.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "oidc_issuer") || strings.Contains(rec.Body.String(), "oidc_subject") || strings.Contains(rec.Body.String(), "subject-canary") {
		t.Fatalf("body leaked raw OIDC link: %s", rec.Body.String())
	}
	var body struct {
		User struct {
			OIDCLinked bool `json:"oidc_linked"`
		} `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.User.OIDCLinked {
		t.Fatalf("oidc_linked was not true: %s", rec.Body.String())
	}
}

func TestPatchUserRejectsOIDCLinkFields(t *testing.T) {
	user := fakeUser()
	token := auth.UserAccessTokenPrefix + strings.Repeat("A", 43)
	authSvc := auth.NewService(auth.ServiceConfig{
		AuthRepository: &identityFakeAuthRepo{session: auth.Session{
			ID:               "22345678-1234-4234-9234-123456789abc",
			UserID:           user.ID,
			AuthMethod:       auth.AuthMethodPassword,
			AccessTokenHash:  testKeySet(t).HashToken(token),
			Status:           auth.SessionStatusActive,
			AccessExpiresAt:  time.Now().Add(time.Minute),
			SessionExpiresAt: time.Now().Add(time.Hour),
		}},
		UserRepository:  &identityFakeUserRepo{user: user},
		AuditRepository: identityFakeAudit{},
		KeySet:          testKeySet(t),
		Config:          testConfig(t, "").Auth,
	})
	handler := New(testConfig(t, ""), WithIdentityServices(authSvc, userdomain.NewService(userdomain.ServiceConfig{
		Repository:      &identityFakeUserRepo{user: user},
		AuditRepository: identityFakeAudit{},
		KeySet:          testKeySet(t),
		Config:          testConfig(t, "").Auth,
	}))).Handler()

	req := httptest.NewRequest(http.MethodPatch, "/v1/users/"+user.ID, strings.NewReader(`{"oidc_issuer":"https://issuer.example.com","oidc_subject":"subject"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assertErrorCode(t, rec, http.StatusBadRequest, "invalid_request")
}

func TestIdentityConflictErrorCarriesRetryAfter(t *testing.T) {
	rec := httptest.NewRecorder()
	writeIdentityError(rec, auth.ErrConflict)
	if rec.Code != http.StatusConflict || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("status=%d retry-after=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	var body map[string]map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["error"]["retry_after_seconds"] != float64(1) {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func ptrString(value string) *string {
	return &value
}

func assertErrorCode(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	var body map[string]map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["error"]["code"] != code {
		t.Fatalf("error code = %#v body = %s", body["error"]["code"], rec.Body.String())
	}
}

func testAuthService(t *testing.T, user userdomain.User) *auth.Service {
	t.Helper()
	return auth.NewService(auth.ServiceConfig{
		AuthRepository:  &identityFakeAuthRepo{},
		UserRepository:  &identityFakeUserRepo{user: user},
		AuditRepository: identityFakeAudit{},
		KeySet:          testKeySet(t),
		Config:          testConfig(t, "").Auth,
	})
}

func testKeySet(t *testing.T) *security.KeySet {
	t.Helper()
	keys, err := security.NewKeySet(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func fakeUser() userdomain.User {
	now := time.Now()
	return userdomain.User{
		ID:                    "12345678-1234-4234-9234-123456789abc",
		Email:                 "user@example.com",
		DisplayName:           "User Name",
		GlobalRole:            userdomain.GlobalRoleAdmin,
		Status:                userdomain.StatusActive,
		CreatedAt:             now,
		UpdatedAt:             now,
		ApplicationGrantCount: 0,
	}
}

type identityFakeAuthRepo struct {
	session         auth.Session
	markedSessionID string
}

func (f *identityFakeAuthRepo) CreateSession(context.Context, auth.CreateSessionParams) (auth.Session, error) {
	return auth.Session{}, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) GetSessionByAccessTokenHash(context.Context, string) (auth.Session, error) {
	if f.session.ID == "" {
		return auth.Session{}, storage.ErrNoRows
	}
	return f.session, nil
}

func (f *identityFakeAuthRepo) MarkSessionUsed(_ context.Context, id string) error {
	f.markedSessionID = id
	return nil
}

func (f *identityFakeAuthRepo) RevokeSession(context.Context, string, auth.SessionRevokedReason) (bool, error) {
	return false, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) RevokeUserSessions(context.Context, string, auth.SessionRevokedReason) (int64, error) {
	return 0, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) RotateAccessToken(context.Context, auth.RotateAccessTokenParams) (auth.Session, error) {
	return auth.Session{}, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) CreateOIDCState(context.Context, auth.CreateOIDCStateParams) (auth.OIDCLoginState, error) {
	return auth.OIDCLoginState{}, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) ConsumeOIDCState(context.Context, string) (auth.OIDCLoginState, error) {
	return auth.OIDCLoginState{}, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) CreateOIDCHandoff(context.Context, auth.CreateOIDCHandoffParams) (auth.OIDCLoginHandoff, error) {
	return auth.OIDCLoginHandoff{}, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) ConsumeOIDCHandoff(context.Context, string) (auth.OIDCLoginHandoff, error) {
	return auth.OIDCLoginHandoff{}, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) GetActiveOIDCHandoffByHash(context.Context, string) (auth.OIDCLoginHandoff, error) {
	return auth.OIDCLoginHandoff{}, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) CreatePasswordReset(context.Context, auth.CreatePasswordResetParams) (auth.PasswordResetToken, error) {
	return auth.PasswordResetToken{}, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) GetActivePasswordResetByHash(context.Context, string) (auth.PasswordResetToken, error) {
	return auth.PasswordResetToken{}, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) ConsumePasswordReset(context.Context, string) (auth.PasswordResetToken, error) {
	return auth.PasswordResetToken{}, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) CreatePassword2FASetup(context.Context, auth.CreatePassword2FASetupParams) (auth.Password2FALoginSetup, error) {
	return auth.Password2FALoginSetup{}, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) GetActivePassword2FASetupByHash(context.Context, string) (auth.Password2FALoginSetup, error) {
	return auth.Password2FALoginSetup{}, errors.New("not implemented")
}

func (f *identityFakeAuthRepo) ConsumePassword2FASetup(context.Context, string) (auth.Password2FALoginSetup, error) {
	return auth.Password2FALoginSetup{}, errors.New("not implemented")
}

type identityFakeUserRepo struct {
	user   userdomain.User
	invite userdomain.UserInvite
}

func (f *identityFakeUserRepo) Get(context.Context, string) (userdomain.User, error) {
	return f.user, nil
}

func (f *identityFakeUserRepo) GetForUpdate(context.Context, string) (userdomain.User, error) {
	return f.user, nil
}

func (f *identityFakeUserRepo) LookupByNormalizedEmail(context.Context, string) (userdomain.User, error) {
	return f.user, nil
}

func (f *identityFakeUserRepo) LookupActiveByNormalizedEmail(context.Context, string) (userdomain.User, error) {
	return f.user, nil
}

func (f *identityFakeUserRepo) LookupByOIDC(context.Context, string, string) (userdomain.User, error) {
	return f.user, nil
}

func (f *identityFakeUserRepo) Create(context.Context, userdomain.CreateUserParams) (userdomain.User, error) {
	return f.user, nil
}

func (f *identityFakeUserRepo) List(context.Context, userdomain.ListUsersParams) ([]userdomain.User, error) {
	return []userdomain.User{f.user}, nil
}

func (f *identityFakeUserRepo) Count(context.Context, userdomain.ListUsersParams) (int64, error) {
	return 1, nil
}

func (f *identityFakeUserRepo) Update(context.Context, string, userdomain.UpdateUserParams) (userdomain.User, error) {
	return f.user, nil
}

func (f *identityFakeUserRepo) CreateInvite(_ context.Context, params userdomain.CreateUserInviteParams) (userdomain.UserInvite, error) {
	return userdomain.UserInvite{
		ID:              params.ID,
		Email:           params.Email,
		GlobalRole:      params.GlobalRole,
		TokenHash:       params.TokenHash,
		Status:          "active",
		CreatedByUserID: params.CreatedByUserID,
		ExpiresAt:       params.ExpiresAt,
	}, nil
}

func (f *identityFakeUserRepo) LookupActiveInviteByEmail(context.Context, string) (userdomain.UserInvite, error) {
	return userdomain.UserInvite{}, storage.ErrNoRows
}

func (f *identityFakeUserRepo) GetActiveInviteByTokenHash(context.Context, string) (userdomain.UserInvite, error) {
	if f.invite.ID == "" {
		return userdomain.UserInvite{}, storage.ErrNoRows
	}
	return f.invite, nil
}

func (f *identityFakeUserRepo) GetActiveInviteForUpdate(ctx context.Context, tokenHash string) (userdomain.UserInvite, error) {
	return f.GetActiveInviteByTokenHash(ctx, tokenHash)
}

func (f *identityFakeUserRepo) SetInvitePendingSignup(context.Context, userdomain.SetInvitePendingSignupParams) (userdomain.UserInvite, error) {
	return f.invite, nil
}

func (f *identityFakeUserRepo) ConsumeInvite(context.Context, string, string) (userdomain.UserInvite, error) {
	return f.invite, nil
}

func (f *identityFakeUserRepo) ExpireInvitesCreatedBy(context.Context, string) error {
	return nil
}

func (f *identityFakeUserRepo) SupersedePasswordResets(context.Context, string, bool) error {
	return nil
}

type identityFakeAudit struct{}

func (identityFakeAudit) Append(context.Context, audit.AppendEventParams) (audit.Event, error) {
	return audit.Event{}, nil
}
