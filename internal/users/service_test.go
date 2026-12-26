package users

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/config"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/storage"
)

func TestCreateUserRequiresProvisioningWhenPassword2FARequired(t *testing.T) {
	service := NewService(ServiceConfig{
		Repository:      &serviceFakeStore{},
		AuditRepository: &serviceFakeAudit{},
		KeySet:          serviceTestKeySet(t),
		Config:          config.AuthConfig{Password: config.PasswordConfig{Enabled: true, TwoFARequired: true}, UserAccessTokenTTLSeconds: 300, UserSessionTTLSeconds: 3600},
	})
	password := "correct horse battery staple"
	_, err := service.CreateUser(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: GlobalRoleAdmin}, CreateUserServiceParams{
		Email:       "user@example.com",
		DisplayName: "User Name",
		Password:    &password,
	}, AuditContext{})
	if !errors.Is(err, ErrPassword2FARequired) {
		t.Fatalf("err = %v", err)
	}
}

func TestCreateUserRequiresPasswordUnlessOIDCEnabled(t *testing.T) {
	service := NewService(ServiceConfig{
		Repository:      &serviceFakeStore{},
		AuditRepository: &serviceFakeAudit{},
		KeySet:          serviceTestKeySet(t),
		Config:          config.AuthConfig{Password: config.PasswordConfig{Enabled: true, TwoFARequired: true}},
	})
	_, err := service.CreateUser(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: GlobalRoleAdmin}, CreateUserServiceParams{
		Email:       "user@example.com",
		DisplayName: "User Name",
	}, AuditContext{})
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("err = %v", err)
	}
}

func TestCreateUserAllowsPasswordlessUserWhenOIDCEnabled(t *testing.T) {
	store := &serviceFakeStore{}
	service := NewService(ServiceConfig{
		Repository:      store,
		AuditRepository: &serviceFakeAudit{},
		KeySet:          serviceTestKeySet(t),
		Config:          config.AuthConfig{OIDC: config.OIDCConfig{Enabled: true}},
	})
	result, err := service.CreateUser(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: GlobalRoleAdmin}, CreateUserServiceParams{
		Email:       "user@example.com",
		DisplayName: "User Name",
	}, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if result.User.Email != "user@example.com" || store.created.PasswordHash != nil || store.created.OIDCIssuer != nil || store.created.OIDCSubject != nil {
		t.Fatalf("passwordless OIDC-provisioned user = result %#v created %#v", result.User, store.created)
	}
}

func TestCreateUserInviteReturnsOneTimeLinkAndStoresHash(t *testing.T) {
	store := &serviceFakeStore{}
	service := NewService(ServiceConfig{
		Repository:      store,
		AuditRepository: &serviceFakeAudit{},
		KeySet:          serviceTestKeySet(t),
		Config:          config.AuthConfig{Password: config.PasswordConfig{Enabled: true}, UserInviteTTLSeconds: 3600},
	})
	result, err := service.CreateUserInvite(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: GlobalRoleAdmin}, CreateUserInviteServiceParams{
		Email:      "Invitee@Example.COM",
		GlobalRole: GlobalRoleAdmin,
		InviteURL:  func(token string) string { return "https://certhub.example/signup?invite=" + token },
	}, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if result.Invite.Email != "invitee@example.com" || result.Invite.GlobalRole != GlobalRoleAdmin {
		t.Fatalf("invite = %#v", result.Invite)
	}
	if !strings.Contains(result.InviteURL, "cth_inv_v1_") {
		t.Fatalf("invite url = %q", result.InviteURL)
	}
	if store.createdInvite.TokenHash == "" || strings.Contains(result.InviteURL, store.createdInvite.TokenHash) {
		t.Fatalf("token hash leaked or missing: url=%q hash=%q", result.InviteURL, store.createdInvite.TokenHash)
	}
}

func TestSignupUserInviteWithoutForced2FAConsumesInvite(t *testing.T) {
	token := "cth_inv_v1_" + strings.Repeat("A", 43)
	keys := serviceTestKeySet(t)
	store := &serviceFakeStore{invite: UserInvite{
		ID:              "22345678-1234-4234-9234-123456789abc",
		Email:           "invitee@example.com",
		GlobalRole:      GlobalRoleUser,
		Status:          "active",
		TokenHash:       keys.HashToken(token),
		CreatedByUserID: "12345678-1234-4234-9234-123456789abc",
	}}
	service := NewService(ServiceConfig{
		Repository:      store,
		AuditRepository: &serviceFakeAudit{},
		KeySet:          keys,
		Config:          config.AuthConfig{Password: config.PasswordConfig{Enabled: true, TwoFARequired: false}},
	})
	result, err := service.SignupUserInvite(context.Background(), token, SignupUserInviteParams{
		DisplayName: "Invitee User",
		Password:    "correct horse battery staple",
	}, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "completed" || result.User == nil {
		t.Fatalf("result = %#v", result)
	}
	if store.created.Email != "invitee@example.com" || store.created.PasswordHash == nil || *store.created.PasswordHash == "correct horse battery staple" {
		t.Fatalf("created = %#v", store.created)
	}
	if store.consumedTokenHash != keys.HashToken(token) {
		t.Fatalf("consumed token hash = %q", store.consumedTokenHash)
	}
}

func TestSignupUserInviteForced2FARequiresVerifiedCode(t *testing.T) {
	token := "cth_inv_v1_" + strings.Repeat("B", 43)
	keys := serviceTestKeySet(t)
	store := &serviceFakeStore{invite: UserInvite{
		ID:              "22345678-1234-4234-9234-123456789abc",
		Email:           "invitee@example.com",
		GlobalRole:      GlobalRoleUser,
		Status:          "active",
		TokenHash:       keys.HashToken(token),
		CreatedByUserID: "12345678-1234-4234-9234-123456789abc",
	}}
	service := NewService(ServiceConfig{
		Repository:      store,
		AuditRepository: &serviceFakeAudit{},
		KeySet:          keys,
		Config:          config.AuthConfig{Password: config.PasswordConfig{Enabled: true, TwoFARequired: true}},
	})
	start, err := service.SignupUserInvite(context.Background(), token, SignupUserInviteParams{
		DisplayName: "Invitee User",
		Password:    "correct horse battery staple",
	}, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if start.Status != "password_2fa_required" || start.Password2FA == nil || !strings.HasPrefix(start.Password2FA.ProvisioningURI, "otpauth://totp/") {
		t.Fatalf("start = %#v", start)
	}
	if _, err := service.ConfirmUserInvite2FA(context.Background(), token, "000000", AuditContext{}); !errors.Is(err, ErrInvalid2FACode) {
		t.Fatalf("wrong code err = %v", err)
	}
	code := generateUserTOTP(start.Password2FA.Secret, time.Now().UTC().Unix()/userTOTPPeriodSecond, userTOTPDigits)
	done, err := service.ConfirmUserInvite2FA(context.Background(), token, code, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != "completed" || store.created.TOTPSecretEncrypted == nil || !store.created.Password2FAEnabled {
		t.Fatalf("done = %#v created = %#v", done, store.created)
	}
}

func TestSignupUserInviteHashesOnePasswordAtATimePerInvite(t *testing.T) {
	const password = "correct horse battery staple"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	token := "cth_inv_v1_" + strings.Repeat("C", 43)
	keys := serviceTestKeySet(t)
	hasher := &serviceBlockingHasher{started: make(chan string, 3), release: make(chan struct{})}
	service := NewService(ServiceConfig{
		Repository: &serviceFakeStore{invite: UserInvite{
			ID:              "22345678-1234-4234-9234-123456789abc",
			Email:           "invitee@example.com",
			GlobalRole:      GlobalRoleUser,
			Status:          "active",
			TokenHash:       keys.HashToken(token),
			CreatedByUserID: "12345678-1234-4234-9234-123456789abc",
		}},
		AuditRepository: &serviceFakeAudit{},
		KeySet:          keys,
		Config:          config.AuthConfig{Password: config.PasswordConfig{Enabled: true, TwoFARequired: true}},
		PasswordHasher:  hasher,
	})
	signup := func() error {
		_, err := service.SignupUserInvite(ctx, token, SignupUserInviteParams{DisplayName: "Invitee User", Password: password}, AuditContext{})
		return err
	}
	first := make(chan error, 1)
	go func() { first <- signup() }()
	if got := <-hasher.started; got != password {
		t.Fatalf("configured hasher got %q", got)
	}
	if err := signup(); !errors.Is(err, ErrConflict) {
		t.Fatalf("parallel signup err = %v, want ErrConflict", err)
	}
	if len(hasher.started) != 0 {
		t.Fatal("parallel signup started a second hash")
	}
	close(hasher.release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	// The invitee can start again, for example after closing the QR code page.
	if err := signup(); err != nil {
		t.Fatalf("signup after the first one ended: %v", err)
	}
}

func TestUpdateUserEndsLostAccess(t *testing.T) {
	admin := User{ID: "32345678-1234-4234-9234-123456789abc", Email: "admin@example.com", GlobalRole: GlobalRoleAdmin, Status: StatusActive}
	userRole, disabled := GlobalRoleUser, StatusDisabled
	newName := "New Name"
	cases := []struct {
		name          string
		params        UpdateUserServiceParams
		wantLinksEnd  bool
		wantAccessEnd bool
	}{
		{name: "rename", params: UpdateUserServiceParams{DisplayName: &newName}},
		{name: "demote", params: UpdateUserServiceParams{GlobalRole: &userRole}, wantLinksEnd: true},
		{name: "disable", params: UpdateUserServiceParams{Status: &disabled}, wantLinksEnd: true, wantAccessEnd: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &serviceFakeStore{user: admin}
			sessions := &serviceFakeSessionRevoker{}
			service := NewService(ServiceConfig{
				Repository:        store,
				AuditRepository:   &serviceFakeAudit{},
				KeySet:            serviceTestKeySet(t),
				NewSessionRevoker: func(storage.DBTX) SessionRevoker { return sessions },
			})
			if _, err := service.UpdateUser(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: GlobalRoleAdmin}, admin.ID, tc.params, AuditContext{}); err != nil {
				t.Fatal(err)
			}
			wantUser := ""
			if tc.wantLinksEnd {
				wantUser = admin.ID
			}
			if store.expiredInvitesOf != wantUser || store.supersededResetsOf != wantUser || store.supersededOwnResets != tc.wantAccessEnd {
				t.Fatalf("store = %#v", store)
			}
			if (len(sessions.userIDs) == 1 && sessions.userIDs[0] == admin.ID) != tc.wantAccessEnd {
				t.Fatalf("sessions revoked for %v, want revoked = %v", sessions.userIDs, tc.wantAccessEnd)
			}
		})
	}
}

func TestUpdateUserRefusesToDisableWithoutSessionRevoker(t *testing.T) {
	disabled := StatusDisabled
	service := NewService(ServiceConfig{
		Repository:      &serviceFakeStore{user: User{ID: "32345678-1234-4234-9234-123456789abc", GlobalRole: GlobalRoleUser, Status: StatusActive}},
		AuditRepository: &serviceFakeAudit{},
		KeySet:          serviceTestKeySet(t),
	})
	_, err := service.UpdateUser(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: GlobalRoleAdmin}, "32345678-1234-4234-9234-123456789abc", UpdateUserServiceParams{Status: &disabled}, AuditContext{})
	if !errors.Is(err, ErrUserServiceUnavailable) {
		t.Fatalf("err = %v, want ErrUserServiceUnavailable", err)
	}
}

func TestLookupUserNonAdminRequiresApplicationManagerGrant(t *testing.T) {
	service := NewService(ServiceConfig{
		Repository:      &serviceFakeStore{},
		AuditRepository: &serviceFakeAudit{},
		KeySet:          serviceTestKeySet(t),
		Config:          config.AuthConfig{Password: config.PasswordConfig{Enabled: true, TwoFARequired: true}, UserAccessTokenTTLSeconds: 300, UserSessionTTLSeconds: 3600},
	})
	appID := "22345678-1234-4234-9234-123456789abc"
	_, err := service.LookupUser(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: GlobalRoleUser}, "user@example.com", &appID)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("err = %v", err)
	}
}

func TestLookupUserNonAdminManagerCanLookupActiveUserForApplication(t *testing.T) {
	user := User{
		ID:          "32345678-1234-4234-9234-123456789abc",
		Email:       "user@example.com",
		DisplayName: "User Name",
		Status:      StatusActive,
	}
	service := NewService(ServiceConfig{
		Repository:      &serviceFakeStore{lookupUser: user},
		AuditRepository: &serviceFakeAudit{},
		GrantReader:     serviceFakeGrantReader{canManage: true, role: "manager"},
		KeySet:          serviceTestKeySet(t),
		Config:          config.AuthConfig{Password: config.PasswordConfig{Enabled: true, TwoFARequired: true}, UserAccessTokenTTLSeconds: 300, UserSessionTTLSeconds: 3600},
	})
	appID := "22345678-1234-4234-9234-123456789abc"
	result, err := service.LookupUser(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: GlobalRoleUser}, "user@example.com", &appID)
	if err != nil {
		t.Fatal(err)
	}
	if result.User.ID != user.ID || !result.AlreadyGranted || result.GrantRole == nil || *result.GrantRole != "manager" {
		t.Fatalf("result = %#v", result)
	}
}

func TestBootstrapCreateAdminRejectsExistingActiveAdminUnlessAllowed(t *testing.T) {
	password := "correct horse battery staple"
	service := NewService(ServiceConfig{
		Repository:      &serviceFakeStore{count: 1},
		AuditRepository: &serviceFakeAudit{},
		KeySet:          serviceTestKeySet(t),
		Config:          config.AuthConfig{Password: config.PasswordConfig{Enabled: true, TwoFARequired: true}},
	})
	_, err := service.BootstrapCreateAdmin(context.Background(), BootstrapCreateAdminParams{
		Email:       "admin@example.com",
		DisplayName: "Admin User",
		Password:    &password,
	}, AuditContext{})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v", err)
	}
}

func TestBootstrapCreateAdminRequiresPasswordUnlessOIDCEnabled(t *testing.T) {
	service := NewService(ServiceConfig{
		Repository:      &serviceFakeStore{},
		AuditRepository: &serviceFakeAudit{},
		KeySet:          serviceTestKeySet(t),
		Config:          config.AuthConfig{Password: config.PasswordConfig{Enabled: true, TwoFARequired: true}},
	})
	_, err := service.BootstrapCreateAdmin(context.Background(), BootstrapCreateAdminParams{
		Email:       "admin@example.com",
		DisplayName: "Admin User",
	}, AuditContext{})
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("err = %v", err)
	}
}

func TestBootstrapCreateAdminAllowsPasswordlessAdminWhenOIDCEnabled(t *testing.T) {
	store := &serviceFakeStore{}
	service := NewService(ServiceConfig{
		Repository:      store,
		AuditRepository: &serviceFakeAudit{},
		KeySet:          serviceTestKeySet(t),
		Config:          config.AuthConfig{OIDC: config.OIDCConfig{Enabled: true}},
	})
	result, err := service.BootstrapCreateAdmin(context.Background(), BootstrapCreateAdminParams{
		Email:       "admin@example.com",
		DisplayName: "Admin User",
	}, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if result.User.GlobalRole != GlobalRoleAdmin || result.User.Status != StatusActive || store.created.PasswordHash != nil || store.created.OIDCIssuer != nil || store.created.OIDCSubject != nil {
		t.Fatalf("passwordless OIDC-provisioned admin = result %#v created %#v", result.User, store.created)
	}
}

func TestBootstrapCreateAdminCreatesSystemAuditAndTOTPProvisioning(t *testing.T) {
	password := "correct horse battery staple"
	store := &serviceFakeStore{}
	auditRepo := &serviceFakeAudit{}
	service := NewService(ServiceConfig{
		Repository:      store,
		AuditRepository: auditRepo,
		KeySet:          serviceTestKeySet(t),
		Config:          config.AuthConfig{Password: config.PasswordConfig{Enabled: true, TwoFARequired: true}},
	})
	result, err := service.BootstrapCreateAdmin(context.Background(), BootstrapCreateAdminParams{
		Email:       "Admin@Example.COM",
		DisplayName: "Admin User",
		Password:    &password,
	}, AuditContext{CorrelationID: "bootstrap-test", Command: "certhub-server bootstrap create-admin"})
	if err != nil {
		t.Fatal(err)
	}
	if result.User.GlobalRole != GlobalRoleAdmin || result.User.Status != StatusActive || result.User.Email != "admin@example.com" {
		t.Fatalf("user = %#v", result.User)
	}
	if result.Password2FA == nil || !strings.HasPrefix(result.Password2FA.ProvisioningURI, "otpauth://totp/") {
		t.Fatalf("provisioning = %#v", result.Password2FA)
	}
	if store.created.PasswordHash == nil || *store.created.PasswordHash == password {
		t.Fatalf("password was not hashed: %#v", store.created.PasswordHash)
	}
	if !store.created.Password2FAEnabled || store.created.TOTPSecretEncrypted == nil {
		t.Fatalf("2fa fields not stored: %#v", store.created)
	}
	if auditRepo.event.IdentityType != audit.IdentityTypeSystem || auditRepo.event.Action != "bootstrap_admin_created" || auditRepo.event.TargetID == nil || *auditRepo.event.TargetID != result.User.ID {
		t.Fatalf("audit event = %#v", auditRepo.event)
	}
	var metadata map[string]any
	if err := json.Unmarshal(auditRepo.event.Metadata, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata["command"] != "certhub-server bootstrap create-admin" {
		t.Fatalf("metadata = %#v", metadata)
	}
	if strings.Contains(string(auditRepo.event.Metadata), result.Password2FA.Secret) || strings.Contains(string(auditRepo.event.Metadata), password) {
		t.Fatalf("audit metadata leaked bootstrap secret: %s", auditRepo.event.Metadata)
	}
}

func TestBootstrapCreateAdminConfirmationRunsBeforeCreate(t *testing.T) {
	password := "correct horse battery staple"
	store := &serviceFakeStore{}
	service := NewService(ServiceConfig{
		Repository:      store,
		AuditRepository: &serviceFakeAudit{},
		KeySet:          serviceTestKeySet(t),
		Config:          config.AuthConfig{Password: config.PasswordConfig{Enabled: true, TwoFARequired: true}},
	})
	var sawProvisioning bool
	_, err := service.BootstrapCreateAdmin(context.Background(), BootstrapCreateAdminParams{
		Email:       "admin@example.com",
		DisplayName: "Admin User",
		Password:    &password,
		ConfirmPassword2FA: func(p TOTPProvisioning) (string, error) {
			sawProvisioning = strings.HasPrefix(p.ProvisioningURI, "otpauth://totp/")
			return "000000", nil
		},
	}, AuditContext{})
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("err = %v", err)
	}
	if !sawProvisioning {
		t.Fatalf("confirmation hook did not receive provisioning")
	}
	if store.created.Email != "" {
		t.Fatalf("user was created before successful TOTP confirmation: %#v", store.created)
	}
}

type serviceFakeStore struct {
	user                User
	lookupUser          User
	invite              UserInvite
	count               int64
	created             CreateUserParams
	createdInvite       CreateUserInviteParams
	pendingInvite       SetInvitePendingSignupParams
	consumedTokenHash   string
	expiredInvitesOf    string
	supersededResetsOf  string
	supersededOwnResets bool
}

func (s *serviceFakeStore) Create(_ context.Context, params CreateUserParams) (User, error) {
	s.created = params
	return User{
		ID:                  params.ID,
		Email:               strings.ToLower(params.Email),
		DisplayName:         params.DisplayName,
		PasswordHash:        params.PasswordHash,
		Password2FAEnabled:  params.Password2FAEnabled,
		TOTPSecretEncrypted: params.TOTPSecretEncrypted,
		OIDCIssuer:          params.OIDCIssuer,
		OIDCSubject:         params.OIDCSubject,
		GlobalRole:          params.GlobalRole,
		Status:              params.Status,
	}, nil
}

func (s *serviceFakeStore) List(context.Context, ListUsersParams) ([]User, error) {
	return nil, errors.New("not implemented")
}

func (s *serviceFakeStore) Count(context.Context, ListUsersParams) (int64, error) {
	return s.count, nil
}

func (s *serviceFakeStore) Get(context.Context, string) (User, error) {
	if s.user.ID != "" {
		return s.user, nil
	}
	return User{}, errors.New("not implemented")
}

func (s *serviceFakeStore) Update(_ context.Context, _ string, params UpdateUserParams) (User, error) {
	if params.GlobalRole.Set {
		s.user.GlobalRole = GlobalRole(*params.GlobalRole.Value)
	}
	if params.Status.Set {
		s.user.Status = Status(*params.Status.Value)
	}
	return s.user, nil
}

func (s *serviceFakeStore) ExpireInvitesCreatedBy(_ context.Context, userID string) error {
	s.expiredInvitesOf = userID
	return nil
}

func (s *serviceFakeStore) SupersedePasswordResets(_ context.Context, userID string, ownPassword bool) error {
	s.supersededResetsOf, s.supersededOwnResets = userID, ownPassword
	return nil
}

func (s *serviceFakeStore) LookupActiveByNormalizedEmail(context.Context, string) (User, error) {
	if s.lookupUser.ID != "" {
		return s.lookupUser, nil
	}
	return User{}, errors.New("not implemented")
}

func (s *serviceFakeStore) CreateInvite(_ context.Context, params CreateUserInviteParams) (UserInvite, error) {
	s.createdInvite = params
	return UserInvite{
		ID:              params.ID,
		Email:           strings.ToLower(params.Email),
		GlobalRole:      params.GlobalRole,
		TokenHash:       params.TokenHash,
		Status:          "active",
		CreatedByUserID: params.CreatedByUserID,
		ExpiresAt:       params.ExpiresAt,
	}, nil
}

func (s *serviceFakeStore) LookupActiveInviteByEmail(context.Context, string) (UserInvite, error) {
	return UserInvite{}, errors.New("not implemented")
}

func (s *serviceFakeStore) GetActiveInviteByTokenHash(context.Context, string) (UserInvite, error) {
	if s.invite.ID != "" {
		return s.invite, nil
	}
	return UserInvite{}, errors.New("not implemented")
}

func (s *serviceFakeStore) GetActiveInviteForUpdate(ctx context.Context, tokenHash string) (UserInvite, error) {
	return s.GetActiveInviteByTokenHash(ctx, tokenHash)
}

func (s *serviceFakeStore) SetInvitePendingSignup(_ context.Context, params SetInvitePendingSignupParams) (UserInvite, error) {
	s.pendingInvite = params
	s.invite.PendingUserID = &params.PendingUserID
	s.invite.PendingDisplayName = &params.PendingDisplayName
	s.invite.PendingPasswordHash = &params.PendingPasswordHash
	s.invite.PendingTOTPSecretEncrypted = &params.PendingTOTPSecretEncrypted
	return s.invite, nil
}

func (s *serviceFakeStore) ConsumeInvite(_ context.Context, tokenHash, createdUserID string) (UserInvite, error) {
	s.consumedTokenHash = tokenHash
	s.invite.Status = "consumed"
	s.invite.CreatedUserID = &createdUserID
	return s.invite, nil
}

type serviceFakeAudit struct {
	event audit.AppendEventParams
}

func (s *serviceFakeAudit) Append(_ context.Context, params audit.AppendEventParams) (audit.Event, error) {
	s.event = params
	return audit.Event{}, nil
}

// serviceBlockingHasher keeps a hash in progress until release is closed.
type serviceBlockingHasher struct {
	started chan string
	release chan struct{}
}

func (h *serviceBlockingHasher) HashPassword(ctx context.Context, password string) (string, error) {
	h.started <- password
	select {
	case <-h.release:
		return "hash", nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

type serviceFakeSessionRevoker struct {
	userIDs []string
}

func (f *serviceFakeSessionRevoker) RevokeDisabledUserSessions(_ context.Context, userID string) error {
	f.userIDs = append(f.userIDs, userID)
	return nil
}

type serviceFakeGrantReader struct {
	canManage bool
	role      string
}

func (f serviceFakeGrantReader) CanManageApplication(context.Context, string, string) error {
	if !f.canManage {
		return ErrForbidden
	}
	return nil
}

func (f serviceFakeGrantReader) LookupUserGrant(context.Context, string, string) (LookupGrant, error) {
	if f.role == "" {
		return LookupGrant{}, ErrNotFound
	}
	role := f.role
	return LookupGrant{AlreadyGranted: true, Role: &role}, nil
}

func serviceTestKeySet(t *testing.T) *security.KeySet {
	t.Helper()
	keys, err := security.NewKeySet(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return keys
}
