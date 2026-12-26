package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/auth"
	"github.com/torob/certhub/internal/migrations"
	"github.com/torob/certhub/internal/storage"
	userdomain "github.com/torob/certhub/internal/users"
)

// hookedBeginner runs a hook before each write transaction. The request is
// already authenticated at that time.
type hookedBeginner struct {
	storage.Beginner
	beforeBegin func() error
}

func (b hookedBeginner) Begin(ctx context.Context) (storage.Tx, error) {
	if err := b.beforeBegin(); err != nil {
		return nil, err
	}
	return b.Beginner.Begin(ctx)
}

func TestUserWritesRecheckSessionWithPostgres(t *testing.T) {
	databaseURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := migrations.OpenDB(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrations.NewRunner(migrations.DefaultDir).Up(ctx, db); err != nil {
		t.Fatal(err)
	}
	pool, err := storage.Open(ctx, storage.Config{URL: databaseURL})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	cfg := testConfig(t, "")
	keys := testKeySet(t)
	authRepo, userRepo, auditRepo := auth.NewRepository(pool), userdomain.NewRepository(pool), audit.NewRepository(pool)
	id, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := userRepo.Create(ctx, userdomain.CreateUserParams{ID: id, Email: id + "@example.com", DisplayName: "Test Admin", GlobalRole: userdomain.GlobalRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	authSvc := auth.NewService(auth.ServiceConfig{
		AuthRepository:  authRepo,
		UserRepository:  userRepo,
		AuditRepository: auditRepo,
		KeySet:          keys,
		Config:          cfg.Auth,
		Storage:         pool,
	})
	inviteEmail := "invite-" + admin.Email
	requests := []struct {
		name, method, path, body string
		wantStatus               int
	}{
		{name: "create invite", method: http.MethodPost, path: "/v1/users", body: `{"email":"` + inviteEmail + `","global_role":"admin"}`, wantStatus: http.StatusCreated},
		{name: "update user", method: http.MethodPatch, path: "/v1/users/" + admin.ID, body: `{"display_name":"New Name"}`, wantStatus: http.StatusOK},
	}
	for _, tc := range requests {
		t.Run(tc.name, func(t *testing.T) {
			send := func(beforeBegin func() error) *httptest.ResponseRecorder {
				secret := make([]byte, 32)
				if _, err := rand.Read(secret); err != nil {
					t.Fatal(err)
				}
				token := auth.UserAccessTokenPrefix + base64.RawURLEncoding.EncodeToString(secret)
				if _, err := authRepo.CreateSession(ctx, auth.CreateSessionParams{
					UserID:           admin.ID,
					AuthMethod:       auth.AuthMethodPassword,
					AccessTokenHash:  keys.HashToken(token),
					AccessExpiresAt:  time.Now().Add(time.Hour),
					SessionExpiresAt: time.Now().Add(2 * time.Hour),
				}); err != nil {
					t.Fatal(err)
				}
				usersSvc := userdomain.NewService(userdomain.ServiceConfig{
					Repository:      userRepo,
					AuditRepository: auditRepo,
					KeySet:          keys,
					Config:          cfg.Auth,
					Storage:         hookedBeginner{Beginner: pool, beforeBegin: beforeBegin},
				})
				req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				req.Header.Set("Authorization", "Bearer "+token)
				rec := httptest.NewRecorder()
				New(cfg, WithIdentityServices(authSvc, usersSvc)).Handler().ServeHTTP(rec, req)
				return rec
			}
			// A password reset revokes the session, but the User stays an active admin.
			rec := send(func() error {
				_, err := authRepo.RevokeUserSessions(ctx, admin.ID, auth.SessionRevokedPasswordReset)
				return err
			})
			assertErrorCode(t, rec, http.StatusForbidden, "application_access_denied")
			if rec := send(func() error { return nil }); rec.Code != tc.wantStatus {
				t.Fatalf("status with an active session = %d body = %s", rec.Code, rec.Body.String())
			}
		})
	}
}
