package httpapi

import (
	"context"
	"encoding/json"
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

func TestLogoutWithRotatedTokenEndsTheSessionWithPostgres(t *testing.T) {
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
	authRepo := auth.NewRepository(pool)
	authSvc := auth.NewService(auth.ServiceConfig{
		AuthRepository:  authRepo,
		UserRepository:  userdomain.NewRepository(pool),
		AuditRepository: audit.NewRepository(pool),
		KeySet:          keys,
		Config:          cfg.Auth,
		Storage:         pool,
	})
	handler := New(cfg, WithIdentityServices(authSvc, nil)).Handler()
	request := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	id, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	user, err := userdomain.NewRepository(pool).Create(ctx, userdomain.CreateUserParams{ID: id, Email: id + "@example.com", DisplayName: "Logout"})
	if err != nil {
		t.Fatal(err)
	}
	oldToken := auth.UserAccessTokenPrefix + strings.ReplaceAll(id, "-", "") + "logout-test"
	if _, err := authRepo.CreateSession(ctx, auth.CreateSessionParams{
		UserID: user.ID, AuthMethod: auth.AuthMethodPassword, AccessTokenHash: keys.HashToken(oldToken),
		AccessExpiresAt: time.Now().Add(time.Minute), SessionExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	rec := request(http.MethodPost, "/v1/auth/refresh", "", `{"access_token":"`+oldToken+`"}`)
	var rotated struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rotated); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("refresh: status = %d err = %v", rec.Code, err)
	}

	// Other requests with the old token only fail.
	assertErrorCode(t, request(http.MethodGet, "/v1/auth/me", oldToken, ""), http.StatusUnauthorized, "invalid_token")
	if rec := request(http.MethodGet, "/v1/auth/me", rotated.AccessToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("current token: status = %d", rec.Code)
	}
	assertErrorCode(t, request(http.MethodPost, "/v1/auth/logout", oldToken, ""), http.StatusUnauthorized, "invalid_token")
	assertErrorCode(t, request(http.MethodGet, "/v1/auth/me", rotated.AccessToken, ""), http.StatusUnauthorized, "invalid_token")
}
