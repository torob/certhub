package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/users"
)

func TestAnonymousAuditLimiterBoundsRowsPerSourceAndReason(t *testing.T) {
	clock := newFakeLoginClock()
	limiter := newAnonymousAuditLimiter()
	limiter.now = clock.Now
	var reported int64
	rows := func(reason, sourceIP string, attempts int) int {
		rows := 0
		for range attempts {
			if suppressed, ok := limiter.admit(reason, sourceIP); ok {
				rows++
				reported += suppressed
			}
		}
		return rows
	}
	// The addresses of one IPv6 /64 are one source.
	if got := rows("invalid_token", "2001:db8:1:2::1", 50) + rows("invalid_token", "2001:db8:1:2::2", 50); got != anonymousAuditRowsPerSource {
		t.Fatalf("rows of one source = %d", got)
	}
	got := anonymousAuditRowsPerSource
	for i := range 100 {
		got += rows("invalid_token", fmt.Sprintf("203.0.113.%d", i), 1)
	}
	if got != anonymousAuditRowsPerReason {
		t.Fatalf("rows of all sources = %d", got)
	}
	// A flood of one kind must not hide another kind.
	if rows("invalid_handoff", "203.0.113.1", 1) != 1 {
		t.Fatal("another reason got no row")
	}

	clock.Advance(anonymousAuditWindow)
	if rows("invalid_token", "198.51.100.1", 2) != 2 {
		t.Fatal("no rows after the window")
	}
	if want := int64(200 - anonymousAuditRowsPerReason); reported != want {
		t.Fatalf("rows reported %d suppressed failures, want %d", reported, want)
	}
}

// brokenAuditRepo refuses events while err is set.
type brokenAuditRepo struct {
	*passwordFlowRepo
	err error
}

func (r *brokenAuditRepo) Append(ctx context.Context, params audit.AppendEventParams) (audit.Event, error) {
	if r.err != nil {
		return audit.Event{}, r.err
	}
	return r.passwordFlowRepo.Append(ctx, params)
}

func TestAnonymousFailureEventHasNumberOfSuppressedEvents(t *testing.T) {
	ctx := context.Background()
	clock := newFakeLoginClock()
	repo := &brokenAuditRepo{passwordFlowRepo: newPasswordFlowRepo()}
	svc := newPasswordFlowService(passwordResetTestKeys(t), repo.passwordFlowRepo, false)
	svc.auditRepo = repo
	svc.auditLimiter.now = clock.Now
	refresh := func() {
		t.Helper()
		if _, err := svc.Refresh(ctx, "not-a-token", AuditContext{SourceIP: "203.0.113.7"}); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("err = %v", err)
		}
	}
	for range 50 {
		refresh()
	}
	if len(repo.audits) != anonymousAuditRowsPerSource {
		t.Fatalf("events = %d", len(repo.audits))
	}
	clock.Advance(anonymousAuditWindow)
	// An event that could not be stored is not lost either.
	repo.err = errors.New("no database")
	refresh()
	repo.err = nil
	refresh()
	refresh()
	if len(repo.audits) != anonymousAuditRowsPerSource+2 {
		t.Fatalf("events after the window = %d", len(repo.audits))
	}
	for i, want := range []any{nil, nil, nil, float64(48), nil} {
		var metadata map[string]any
		if err := json.Unmarshal(repo.audits[i].Metadata, &metadata); err != nil {
			t.Fatal(err)
		}
		if metadata["reason"] != "invalid_token" || metadata["suppressed_events"] != want {
			t.Fatalf("event %d metadata = %v, want suppressed_events %v", i, metadata, want)
		}
	}
}

func TestAnonymousFailuresWriteBoundedAuditRowsWithPostgres(t *testing.T) {
	useFastArgon2(t)
	pool := securityTestPool(t)
	keys := passwordResetTestKeys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	user := createSecurityTestUser(t, ctx, pool)
	svc := securityTestService(pool, keys)
	svc.tx = pool
	correlationID, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	auditCtx := AuditContext{CorrelationID: correlationID, SourceIP: "203.0.113.7"}
	rows := func(action, reason string) int {
		t.Helper()
		var count int
		if err := pool.QueryRow(ctx, `select count(*) from audit_events where correlation_id = $1 and action = $2 and metadata->>'reason' = $3`, correlationID, action, reason).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}

	const requests = 10
	for range requests {
		unknownToken, err := randomPrefixedToken(UserAccessTokenPrefix)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Refresh(ctx, unknownToken, auditCtx); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("unknown token: err = %v", err)
		}
		if _, err := svc.ExchangeOIDCHandoff(ctx, OIDCHandoffPrefix+unknownToken, auditCtx); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("unknown handoff: err = %v", err)
		}
		if _, err := svc.CompleteOIDCCallback(ctx, "code", unknownToken, auditCtx); !errors.Is(err, ErrOIDCValidationFailed) {
			t.Fatalf("unknown state: err = %v", err)
		}
		// The first five logins fail with an Argon2id run each. They keep one
		// event each; only the refused ones after them are limited.
		if _, err := svc.PasswordLogin(ctx, PasswordLoginParams{Email: user.Email, Password: "wrong horse battery staple", Audit: auditCtx}); err == nil {
			t.Fatal("login with a wrong password succeeded")
		}
	}
	for reason, want := range map[string]int{
		"invalid_handoff": anonymousAuditRowsPerSource, "invalid_oidc_state": anonymousAuditRowsPerSource,
		"rate_limited": anonymousAuditRowsPerSource, "invalid_credentials": DefaultLoginEmailIPFailureLimit,
	} {
		if got := rows("user_login_failed", reason); got != want {
			t.Errorf("%s events = %d, want %d", reason, got, want)
		}
	}
	if got := rows("user_session_refreshed", "invalid_token"); got != anonymousAuditRowsPerSource {
		t.Errorf("refresh events = %d", got)
	}

	// The reuse that ends a session is one event for each session. It always
	// gets a row, and only the repetitions share the limit.
	for range anonymousAuditRowsPerSource + 1 {
		tokens, _, err := svc.createSession(ctx, user.ID, AuthMethodPassword, AuditContext{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Refresh(ctx, tokens.AccessToken, AuditContext{}); err != nil {
			t.Fatal(err)
		}
		for range requests {
			if _, err := svc.Refresh(ctx, tokens.AccessToken, auditCtx); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("reused token: err = %v", err)
			}
		}
	}
	if got := rows("user_session_refreshed", "token_reuse"); got != 2*anonymousAuditRowsPerSource+1 {
		t.Errorf("token reuse events = %d", got)
	}
}

func TestDisabledPasswordLoginWritesBoundedAuditRows(t *testing.T) {
	repo := newPasswordFlowRepo(users.User{ID: "12345678-1234-4234-9234-123456789abc", Email: "admin@example.com", Status: users.StatusActive})
	svc := newPasswordFlowService(passwordResetTestKeys(t), repo, false)
	svc.cfg.Password.Enabled = false
	for range 20 {
		if _, err := svc.PasswordLogin(context.Background(), PasswordLoginParams{Email: "admin@example.com", Password: "correct horse battery staple"}); !errors.Is(err, ErrPasswordAuthDisabled) {
			t.Fatalf("err = %v", err)
		}
	}
	if len(repo.audits) != anonymousAuditRowsPerSource {
		t.Fatalf("events = %d", len(repo.audits))
	}
}
