package auth

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/config"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/migrations"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/users"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestLoginRecoveryWithPostgres(t *testing.T) {
	pool := securityTestPool(t)
	keys := passwordResetTestKeys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, resetKind := range []string{"password", "2fa"} {
		for _, withSession := range []bool{false, true} {
			t.Run(resetKind+map[bool]string{false: "/no session", true: "/existing session"}[withSession], func(t *testing.T) {
				tx, err := pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(context.Background())
				user := createSecurityTestUser(t, ctx, tx)
				svc := securityTestService(tx, keys)
				start, err := svc.PasswordLogin(ctx, PasswordLoginParams{Email: user.Email, Password: "correct horse battery staple"})
				if err != nil || start.Password2FAProvisioning == nil {
					t.Fatalf("start setup: %v", err)
				}
				handoffToken := OIDCHandoffPrefix + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
				_, err = svc.authRepo.CreateOIDCHandoff(ctx, CreateOIDCHandoffParams{HandoffHash: keys.HashToken(handoffToken), UserID: user.ID, ExpiresAt: time.Now().Add(time.Minute)})
				if err != nil {
					t.Fatal(err)
				}
				var tokens Tokens
				if withSession {
					tokens, _, err = svc.createSession(ctx, user.ID, AuthMethodOIDC, AuditContext{})
					if err != nil {
						t.Fatal(err)
					}
				}
				resetSecurityTestUser(t, ctx, svc, user, resetKind)
				code := GenerateTOTP(start.Password2FAProvisioning.Secret, time.Now().Unix()/totpPeriodSeconds, totpDigits)
				result, err := svc.ConfirmPassword2FALoginSetup(ctx, start.Password2FASetupToken, code, AuditContext{})
				if !errors.Is(err, ErrInvalidToken) || result.Tokens.AccessToken != "" {
					t.Fatalf("setup survived recovery: %v", err)
				}
				result, err = svc.ExchangeOIDCHandoff(ctx, handoffToken, AuditContext{})
				if !errors.Is(err, ErrInvalidCredentials) || result.Tokens.AccessToken != "" {
					t.Fatalf("OIDC handoff survived recovery: %v", err)
				}
				if withSession {
					if _, err := svc.ValidateUserAccessToken(ctx, tokens.AccessToken); !errors.Is(err, ErrInvalidToken) {
						t.Fatalf("session survived recovery: %v", err)
					}
				}
				var count int
				if err := tx.QueryRow(ctx, "select count(*) from user_sessions where user_id = $1 and status = 'active'", user.ID).Scan(&count); err != nil || count != 0 {
					t.Fatalf("active sessions after recovery: count=%d err=%v", count, err)
				}
			})
		}
	}
}

func TestConcurrentLoginRecoveryWithPostgres(t *testing.T) {
	pool := securityTestPool(t)
	keys := passwordResetTestKeys(t)
	for _, loginKind := range []string{"password", "2fa setup", "OIDC handoff"} {
		t.Run(loginKind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			user := createSecurityTestUser(t, ctx, pool)
			svc := securityTestService(pool, keys)
			svc.tx = pool
			start, err := svc.PasswordLogin(ctx, PasswordLoginParams{Email: user.Email, Password: "correct horse battery staple"})
			if err != nil {
				t.Fatal(err)
			}
			handoffToken, err := randomPrefixedToken(OIDCHandoffPrefix)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.authRepo.CreateOIDCHandoff(ctx, CreateOIDCHandoffParams{HandoffHash: keys.HashToken(handoffToken), UserID: user.ID, ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			inflight := securityTestService(tx, keys)
			reachedLock := make(chan struct{})
			resume := make(chan struct{})
			inflight.userRepo = &pausedSecurityUserRepo{Repository: users.NewRepository(tx), reached: reachedLock, resume: resume}
			result := make(chan error, 1)
			go func() {
				var err error
				switch loginKind {
				case "password":
					_, err = inflight.PasswordLogin(ctx, PasswordLoginParams{Email: user.Email, Password: "correct horse battery staple"})
				case "2fa setup":
					code := GenerateTOTP(start.Password2FAProvisioning.Secret, time.Now().Unix()/totpPeriodSeconds, totpDigits)
					_, err = inflight.ConfirmPassword2FALoginSetup(ctx, start.Password2FASetupToken, code, AuditContext{})
				case "OIDC handoff":
					_, err = inflight.ExchangeOIDCHandoff(ctx, handoffToken, AuditContext{})
				}
				result <- err
			}()
			select {
			case <-reachedLock:
			case <-ctx.Done():
				t.Fatal("login did not reach user lock")
			}
			resetSecurityTestUser(t, ctx, svc, user, "password")
			close(resume)
			select {
			case err := <-result:
				if !errors.Is(err, ErrInvalidToken) && !errors.Is(err, ErrInvalidCredentials) {
					t.Fatalf("login using pre-reset credentials was not rejected: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("login did not finish after recovery")
			}
		})
	}
}

type pausedSecurityUserRepo struct {
	users.Repository
	reached chan struct{}
	resume  chan struct{}
}

func (r *pausedSecurityUserRepo) GetForUpdate(ctx context.Context, id string) (users.User, error) {
	close(r.reached)
	select {
	case <-r.resume:
		return r.Repository.GetForUpdate(ctx, id)
	case <-ctx.Done():
		return users.User{}, ctx.Err()
	}
}

func securityTestPool(t *testing.T) *storage.Pool {
	t.Helper()
	databaseURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set")
	}
	db, err := migrations.OpenDB(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrations.NewRunner(migrations.DefaultDir).Up(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	pool, err := storage.Open(context.Background(), storage.Config{URL: databaseURL})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// singleConnectionPool returns a pool with one connection. A request that
// needs a second connection, or waits for something else while it holds the
// only one, blocks all other users of the pool.
func singleConnectionPool(t *testing.T) *storage.Pool {
	t.Helper()
	securityTestPool(t)
	databaseURL, err := url.Parse(os.Getenv("CERTHUB_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	query := databaseURL.Query()
	query.Set("pool_max_conns", "1")
	databaseURL.RawQuery = query.Encode()
	pool, err := storage.Open(context.Background(), storage.Config{URL: databaseURL.String()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func requireFreeConnection(t *testing.T, pool *storage.Pool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var one int
	if err := pool.QueryRow(ctx, "select 1").Scan(&one); err != nil {
		t.Errorf("the request holds the database connection: %v", err)
	}
}

func securityTestService(db storage.DBTX, keys *security.KeySet) *Service {
	return NewService(ServiceConfig{
		AuthRepository: NewRepository(db), UserRepository: users.NewRepository(db), AuditRepository: audit.NewRepository(db), KeySet: keys,
		Config: config.AuthConfig{
			Password: config.PasswordConfig{Enabled: true, TwoFARequired: true},
			OIDC:     config.OIDCConfig{Enabled: true}, UserAccessTokenTTLSeconds: 300, UserSessionTTLSeconds: 3600,
		},
	})
}

func createSecurityTestUser(t *testing.T, ctx context.Context, db storage.DBTX) users.User {
	t.Helper()
	id, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := security.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	user, err := users.NewRepository(db).Create(ctx, users.CreateUserParams{ID: id, Email: id + "@example.com", DisplayName: "Security test", GlobalRole: users.GlobalRoleAdmin, Status: users.StatusActive, PasswordHash: &hash})
	if err != nil {
		t.Fatal(err)
	}
	return user
}

func resetSecurityTestUser(t *testing.T, ctx context.Context, svc *Service, user users.User, kind string) {
	t.Helper()
	if kind == "2fa" {
		if _, err := svc.AdminResetPassword2FA(ctx, AuthenticatedUser{User: user}, user.ID, AuditContext{}); err != nil {
			t.Fatal(err)
		}
		return
	}
	reset, err := svc.AdminCreatePasswordResetLink(ctx, AuthenticatedUser{User: user}, user.ID, nil, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.CompletePasswordReset(ctx, reset.ResetURL, "replacement horse battery staple", AuditContext{}); err != nil {
		t.Fatal(err)
	}
}

func TestArgon2idWaitHoldsNoConnectionWithPostgres(t *testing.T) {
	useFastArgon2(t)
	pool := singleConnectionPool(t)
	keys := passwordResetTestKeys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const password = "correct horse battery staple"
	user := createSecurityTestUser(t, ctx, pool)
	withTOTP := createSecurityTestUser(t, ctx, pool)
	secret, err := keys.EncryptTOTPSecret("JBSWY3DPEHPK3PXP", totpAAD(withTOTP.ID))
	if err != nil {
		t.Fatal(err)
	}
	withTOTP, err = users.NewRepository(pool).Update(ctx, withTOTP.ID, users.UpdateUserParams{TOTPSecretEncrypted: storage.SetString(secret), Password2FAEnabled: storage.SetBool(true)})
	if err != nil {
		t.Fatal(err)
	}
	svc := securityTestService(pool, keys)
	svc.tx = pool
	svc.cfg.Password.TwoFARequired = false
	WithLoginRateLimiter(NewLoginRateLimiter(LoginRateLimitConfig{MaxConcurrentVerifications: 1}))(svc)
	reset, err := svc.AdminCreatePasswordResetLink(ctx, AuthenticatedUser{User: user}, user.ID, nil, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		call func() error
		want error
	}{
		{name: "login", call: func() error {
			_, err := svc.PasswordLogin(ctx, PasswordLoginParams{Email: user.Email, Password: password})
			return err
		}},
		{name: "login with a wrong password", want: ErrInvalidCredentials, call: func() error {
			_, err := svc.PasswordLogin(ctx, PasswordLoginParams{Email: user.Email, Password: "wrong horse battery staple"})
			return err
		}},
		{name: "login with an unknown email", want: ErrInvalidCredentials, call: func() error {
			_, err := svc.PasswordLogin(ctx, PasswordLoginParams{Email: "nobody-" + user.Email, Password: password})
			return err
		}},
		{name: "disable 2FA", call: func() error {
			return svc.DisablePassword2FA(ctx, AuthenticatedUser{User: withTOTP}, password, "", AuditContext{})
		}},
		{name: "password reset", call: func() error {
			return svc.CompletePasswordReset(ctx, reset.ResetURL, "replacement horse battery staple", AuditContext{})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release, err := svc.loginLimiter.acquireVerification(ctx)
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() { result <- tc.call() }()
			waitForLimiter(t, func() bool { return svc.loginLimiter.verify.waiting.Load() == 1 })
			requireFreeConnection(t, pool)
			release()
			if err := <-result; !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// Each operation must be able to finish on a pool with one connection. A
// database call that bypasses the open transaction would wait for a second
// connection until the test times out.
func TestOperationsNeedOneConnectionWithPostgres(t *testing.T) {
	useFastArgon2(t)
	pool := singleConnectionPool(t)
	keys := passwordResetTestKeys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const password = "correct horse battery staple"
	admin, user := createSecurityTestUser(t, ctx, pool), createSecurityTestUser(t, ctx, pool)
	svc := securityTestService(pool, keys)
	svc.tx = pool
	expect := func(name string, got, want error) {
		t.Helper()
		if !errors.Is(got, want) {
			t.Fatalf("%s: err = %v, want %v", name, got, want)
		}
	}
	code := func(secret string) string {
		return GenerateTOTP(secret, time.Now().UTC().Unix()/totpPeriodSeconds, totpDigits)
	}
	login := func(password, code string) (LoginResult, error) {
		return svc.PasswordLogin(ctx, PasswordLoginParams{Email: user.Email, Password: password, TOTPCode: code})
	}

	start, err := login(password, "")
	expect("login that needs a setup", err, nil)
	secret := start.Password2FAProvisioning.Secret
	_, err = svc.ConfirmPassword2FALoginSetup(ctx, start.Password2FASetupToken, wrongTOTPCode(secret), AuditContext{})
	expect("setup with a wrong code", err, ErrInvalid2FACode)
	_, err = svc.ConfirmPassword2FALoginSetup(ctx, start.Password2FASetupToken, code(secret), AuditContext{})
	expect("setup", err, nil)
	_, err = login("wrong horse battery staple", "")
	expect("wrong password", err, ErrInvalidCredentials)
	_, err = login(password, "")
	expect("missing code", err, ErrPassword2FARequired)
	_, err = login(password, wrongTOTPCode(secret))
	expect("wrong code", err, ErrInvalid2FACode)
	loggedIn, err := login(password, code(secret))
	expect("login", err, nil)

	oldToken := loggedIn.Tokens.AccessToken
	refreshed, err := svc.Refresh(ctx, oldToken, AuditContext{})
	expect("refresh", err, nil)
	current, err := svc.ValidateUserAccessToken(ctx, refreshed.Tokens.AccessToken)
	expect("current token", err, nil)
	svc.cfg.Password.TwoFARequired = false
	expect("disable 2FA", svc.DisablePassword2FA(ctx, current, "", code(secret), AuditContext{}), nil)
	provisioning, err := svc.SetupPassword2FA(ctx, current, AuditContext{})
	expect("2FA setup", err, nil)
	expect("2FA confirm", svc.ConfirmPassword2FA(ctx, current, code(provisioning.Secret), AuditContext{}), nil)
	_, err = svc.Refresh(ctx, oldToken, AuditContext{})
	expect("refresh with a reused token", err, ErrInvalidToken)
	_, err = svc.Refresh(ctx, oldToken, AuditContext{})
	expect("refresh of an ended session", err, ErrInvalidToken)
	_, err = svc.Refresh(ctx, UserAccessTokenPrefix+keys.HashToken("unknown"), AuditContext{})
	expect("refresh with an unknown token", err, ErrInvalidToken)
	expect("logout with a reused token", svc.LogoutWithAccessToken(ctx, oldToken, AuditContext{}), ErrInvalidToken)

	handoffID := OIDCHandoffPrefix + keys.HashToken(user.ID)
	_, err = svc.authRepo.CreateOIDCHandoff(ctx, CreateOIDCHandoffParams{HandoffHash: keys.HashToken(handoffID), UserID: user.ID, ExpiresAt: time.Now().Add(time.Minute)})
	expect("create handoff", err, nil)
	loggedIn, err = svc.ExchangeOIDCHandoff(ctx, handoffID, AuditContext{})
	expect("handoff", err, nil)
	_, err = svc.ExchangeOIDCHandoff(ctx, handoffID, AuditContext{})
	expect("used handoff", err, ErrInvalidCredentials)
	expect("logout", svc.LogoutWithAccessToken(ctx, loggedIn.Tokens.AccessToken, AuditContext{}), nil)

	reset, err := svc.AdminCreatePasswordResetLink(ctx, AuthenticatedUser{User: admin}, user.ID, nil, AuditContext{})
	expect("reset link", err, nil)
	expect("password reset", svc.CompletePasswordReset(ctx, reset.ResetURL, "replacement horse battery staple", AuditContext{}), nil)
	expect("used reset link", svc.CompletePasswordReset(ctx, reset.ResetURL, "another horse battery staple", AuditContext{}), ErrInvalidPasswordReset)
	_, err = svc.AdminResetPassword2FA(ctx, AuthenticatedUser{User: admin}, user.ID, AuditContext{})
	expect("2FA reset", err, nil)
}

// Only a known email has a row that a login could wait for. Parallel logins
// would then show which emails have a User.
func TestPasswordCheckDoesNotWaitForTheUserRowWithPostgres(t *testing.T) {
	useFastArgon2(t)
	pool := securityTestPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	user := createSecurityTestUser(t, ctx, pool)
	svc := securityTestService(pool, passwordResetTestKeys(t))
	svc.tx = pool
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := users.NewRepository(tx).GetForUpdate(ctx, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PasswordLogin(ctx, PasswordLoginParams{Email: user.Email, Password: "wrong horse battery staple"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("login while the User row is locked: err = %v", err)
	}
}

func TestParallelLoginsReplaceWeakHashWithPostgres(t *testing.T) {
	pool := securityTestPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	current := security.CurrentPasswordParams
	security.CurrentPasswordParams.Iterations--
	user := createSecurityTestUser(t, ctx, pool)
	security.CurrentPasswordParams = current
	svc := securityTestService(pool, passwordResetTestKeys(t))
	svc.tx = pool
	svc.cfg.Password.TwoFARequired = false
	const parallel = 4
	results := make(chan error, parallel)
	for range parallel {
		go func() {
			_, err := svc.PasswordLogin(ctx, PasswordLoginParams{Email: user.Email, Password: "correct horse battery staple"})
			results <- err
		}()
	}
	for range parallel {
		if err := <-results; err != nil {
			t.Errorf("parallel login: %v", err)
		}
	}
	updated, err := users.NewRepository(pool).Get(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if match, needsRehash, err := security.VerifyPassword("correct horse battery staple", *updated.PasswordHash); err != nil || !match || needsRehash {
		t.Fatalf("stored hash match=%v weak=%v err=%v", match, needsRehash, err)
	}
}

func TestPasswordResetLinkNeedsActiveCreatorAndTargetWithPostgres(t *testing.T) {
	useFastArgon2(t)
	pool := securityTestPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	svc := securityTestService(pool, passwordResetTestKeys(t))
	svc.tx = pool
	userRepo := users.NewRepository(pool)
	demote := users.UpdateUserParams{GlobalRole: storage.SetString(string(users.GlobalRoleUser))}
	disable := users.UpdateUserParams{Status: storage.SetString(string(users.StatusDisabled))}
	for _, tc := range []struct {
		name          string
		changeCreator bool
		change        users.UpdateUserParams
	}{
		{name: "creator demoted", changeCreator: true, change: demote},
		{name: "creator disabled", changeCreator: true, change: disable},
		{name: "target disabled", change: disable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			creator, target := createSecurityTestUser(t, ctx, pool), createSecurityTestUser(t, ctx, pool)
			changed := target.ID
			if tc.changeCreator {
				changed = creator.ID
			}
			reset, err := svc.AdminCreatePasswordResetLink(ctx, AuthenticatedUser{User: creator}, target.ID, nil, AuditContext{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.PreviewPasswordReset(ctx, reset.ResetURL); err != nil {
				t.Fatalf("preview before the change: %v", err)
			}
			requireUnchanged := func(err error) {
				t.Helper()
				if !errors.Is(err, ErrInvalidPasswordReset) {
					t.Fatalf("completion: err = %v", err)
				}
				after, err := userRepo.Get(ctx, target.ID)
				if err != nil {
					t.Fatal(err)
				}
				if *after.PasswordHash != *target.PasswordHash {
					t.Fatal("the link replaced the password")
				}
			}

			// The change commits after the completion checked the link.
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := users.NewRepository(tx).Update(ctx, changed, tc.change); err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				result <- svc.CompletePasswordReset(ctx, reset.ResetURL, "replacement horse battery staple", AuditContext{})
			}()
			waitForBlockedQuery(t, ctx, pool, tx)
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			requireUnchanged(<-result)

			if _, err := svc.PreviewPasswordReset(ctx, reset.ResetURL); !errors.Is(err, ErrInvalidPasswordReset) {
				t.Fatalf("preview after the change: err = %v", err)
			}
			requireUnchanged(svc.CompletePasswordReset(ctx, reset.ResetURL, "replacement horse battery staple", AuditContext{}))
		})
	}
}

// waitForBlockedQuery waits until another connection waits for a lock of tx.
func waitForBlockedQuery(t *testing.T, ctx context.Context, pool *storage.Pool, tx storage.Tx) {
	t.Helper()
	var pid int
	if err := tx.QueryRow(ctx, "select pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	for {
		var blocked bool
		if err := pool.QueryRow(ctx, "select exists (select 1 from pg_stat_activity where $1 = any(pg_blocking_pids(pid)))", pid).Scan(&blocked); err != nil {
			t.Fatalf("no query waits for the transaction: %v", err)
		}
		if blocked {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// cancelingUserRepo cancels the request after the read of a User that comes
// right before the Argon2id run of a login or a reset.
type cancelingUserRepo struct {
	users.Repository
	cancel context.CancelFunc
}

func (r cancelingUserRepo) Get(ctx context.Context, id string) (users.User, error) {
	user, err := r.Repository.Get(ctx, id)
	if id != "" && err == nil && user.GlobalRole == users.GlobalRoleUser {
		r.cancel()
	}
	return user, err
}

func (r cancelingUserRepo) LookupByNormalizedEmail(ctx context.Context, email string) (users.User, error) {
	defer r.cancel()
	return r.Repository.LookupByNormalizedEmail(ctx, email)
}

// A checked password must leave an event, also when the client closes the
// request while the check runs.
func TestCheckedPasswordLeavesEventAfterDisconnectWithPostgres(t *testing.T) {
	useFastArgon2(t)
	pool := securityTestPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	user := createSecurityTestUser(t, ctx, pool)
	svc := securityTestService(pool, passwordResetTestKeys(t))
	svc.tx = pool
	for _, tc := range []struct {
		name       string
		params     PasswordLoginParams
		wantErr    error
		wantTarget *string
		wantReason string
	}{
		{name: "wrong password", params: PasswordLoginParams{Email: user.Email, Password: "wrong horse battery staple"}, wantErr: ErrInvalidCredentials, wantTarget: &user.ID, wantReason: "invalid_credentials"},
		{name: "unknown email", params: PasswordLoginParams{Email: "nobody-" + user.Email, Password: "wrong horse battery staple"}, wantErr: ErrInvalidCredentials, wantReason: "invalid_credentials"},
		{name: "right password", params: PasswordLoginParams{Email: user.Email, Password: "correct horse battery staple"}, wantErr: context.Canceled, wantTarget: &user.ID, wantReason: "request_canceled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			correlationID, err := storage.NewUUID()
			if err != nil {
				t.Fatal(err)
			}
			tc.params.Audit = AuditContext{CorrelationID: correlationID}
			requestCtx, closeRequest := context.WithCancel(ctx)
			svc.userRepo = cancelingUserRepo{Repository: users.NewRepository(pool), cancel: closeRequest}
			if _, err := svc.PasswordLogin(requestCtx, tc.params); !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			assertLoginFailedAudit(t, ctx, pool, correlationID, tc.wantTarget, tc.wantReason)
		})
	}
}

func TestCanceledPasswordResetUsesUpTheLinkWithPostgres(t *testing.T) {
	useFastArgon2(t)
	pool := securityTestPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, target := createSecurityTestUser(t, ctx, pool), createSecurityTestUser(t, ctx, pool)
	if _, err := users.NewRepository(pool).Update(ctx, target.ID, users.UpdateUserParams{GlobalRole: storage.SetString(string(users.GlobalRoleUser))}); err != nil {
		t.Fatal(err)
	}
	svc := securityTestService(pool, passwordResetTestKeys(t))
	svc.tx = pool
	reset, err := svc.AdminCreatePasswordResetLink(ctx, AuthenticatedUser{User: admin}, target.ID, nil, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	requestCtx, closeRequest := context.WithCancel(ctx)
	svc.userRepo = cancelingUserRepo{Repository: users.NewRepository(pool), cancel: closeRequest}
	if err := svc.CompletePasswordReset(requestCtx, reset.ResetURL, "replacement horse battery staple", AuditContext{}); err != nil {
		t.Fatalf("reset of a client that went away: %v", err)
	}
	if err := svc.CompletePasswordReset(ctx, reset.ResetURL, "another horse battery staple", AuditContext{}); !errors.Is(err, ErrInvalidPasswordReset) {
		t.Fatalf("the link still works: err = %v", err)
	}
}

// An account recovery also ends the invites and the reset links that the User
// created before it.
func TestAccountRecoveryEndsInvitesAndLinksWithPostgres(t *testing.T) {
	useFastArgon2(t)
	pool := securityTestPool(t)
	keys := passwordResetTestKeys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	svc := securityTestService(pool, keys)
	svc.tx = pool
	userRepo := users.NewRepository(pool)
	for _, kind := range []string{"password reset", "2FA reset"} {
		t.Run(kind, func(t *testing.T) {
			admin, user, other := createSecurityTestUser(t, ctx, pool), createSecurityTestUser(t, ctx, pool), createSecurityTestUser(t, ctx, pool)
			createLink := func(creator, target users.User) string {
				t.Helper()
				link, err := svc.AdminCreatePasswordResetLink(ctx, AuthenticatedUser{User: creator}, target.ID, nil, AuditContext{})
				if err != nil {
					t.Fatal(err)
				}
				return link.ResetURL
			}
			createInvite := func(creator users.User) string {
				t.Helper()
				hash := keys.HashToken("invite of " + creator.ID)
				if _, err := userRepo.CreateInvite(ctx, users.CreateUserInviteParams{Email: "invited-" + creator.Email, GlobalRole: users.GlobalRoleAdmin, TokenHash: hash, CreatedByUserID: creator.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
					t.Fatal(err)
				}
				return hash
			}
			userInvite, adminInvite := createInvite(user), createInvite(admin)
			userLink, recoveryLink := createLink(user, other), createLink(admin, user)

			if kind == "2FA reset" {
				// It completes also when the client or a proxy gives up.
				closed, closeRequest := context.WithCancel(ctx)
				closeRequest()
				if _, err := svc.AdminResetPassword2FA(closed, AuthenticatedUser{User: admin}, user.ID, AuditContext{}); err != nil {
					t.Fatal(err)
				}
				// The link of the other admin is a part of the recovery.
				if _, err := svc.PreviewPasswordReset(ctx, recoveryLink); err != nil {
					t.Errorf("reset link for the recovered User: %v", err)
				}
			} else if err := svc.CompletePasswordReset(ctx, recoveryLink, "replacement horse battery staple", AuditContext{}); err != nil {
				t.Fatal(err)
			}
			if _, err := userRepo.GetActiveInviteByTokenHash(ctx, userInvite); !errors.Is(err, storage.ErrNoRows) {
				t.Errorf("invite of the recovered User: err = %v", err)
			}
			if err := svc.CompletePasswordReset(ctx, userLink, "replacement horse battery staple", AuditContext{}); !errors.Is(err, ErrInvalidPasswordReset) {
				t.Errorf("reset link of the recovered User: err = %v", err)
			}
			if _, err := userRepo.GetActiveInviteByTokenHash(ctx, adminInvite); err != nil {
				t.Errorf("invite of another admin: %v", err)
			}
		})
	}
}

// countingDB counts the statements of a repository call.
type countingDB struct {
	storage.DBTX
	statements int
}

func (db *countingDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	db.statements++
	return db.DBTX.Exec(ctx, sql, args...)
}

func (db *countingDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	db.statements++
	return db.DBTX.Query(ctx, sql, args...)
}

// The time of an account recovery must not grow with one database round trip
// for each session, because a User can have many thousands.
func TestRevokeUserSessionsUsesFewStatementsWithPostgres(t *testing.T) {
	useFastArgon2(t)
	pool := securityTestPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	user := createSecurityTestUser(t, ctx, pool)
	svc := securityTestService(pool, passwordResetTestKeys(t))
	var sessions []string
	for range 20 {
		_, session, err := svc.createSession(ctx, user.ID, AuthMethodPassword, AuditContext{})
		if err != nil {
			t.Fatal(err)
		}
		sessions = append(sessions, session.ID)
	}
	// An expired session gives no access, so it needs no work.
	expired, open := sessions[0], sessions[1:]
	if _, err := pool.Exec(ctx, "update user_sessions set created_at = now() - interval '9 hours', access_expires_at = now() - interval '2 hours', session_expires_at = now() - interval '1 hour' where id = $1", expired); err != nil {
		t.Fatal(err)
	}
	db := &countingDB{DBTX: pool}
	revoked, err := NewRepository(db).RevokeUserSessions(ctx, user.ID, SessionRevokedPasswordReset)
	if err != nil {
		t.Fatal(err)
	}
	if revoked != int64(len(open)) || db.statements > 4 {
		t.Fatalf("revoked %d of %d sessions with %d statements", revoked, len(open), db.statements)
	}
	var active, activeTokens int
	if err := pool.QueryRow(ctx, `
select (select count(*) from user_sessions where id = any($1::uuid[]) and status = 'active'),
       (select count(*) from user_session_token_history where user_session_id = any($1::uuid[]) and status = 'active')`, open).Scan(&active, &activeTokens); err != nil {
		t.Fatal(err)
	}
	if active != 0 || activeTokens != 0 {
		t.Fatalf("active sessions = %d, active tokens = %d", active, activeTokens)
	}
}

func TestAdminActionsNeedACurrentAdminSessionWithPostgres(t *testing.T) {
	useFastArgon2(t)
	pool := securityTestPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	svc := securityTestService(pool, passwordResetTestKeys(t))
	svc.tx = pool
	target := createSecurityTestUser(t, ctx, pool)
	actions := map[string]func(AuthenticatedUser, string) error{
		"create reset link": func(current AuthenticatedUser, userID string) error {
			_, err := svc.AdminCreatePasswordResetLink(ctx, current, userID, nil, AuditContext{})
			return err
		},
		"reset 2FA": func(current AuthenticatedUser, userID string) error {
			_, err := svc.AdminResetPassword2FA(ctx, current, userID, AuditContext{})
			return err
		},
	}
	for name, action := range actions {
		t.Run(name, func(t *testing.T) {
			admin := createSecurityTestUser(t, ctx, pool)
			_, session, err := svc.createSession(ctx, admin.ID, AuthMethodPassword, AuditContext{})
			if err != nil {
				t.Fatal(err)
			}
			current := AuthenticatedUser{User: admin, Session: session}
			if err := action(current, target.ID); err != nil {
				t.Fatalf("active admin: %v", err)
			}
			for _, unknown := range []string{"11111111-1111-4111-8111-111111111111", "not-a-uuid"} {
				if err := action(current, unknown); !errors.Is(err, ErrNotFound) {
					t.Fatalf("target %s: err = %v", unknown, err)
				}
			}
			if _, err := svc.authRepo.RevokeSession(ctx, session.ID, SessionRevokedLogout); err != nil {
				t.Fatal(err)
			}
			if err := action(current, target.ID); !errors.Is(err, ErrForbidden) {
				t.Fatalf("ended session: err = %v", err)
			}
			current.Session = Session{}
			if _, err := users.NewRepository(pool).Update(ctx, admin.ID, users.UpdateUserParams{GlobalRole: storage.SetString(string(users.GlobalRoleUser))}); err != nil {
				t.Fatal(err)
			}
			if err := action(current, target.ID); !errors.Is(err, ErrForbidden) {
				t.Fatalf("demoted admin: err = %v", err)
			}
		})
	}
}

// The request of a client that was authenticated before an account recovery
// must not write a second factor, or remove one, after it.
func TestPassword2FAWritesUseTheCurrentUserWithPostgres(t *testing.T) {
	useFastArgon2(t)
	pool := securityTestPool(t)
	keys := passwordResetTestKeys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const totpSecret = "JBSWY3DPEHPK3PXP"
	const password = "correct horse battery staple"
	svc := securityTestService(pool, keys)
	svc.tx = pool
	svc.cfg.Password.TwoFARequired = false
	userRepo := users.NewRepository(pool)
	code := func() string {
		return GenerateTOTP(totpSecret, time.Now().UTC().Unix()/totpPeriodSeconds, totpDigits)
	}
	// setUp returns a request of a User with the given second factor.
	setUp := func(t *testing.T, pending, enabled bool) AuthenticatedUser {
		t.Helper()
		user := createSecurityTestUser(t, ctx, pool)
		secret, err := keys.EncryptTOTPSecret(totpSecret, totpAAD(user.ID))
		if err != nil {
			t.Fatal(err)
		}
		var update users.UpdateUserParams
		if pending {
			update.PendingTOTPSecretEncrypted = storage.SetString(secret)
		}
		if enabled {
			update.TOTPSecretEncrypted = storage.SetString(secret)
			update.Password2FAEnabled = storage.SetBool(true)
		}
		if pending || enabled {
			if user, err = userRepo.Update(ctx, user.ID, update); err != nil {
				t.Fatal(err)
			}
		}
		_, session, err := svc.createSession(ctx, user.ID, AuthMethodPassword, AuditContext{})
		if err != nil {
			t.Fatal(err)
		}
		return AuthenticatedUser{User: user, Session: session}
	}
	requests := []struct {
		name             string
		pending, enabled bool
		call             func(AuthenticatedUser) error
	}{
		{name: "setup", call: func(current AuthenticatedUser) error {
			_, err := svc.SetupPassword2FA(ctx, current, AuditContext{})
			return err
		}},
		{name: "confirm", pending: true, call: func(current AuthenticatedUser) error {
			return svc.ConfirmPassword2FA(ctx, current, code(), AuditContext{})
		}},
		{name: "disable with code", enabled: true, call: func(current AuthenticatedUser) error {
			return svc.DisablePassword2FA(ctx, current, "", code(), AuditContext{})
		}},
		{name: "disable with password", enabled: true, call: func(current AuthenticatedUser) error {
			return svc.DisablePassword2FA(ctx, current, password, "", AuditContext{})
		}},
	}
	for _, request := range requests {
		t.Run(request.name, func(t *testing.T) {
			if err := request.call(setUp(t, request.pending, request.enabled)); err != nil {
				t.Fatalf("current request: %v", err)
			}
			current := setUp(t, request.pending, request.enabled)
			resetSecurityTestUser(t, ctx, svc, current.User, "password")
			before, err := userRepo.Get(ctx, current.User.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := request.call(current); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("request from before the reset: err = %v", err)
			}
			after, err := userRepo.Get(ctx, current.User.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !after.UpdatedAt.Equal(before.UpdatedAt) {
				t.Fatalf("request from before the reset changed the User: %+v", after)
			}
		})
	}
	t.Run("second factor changed in the same session", func(t *testing.T) {
		current := setUp(t, true, false)
		if _, err := userRepo.Update(ctx, current.User.ID, users.UpdateUserParams{PendingTOTPSecretEncrypted: storage.ClearString()}); err != nil {
			t.Fatal(err)
		}
		if err := svc.ConfirmPassword2FA(ctx, current, code(), AuditContext{}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("confirm of a removed secret: err = %v", err)
		}
		current = setUp(t, false, true)
		hash, err := security.HashPassword("replacement horse battery staple")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := userRepo.Update(ctx, current.User.ID, users.UpdateUserParams{PasswordHash: storage.SetString(hash)}); err != nil {
			t.Fatal(err)
		}
		if err := svc.DisablePassword2FA(ctx, current, password, "", AuditContext{}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("disable with the old password: err = %v", err)
		}
	})
}

// A refresh that waits for the session row must not hold the token row, which
// a logout or an account recovery updates after the session row.
func TestRefreshAndRevocationLockInOneOrderWithPostgres(t *testing.T) {
	useFastArgon2(t)
	pool := securityTestPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	svc := securityTestService(pool, passwordResetTestKeys(t))
	svc.tx = pool
	revocations := map[string]func(Repository, Session) error{
		"logout": func(repo Repository, session Session) error {
			_, err := repo.RevokeSession(ctx, session.ID, SessionRevokedLogout)
			return err
		},
		"account recovery": func(repo Repository, session Session) error {
			_, err := repo.RevokeUserSessions(ctx, session.UserID, SessionRevokedPasswordReset)
			return err
		},
	}
	for name, revoke := range revocations {
		t.Run(name, func(t *testing.T) {
			user := createSecurityTestUser(t, ctx, pool)
			tokens, session, err := svc.createSession(ctx, user.ID, AuthMethodPassword, AuditContext{})
			if err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := tx.Exec(ctx, "select id from user_sessions where id = $1 for update", session.ID); err != nil {
				t.Fatal(err)
			}
			refreshed := make(chan error, 1)
			go func() {
				_, err := svc.Refresh(ctx, tokens.AccessToken, AuditContext{})
				refreshed <- err
			}()
			waitForBlockedQuery(t, ctx, pool, tx)
			var tokenID string
			if err := tx.QueryRow(ctx, "select id from user_session_token_history where user_session_id = $1 for update nowait", session.ID).Scan(&tokenID); err != nil {
				t.Fatalf("the refresh holds the token row while it waits for the session: %v", err)
			}
			if err := revoke(NewRepository(tx), session); err != nil {
				t.Fatalf("revocation during a refresh: %v", err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-refreshed; !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("refresh of the revoked session: err = %v", err)
			}
		})
	}
}

func TestLogoutWithRotatedTokenEndsTheSessionWithPostgres(t *testing.T) {
	useFastArgon2(t)
	pool := securityTestPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	svc := securityTestService(pool, passwordResetTestKeys(t))
	svc.tx = pool
	user := createSecurityTestUser(t, ctx, pool)
	rotated, session, err := svc.createSession(ctx, user.ID, AuthMethodPassword, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	refreshed, err := svc.Refresh(ctx, rotated.AccessToken, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	// A second browser tab can send the old token for a moment, so another
	// request must not end the session.
	if _, err := svc.ValidateUserAccessToken(ctx, rotated.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("rotated token: err = %v", err)
	}
	if _, err := svc.ValidateUserAccessToken(ctx, refreshed.Tokens.AccessToken); err != nil {
		t.Fatalf("a request with the rotated token ended the session: %v", err)
	}

	correlationID, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := svc.LogoutWithAccessToken(ctx, rotated.AccessToken, AuditContext{CorrelationID: correlationID}); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("logout with the rotated token: err = %v", err)
		}
	}
	if _, err := svc.ValidateUserAccessToken(ctx, refreshed.Tokens.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("the session survived the logout: err = %v", err)
	}
	var reason string
	if err := pool.QueryRow(ctx, "select revoked_reason from user_sessions where id = $1", session.ID).Scan(&reason); err != nil || reason != string(SessionRevokedTokenReuse) {
		t.Fatalf("revoked_reason = %q, %v", reason, err)
	}
	var events int
	if err := pool.QueryRow(ctx, `
select count(*) from audit_events
where correlation_id = $1 and action = 'user_session_revoked' and target_id = $2 and metadata->>'reason' = 'token_reuse'`, correlationID, session.ID).Scan(&events); err != nil || events != 1 {
		t.Fatalf("audit events = %d, %v", events, err)
	}

	// The current token of another session, and unknown tokens, work as before.
	current, _, err := svc.createSession(ctx, user.ID, AuthMethodPassword, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.LogoutWithAccessToken(ctx, current.AccessToken, AuditContext{}); err != nil {
		t.Fatalf("logout: %v", err)
	}
	unknown, err := randomPrefixedToken(UserAccessTokenPrefix)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{unknown, "not-a-token"} {
		if err := svc.LogoutWithAccessToken(ctx, token, AuditContext{}); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("logout with an unknown token: err = %v", err)
		}
	}
}

func TestRefreshUnknownTokenWithPostgresStorage(t *testing.T) {
	pool := securityTestPool(t)
	keys := passwordResetTestKeys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	svc := securityTestService(pool, keys)
	svc.tx = pool
	unknownToken, err := randomPrefixedToken(UserAccessTokenPrefix)
	if err != nil {
		t.Fatal(err)
	}
	correlationID, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.Refresh(ctx, unknownToken, AuditContext{CorrelationID: correlationID})
	if !errors.Is(err, ErrInvalidToken) || result.Tokens.AccessToken != "" {
		t.Fatalf("Refresh(unknown token) error = %v, want ErrInvalidToken", err)
	}
	var count int
	if err := pool.QueryRow(ctx, `
select count(*) from audit_events
where correlation_id = $1
  and action = 'user_session_refreshed'
  and result = 'failure'
  and metadata->>'reason' = 'invalid_token'`, correlationID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("refresh failure audit events = %d err=%v, want 1", count, err)
	}
}

// TestPasswordLoginFailureAuditPersistsWithPostgres uses the production
// construction (ServiceConfig.Storage set), so each login runs in its own
// write transaction. A rejected login must still leave a committed
// user_login_failed audit event.
func TestPasswordLoginFailureAuditPersistsWithPostgres(t *testing.T) {
	pool := securityTestPool(t)
	keys := passwordResetTestKeys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	newService := func(passwordEnabled bool, opts ...ServiceOption) *Service {
		return NewService(ServiceConfig{
			AuthRepository: NewRepository(pool), UserRepository: users.NewRepository(pool), AuditRepository: audit.NewRepository(pool), KeySet: keys, Storage: pool,
			Config: config.AuthConfig{
				Password:                  config.PasswordConfig{Enabled: passwordEnabled},
				UserAccessTokenTTLSeconds: 300, UserSessionTTLSeconds: 3600,
			},
		}, opts...)
	}
	active := createSecurityTestUser(t, ctx, pool)
	disabled := createSecurityTestUser(t, ctx, pool)
	if _, err := users.NewRepository(pool).Update(ctx, disabled.ID, users.UpdateUserParams{Status: storage.SetString(string(users.StatusDisabled))}); err != nil {
		t.Fatal(err)
	}
	withTOTP := createSecurityTestUser(t, ctx, pool)
	totpSecret, err := newTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	encryptedTOTP, err := keys.EncryptTOTPSecret(totpSecret, totpAAD(withTOTP.ID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := users.NewRepository(pool).Update(ctx, withTOTP.ID, users.UpdateUserParams{TOTPSecretEncrypted: storage.SetString(encryptedTOTP), Password2FAEnabled: storage.SetBool(true)}); err != nil {
		t.Fatal(err)
	}
	unknownID, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	wrongTOTP := "000000"
	if VerifyTOTP(totpSecret, wrongTOTP, time.Now().UTC()) {
		wrongTOTP = "111111"
	}
	const password = "correct horse battery staple"
	tests := []struct {
		name            string
		passwordEnabled bool
		params          PasswordLoginParams
		wantErr         error
		wantTarget      *string
		wantReason      string
	}{
		{name: "wrong password", passwordEnabled: true, params: PasswordLoginParams{Email: active.Email, Password: "wrong horse battery staple"}, wantErr: ErrInvalidCredentials, wantTarget: &active.ID, wantReason: "invalid_credentials"},
		{name: "unknown email", passwordEnabled: true, params: PasswordLoginParams{Email: unknownID + "@example.com", Password: password}, wantErr: ErrInvalidCredentials, wantReason: "invalid_credentials"},
		{name: "disabled user", passwordEnabled: true, params: PasswordLoginParams{Email: disabled.Email, Password: password}, wantErr: ErrInvalidCredentials, wantTarget: &disabled.ID, wantReason: "invalid_credentials"},
		{name: "invalid 2fa code", passwordEnabled: true, params: PasswordLoginParams{Email: withTOTP.Email, Password: password, TOTPCode: wrongTOTP}, wantErr: ErrInvalid2FACode, wantTarget: &withTOTP.ID, wantReason: "invalid_2fa_code"},
		{name: "missing 2fa code", passwordEnabled: true, params: PasswordLoginParams{Email: withTOTP.Email, Password: password}, wantErr: ErrPassword2FARequired, wantTarget: &withTOTP.ID, wantReason: "password_2fa_required"},
		{name: "password auth disabled", passwordEnabled: false, params: PasswordLoginParams{Email: active.Email, Password: password}, wantErr: ErrPasswordAuthDisabled, wantReason: "password_auth_disabled"},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			correlationID, err := storage.NewUUID()
			if err != nil {
				t.Fatal(err)
			}
			tc.params.Audit = AuditContext{CorrelationID: correlationID, SourceIP: "192.0.2." + string(rune('1'+i))}
			_, err = newService(tc.passwordEnabled).PasswordLogin(ctx, tc.params)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("login error = %v, want %v", err, tc.wantErr)
			}
			assertLoginFailedAudit(t, ctx, pool, correlationID, tc.wantTarget, tc.wantReason)
		})
	}
	t.Run("rate limited", func(t *testing.T) {
		svc := newService(true, WithLoginRateLimiter(NewLoginRateLimiter(LoginRateLimitConfig{EmailIPFailureLimit: 1, IPFailureLimit: 10, Window: time.Minute})))
		first, err := storage.NewUUID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.PasswordLogin(ctx, PasswordLoginParams{Email: active.Email, Password: "wrong horse battery staple", Audit: AuditContext{CorrelationID: first, SourceIP: "198.51.100.1"}}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("first login error = %v", err)
		}
		limited, err := storage.NewUUID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.PasswordLogin(ctx, PasswordLoginParams{Email: active.Email, Password: password, Audit: AuditContext{CorrelationID: limited, SourceIP: "198.51.100.1"}}); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("second login error = %v, want rate limited", err)
		}
		// The rate-limited event must not name the User: it must not reveal
		// whether the email exists.
		assertLoginFailedAudit(t, ctx, pool, limited, nil, "rate_limited")
	})
}

func assertLoginFailedAudit(t *testing.T, ctx context.Context, pool *storage.Pool, correlationID string, wantTarget *string, wantReason string) {
	t.Helper()
	rows, err := pool.Query(ctx, "select action, identity_type, result, target_id::text, metadata->>'method', metadata->>'reason' from audit_events where correlation_id = $1", correlationID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		count++
		var action, identityType, result, method, reason string
		var targetID *string
		if err := rows.Scan(&action, &identityType, &result, &targetID, &method, &reason); err != nil {
			t.Fatal(err)
		}
		if action != "user_login_failed" || identityType != string(audit.IdentityTypeSystem) || result != string(audit.ResultFailure) || method != string(AuthMethodPassword) || reason != wantReason {
			t.Fatalf("audit event = action %q identity %q result %q method %q reason %q, want user_login_failed/system/failure/password/%s", action, identityType, result, method, reason, wantReason)
		}
		if (targetID == nil) != (wantTarget == nil) || (targetID != nil && *targetID != *wantTarget) {
			t.Fatalf("audit target = %v, want %v", targetID, wantTarget)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("user_login_failed audit events for correlation %s = %d, want 1", correlationID, count)
	}
}
