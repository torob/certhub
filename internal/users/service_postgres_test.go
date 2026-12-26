package users_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/auth"
	"github.com/torob/certhub/internal/config"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/migrations"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/users"
)

func TestUserWritesRecheckActorWithPostgres(t *testing.T) {
	ctx, db := openUsersTestDB(t)
	service := db.service(db.pool, false, nil)
	revocations := map[string]func(users.Actor) error{
		"demoted": func(actor users.Actor) error {
			_, err := db.users.Update(ctx, actor.ID, users.UpdateUserParams{GlobalRole: storage.SetString(string(users.GlobalRoleUser))})
			return err
		},
		"disabled": func(actor users.Actor) error {
			_, err := db.users.Update(ctx, actor.ID, users.UpdateUserParams{Status: storage.SetString(string(users.StatusDisabled))})
			return err
		},
		"session revoked": func(actor users.Actor) error {
			_, err := db.auth.RevokeUserSessions(ctx, actor.ID, auth.SessionRevokedPasswordReset)
			return err
		},
	}
	for name, revoke := range revocations {
		t.Run(name, func(t *testing.T) {
			// The actor is the snapshot of an authenticated request. It keeps the
			// admin role after the revocation.
			actor := db.createAdmin(t, ctx)
			other := db.createAdmin(t, ctx)
			password, admin, active, disabled := "correct horse battery staple", users.GlobalRoleAdmin, users.StatusActive, users.StatusDisabled
			writes := map[string]func(string) error{
				"create invite": func(email string) error {
					_, err := service.CreateUserInvite(ctx, actor, users.CreateUserInviteServiceParams{Email: email, GlobalRole: admin}, users.AuditContext{})
					return err
				},
				"create user": func(email string) error {
					_, err := service.CreateUser(ctx, actor, users.CreateUserServiceParams{Email: email, DisplayName: "New Admin", GlobalRole: admin, Password: &password}, users.AuditContext{})
					return err
				},
				"update self": func(string) error {
					_, err := service.UpdateUser(ctx, actor, actor.ID, users.UpdateUserServiceParams{GlobalRole: &admin, Status: &active}, users.AuditContext{})
					return err
				},
				"update other": func(string) error {
					_, err := service.UpdateUser(ctx, actor, other.ID, users.UpdateUserServiceParams{Status: &disabled}, users.AuditContext{})
					return err
				},
			}
			if err := writes["create invite"](newTestEmail(t)); err != nil {
				t.Fatalf("write of an active admin: %v", err)
			}
			if err := revoke(actor); err != nil {
				t.Fatal(err)
			}
			before := db.user(t, ctx, actor.ID)
			for write, run := range writes {
				email := newTestEmail(t)
				if err := run(email); !errors.Is(err, users.ErrForbidden) {
					t.Errorf("%s err = %v, want ErrForbidden", write, err)
				}
				if count := db.count(t, ctx, `select (select count(*) from users where email = $1) + (select count(*) from user_invites where email = $1)`, email); count != 0 {
					t.Errorf("%s created a User or an invite", write)
				}
			}
			if after := db.user(t, ctx, actor.ID); after.GlobalRole != before.GlobalRole || after.Status != before.Status {
				t.Errorf("actor changed from %s/%s to %s/%s", before.GlobalRole, before.Status, after.GlobalRole, after.Status)
			}
			if got := db.user(t, ctx, other.ID); got.Status != users.StatusActive {
				t.Errorf("other admin status = %s", got.Status)
			}
		})
	}

	t.Run("unknown target", func(t *testing.T) {
		actor := db.createAdmin(t, ctx)
		name := "New Name"
		for _, id := range []string{"00000000-0000-4000-8000-000000000001", "ffffffff-ffff-4fff-8fff-fffffffffff1", "not-a-uuid"} {
			if _, err := service.UpdateUser(ctx, actor, id, users.UpdateUserServiceParams{DisplayName: &name}, users.AuditContext{}); !errors.Is(err, users.ErrNotFound) {
				t.Errorf("update of %s err = %v, want ErrNotFound", id, err)
			}
		}
	})
}

func TestUpdateUserEndsLostAccessWithPostgres(t *testing.T) {
	ctx, db := openUsersTestDB(t)
	service := db.service(db.pool, true, nil)
	actor := db.createAdmin(t, ctx)
	target := db.createAdmin(t, ctx)
	other := db.createAdmin(t, ctx)

	inviteEmail := newTestEmail(t)
	token := db.createInvite(t, ctx, service, target, inviteEmail)
	if _, err := service.SignupUserInvite(ctx, token, users.SignupUserInviteParams{DisplayName: "Invitee", Password: "correct horse battery staple"}, users.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	otherToken := db.createInvite(t, ctx, service, other, newTestEmail(t))
	resetForOther := db.createPasswordReset(t, ctx, target, other)
	resetForTarget := db.createPasswordReset(t, ctx, actor, target)
	resetStatus := func(id string) string {
		var status string
		if err := db.pool.QueryRow(ctx, `select status from user_password_reset_tokens where id = $1`, id).Scan(&status); err != nil {
			t.Fatal(err)
		}
		return status
	}

	userRole, disabled, active := users.GlobalRoleUser, users.StatusDisabled, users.StatusActive
	if _, err := service.UpdateUser(ctx, actor, target.ID, users.UpdateUserServiceParams{GlobalRole: &userRole}, users.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	if count := db.count(t, ctx, `select count(*) from user_invites where email = $1 and status = 'expired' and pending_password_hash is null and pending_totp_secret_encrypted is null`, inviteEmail); count != 1 {
		t.Error("the invite of the demoted admin did not end, or it kept the pending credentials")
	}
	if got := resetStatus(resetForOther); got != "superseded" {
		t.Errorf("reset link that the demoted admin created = %s", got)
	}
	if got := resetStatus(resetForTarget); got != "active" {
		t.Errorf("reset link for the demoted admin = %s, want active", got)
	}
	if count := db.count(t, ctx, `select count(*) from user_sessions where user_id = $1 and status = 'active'`, target.ID); count != 1 {
		t.Errorf("active sessions after the demotion = %d, want 1", count)
	}
	// The ended invite does not block a new invite for the same email.
	db.createInvite(t, ctx, service, actor, inviteEmail)

	if _, err := service.UpdateUser(ctx, actor, target.ID, users.UpdateUserServiceParams{Status: &disabled}, users.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	if got := resetStatus(resetForTarget); got != "superseded" {
		t.Errorf("reset link for the disabled User = %s", got)
	}
	// The sessions stay revoked after an admin enables the User again.
	if _, err := service.UpdateUser(ctx, actor, target.ID, users.UpdateUserServiceParams{Status: &active}, users.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	if count := db.count(t, ctx, `select count(*) from user_sessions where user_id = $1 and status = 'revoked' and revoked_reason = 'disabled_user'`, target.ID); count != 1 {
		t.Errorf("sessions revoked with disabled_user = %d, want 1", count)
	}

	// Nothing else changed for the other admins.
	if _, err := service.PreviewUserInvite(ctx, otherToken); err != nil {
		t.Errorf("invite of another admin: %v", err)
	}
	if count := db.count(t, ctx, `select count(*) from user_sessions where user_id in ($1, $2) and status = 'active'`, actor.ID, other.ID); count != 2 {
		t.Errorf("active sessions of the other admins = %d, want 2", count)
	}
}

// The creator changes here without UpdateUser, so the invite row stays active.
// The check of the creator must refuse the invite.
func TestInviteNeedsActiveAdminCreatorWithPostgres(t *testing.T) {
	ctx, db := openUsersTestDB(t)
	changes := map[string]users.UpdateUserParams{
		"demoted":  {GlobalRole: storage.SetString(string(users.GlobalRoleUser))},
		"disabled": {Status: storage.SetString(string(users.StatusDisabled))},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			creator := db.createAdmin(t, ctx)
			email, pendingEmail := newTestEmail(t), newTestEmail(t)
			service, service2FA := db.service(db.pool, false, nil), db.service(db.pool, true, nil)
			token := db.createInvite(t, ctx, service, creator, email)
			pendingToken := db.createInvite(t, ctx, service, creator, pendingEmail)
			signup := users.SignupUserInviteParams{DisplayName: "Invitee", Password: "correct horse battery staple"}
			started, err := service2FA.SignupUserInvite(ctx, pendingToken, signup, users.AuditContext{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.PreviewUserInvite(ctx, token); err != nil {
				t.Fatalf("preview while the creator is an active admin: %v", err)
			}
			if _, err := db.users.Update(ctx, creator.ID, change); err != nil {
				t.Fatal(err)
			}
			if _, err := service.PreviewUserInvite(ctx, token); !errors.Is(err, users.ErrInvalidInvite) {
				t.Errorf("preview err = %v, want ErrInvalidInvite", err)
			}
			if _, err := service.SignupUserInvite(ctx, token, signup, users.AuditContext{}); !errors.Is(err, users.ErrInvalidInvite) {
				t.Errorf("signup err = %v, want ErrInvalidInvite", err)
			}
			if _, err := service2FA.ConfirmUserInvite2FA(ctx, pendingToken, testTOTP(started), users.AuditContext{}); !errors.Is(err, users.ErrInvalidInvite) {
				t.Errorf("confirm err = %v, want ErrInvalidInvite", err)
			}
			if count := db.count(t, ctx, `select count(*) from users where email in ($1, $2)`, email, pendingEmail); count != 0 {
				t.Errorf("created Users = %d", count)
			}
			// Another admin can invite the same person.
			db.createInvite(t, ctx, service, db.createAdmin(t, ctx), email)
		})
	}
}

func TestInviteSignupWaitsForDemotionWithPostgres(t *testing.T) {
	ctx, db := openUsersTestDB(t)
	userRole := users.GlobalRoleUser
	signup := users.SignupUserInviteParams{DisplayName: "Invitee", Password: "correct horse battery staple"}
	for _, twoFARequired := range []bool{false, true} {
		t.Run(map[bool]string{false: "signup", true: "2fa confirmation"}[twoFARequired], func(t *testing.T) {
			actor, creator := db.createAdmin(t, ctx), db.createAdmin(t, ctx)
			service := db.service(db.pool, twoFARequired, nil)
			email := newTestEmail(t)
			token := db.createInvite(t, ctx, service, creator, email)
			finish := func() error {
				_, err := service.SignupUserInvite(ctx, token, signup, users.AuditContext{})
				return err
			}
			if twoFARequired {
				started, err := service.SignupUserInvite(ctx, token, signup, users.AuditContext{})
				if err != nil {
					t.Fatal(err)
				}
				finish = func() error {
					_, err := service.ConfirmUserInvite2FA(ctx, token, testTOTP(started), users.AuditContext{})
					return err
				}
			}
			paused := &pausedCommits{Beginner: db.pool, reached: make(chan int32, 1), resume: make(chan struct{})}
			demotion, finished := make(chan error, 1), make(chan error, 1)
			go func() {
				_, err := db.service(paused, twoFARequired, nil).UpdateUser(ctx, actor, creator.ID, users.UpdateUserServiceParams{GlobalRole: &userRole}, users.AuditContext{})
				demotion <- err
			}()
			holder := <-paused.reached
			go func() { finished <- finish() }()
			db.waitForBlocked(t, ctx, holder)
			close(paused.resume)
			if err := <-demotion; err != nil {
				t.Fatalf("demotion: %v", err)
			}
			if err := <-finished; !errors.Is(err, users.ErrInvalidInvite) {
				t.Fatalf("signup that waited for the demotion err = %v, want ErrInvalidInvite", err)
			}
			if count := db.count(t, ctx, `select count(*) from users where email = $1`, email); count != 0 {
				t.Fatal("the invite of a demoted admin created a User")
			}
		})
	}

	t.Run("demotion waits for signup", func(t *testing.T) {
		actor, creator := db.createAdmin(t, ctx), db.createAdmin(t, ctx)
		service := db.service(db.pool, false, nil)
		email := newTestEmail(t)
		token := db.createInvite(t, ctx, service, creator, email)
		paused := &pausedCommits{Beginner: db.pool, reached: make(chan int32, 1), resume: make(chan struct{})}
		demotion, finished := make(chan error, 1), make(chan error, 1)
		go func() {
			_, err := db.service(paused, false, nil).SignupUserInvite(ctx, token, signup, users.AuditContext{})
			finished <- err
		}()
		holder := <-paused.reached
		go func() {
			_, err := service.UpdateUser(ctx, actor, creator.ID, users.UpdateUserServiceParams{GlobalRole: &userRole}, users.AuditContext{})
			demotion <- err
		}()
		db.waitForBlocked(t, ctx, holder)
		close(paused.resume)
		if err := <-finished; err != nil {
			t.Fatalf("signup: %v", err)
		}
		if err := <-demotion; err != nil {
			t.Fatalf("demotion: %v", err)
		}
		if count := db.count(t, ctx, `select count(*) from user_invites i join users u on u.id = i.created_user_id where u.email = $1 and i.status = 'consumed'`, email); count != 1 {
			t.Fatalf("consumed invites = %d, want 1", count)
		}
	})
}

func TestPasswordHashHoldsNoConnectionWithPostgres(t *testing.T) {
	ctx, db := openUsersTestDB(t)
	admin := db.createAdmin(t, ctx)
	token := db.createInvite(t, ctx, db.service(db.pool, false, nil), admin, newTestEmail(t))
	databaseURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	pool, err := storage.Open(ctx, storage.Config{URL: databaseURL + separator + "pool_max_conns=1"})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	small := *db
	small.pool = pool
	service := small.service(pool, false, hasherFunc(func(ctx context.Context, _ string) (string, error) {
		// The pool has one connection, so this query fails if the caller holds it.
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		var one int
		return "hash", pool.QueryRow(ctx, "select 1").Scan(&one)
	}))
	password := "correct horse battery staple"
	if _, err := service.SignupUserInvite(ctx, token, users.SignupUserInviteParams{DisplayName: "Invitee", Password: password}, users.AuditContext{}); err != nil {
		t.Errorf("signup: %v", err)
	}
	if _, err := service.CreateUser(ctx, admin, users.CreateUserServiceParams{Email: newTestEmail(t), DisplayName: "New User", Password: &password}, users.AuditContext{}); err != nil {
		t.Errorf("create user: %v", err)
	}
	if _, err := service.BootstrapCreateAdmin(ctx, users.BootstrapCreateAdminParams{Email: newTestEmail(t), DisplayName: "New Admin", Password: &password, AllowExistingAdmin: true}, users.AuditContext{}); err != nil {
		t.Errorf("bootstrap: %v", err)
	}
}

// Two server replicas do not share the in-memory signup guard, so the row lock
// on the invite must let only one signup finish.
func TestParallelInviteSignupsCreateOneUserWithPostgres(t *testing.T) {
	ctx, db := openUsersTestDB(t)
	email := newTestEmail(t)
	token := db.createInvite(t, ctx, db.service(db.pool, false, nil), db.createAdmin(t, ctx), email)
	hashing, release := make(chan struct{}, 2), make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		replica := db.service(db.pool, false, hasherFunc(func(ctx context.Context, _ string) (string, error) {
			hashing <- struct{}{}
			select {
			case <-release:
				return "hash", nil
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}))
		go func() {
			_, err := replica.SignupUserInvite(ctx, token, users.SignupUserInviteParams{DisplayName: "Invitee", Password: "correct horse battery staple"}, users.AuditContext{})
			results <- err
		}()
	}
	for range 2 {
		select {
		case <-hashing:
		case err := <-results:
			t.Fatalf("signup ended before its hash: %v", err)
		}
	}
	close(release)
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, users.ErrInvalidInvite) {
		t.Fatalf("signup errors = %v and %v, want nil and ErrInvalidInvite", first, second)
	}
	if count := db.count(t, ctx, `select count(*) from users where email = $1`, email); count != 1 {
		t.Fatalf("created Users = %d, want 1", count)
	}
}

// A disable revokes all sessions of the User, which can take longer than the
// client or a proxy waits.
func TestDisableDoesNotDependOnTheClientWithPostgres(t *testing.T) {
	ctx, db := openUsersTestDB(t)
	service := db.service(db.pool, true, nil)
	actor, target := db.createAdmin(t, ctx), db.createAdmin(t, ctx)
	closed, cancel := context.WithCancel(ctx)
	cancel()
	name, disabled := "New name", users.StatusDisabled
	if _, err := service.UpdateUser(closed, actor, target.ID, users.UpdateUserServiceParams{DisplayName: &name}, users.AuditContext{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("rename for a client that went away: err = %v", err)
	}
	if _, err := service.UpdateUser(closed, actor, target.ID, users.UpdateUserServiceParams{Status: &disabled}, users.AuditContext{}); err != nil {
		t.Fatalf("disable for a client that went away: %v", err)
	}
	if user := db.user(t, ctx, target.ID); user.Status != users.StatusDisabled {
		t.Fatalf("status = %s", user.Status)
	}
	if count := db.count(t, ctx, `select count(*) from user_sessions where user_id = $1 and status = 'active'`, target.ID); count != 0 {
		t.Fatalf("active sessions = %d", count)
	}
}

// A grant locks the acting admin and then refers to the User. An update of the
// User holds the User and can wait for the same admin.
func TestLockedUserDoesNotBlockGrantWithPostgres(t *testing.T) {
	ctx, db := openUsersTestDB(t)
	admin, target := db.createAdmin(t, ctx), db.createAdmin(t, ctx)
	app, err := applications.NewRepository(db.pool).Create(ctx, applications.CreateApplicationParams{Name: "grant_" + admin.ID[24:], DisplayName: "Grant"})
	if err != nil {
		t.Fatal(err)
	}
	update, err := db.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer update.Rollback(context.Background())
	if _, err := users.NewRepository(update).GetForUpdate(ctx, target.ID); err != nil {
		t.Fatal(err)
	}
	grantCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := applications.NewRepository(db.pool).UpsertGrant(grantCtx, applications.UpsertGrantParams{
		ApplicationID: app.ID, UserID: target.ID, Role: applications.GrantRoleViewer, CreatedByUserID: &admin.ID,
	}); err != nil {
		t.Fatalf("grant while the User is locked: %v", err)
	}
}

// usersTestDB is the real database with the repositories of the tests.
type usersTestDB struct {
	pool  *storage.Pool
	users users.Repository
	auth  auth.Repository
	keys  *security.KeySet
}

func openUsersTestDB(t *testing.T) (context.Context, *usersTestDB) {
	t.Helper()
	databaseURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	migrationDB, err := migrations.OpenDB(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer migrationDB.Close()
	if _, err := migrations.NewRunner(migrations.DefaultDir).Up(ctx, migrationDB); err != nil {
		t.Fatal(err)
	}
	pool, err := storage.Open(ctx, storage.Config{URL: databaseURL})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	keys, err := security.NewKeySet(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return ctx, &usersTestDB{pool: pool, users: users.NewRepository(pool), auth: auth.NewRepository(pool), keys: keys}
}

// service returns a users service that opens its transactions on tx. A nil
// hasher skips the slow Argon2id work.
func (db *usersTestDB) service(tx storage.Beginner, twoFARequired bool, hasher users.PasswordHasher) *users.Service {
	if hasher == nil {
		hasher = hasherFunc(func(context.Context, string) (string, error) { return "hash", nil })
	}
	return users.NewService(users.ServiceConfig{
		Repository:      users.NewRepository(db.pool),
		AuditRepository: audit.NewRepository(db.pool),
		KeySet:          db.keys,
		Config: config.AuthConfig{
			Password:             config.PasswordConfig{Enabled: true, TwoFARequired: twoFARequired},
			UserInviteTTLSeconds: 3600,
		},
		Storage:           tx,
		PasswordHasher:    hasher,
		NewSessionRevoker: func(db storage.DBTX) users.SessionRevoker { return testSessionRevoker{auth.NewRepository(db)} },
	})
}

// createAdmin returns the actor of an authenticated request of a new admin.
func (db *usersTestDB) createAdmin(t *testing.T, ctx context.Context) users.Actor {
	t.Helper()
	user, err := db.users.Create(ctx, users.CreateUserParams{Email: newTestEmail(t), DisplayName: "Test Admin", GlobalRole: users.GlobalRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	session, err := db.auth.CreateSession(ctx, auth.CreateSessionParams{
		UserID:           user.ID,
		AuthMethod:       auth.AuthMethodPassword,
		AccessTokenHash:  db.keys.HashToken("session of " + user.ID),
		AccessExpiresAt:  time.Now().Add(time.Hour),
		SessionExpiresAt: time.Now().Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	return users.Actor{ID: user.ID, GlobalRole: user.GlobalRole, SessionID: session.ID}
}

// createInvite returns the raw token of a new admin invite.
func (db *usersTestDB) createInvite(t *testing.T, ctx context.Context, service *users.Service, creator users.Actor, email string) string {
	t.Helper()
	result, err := service.CreateUserInvite(ctx, creator, users.CreateUserInviteServiceParams{Email: email, GlobalRole: users.GlobalRoleAdmin}, users.AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	return result.InviteURL
}

func (db *usersTestDB) createPasswordReset(t *testing.T, ctx context.Context, creator, target users.Actor) string {
	t.Helper()
	reset, err := db.auth.CreatePasswordReset(ctx, auth.CreatePasswordResetParams{
		UserID:          target.ID,
		TokenHash:       db.keys.HashToken("reset of " + target.ID),
		CreatedByUserID: creator.ID,
		ExpiresAt:       time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	return reset.ID
}

func (db *usersTestDB) user(t *testing.T, ctx context.Context, id string) users.User {
	t.Helper()
	user, err := db.users.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return user
}

func (db *usersTestDB) count(t *testing.T, ctx context.Context, query string, args ...any) int {
	t.Helper()
	var count int
	if err := db.pool.QueryRow(ctx, query, args...).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// waitForBlocked waits until another transaction waits for a lock of the
// server process holder.
func (db *usersTestDB) waitForBlocked(t *testing.T, ctx context.Context, holder int32) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for db.count(t, ctx, `select count(*) from pg_stat_activity where $1 = any(pg_blocking_pids(pid))`, holder) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no transaction waits for the first one")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newTestEmail(t *testing.T) string {
	t.Helper()
	id, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	return id + "@example.com"
}

func testTOTP(started users.SignupUserInviteResult) string {
	return auth.GenerateTOTP(started.Password2FA.Secret, time.Now().Unix()/30, 6)
}

type hasherFunc func(context.Context, string) (string, error)

func (f hasherFunc) HashPassword(ctx context.Context, password string) (string, error) {
	return f(ctx, password)
}

type testSessionRevoker struct {
	repo auth.Repository
}

func (r testSessionRevoker) RevokeDisabledUserSessions(ctx context.Context, userID string) error {
	_, err := r.repo.RevokeUserSessions(ctx, userID, auth.SessionRevokedDisabledUser)
	return err
}

// pausedCommits stops a transaction before its commit, so that a test can start
// a second transaction while the first one holds its locks. It sends the ID of
// the database process of the paused transaction to reached.
type pausedCommits struct {
	storage.Beginner
	reached chan int32
	resume  chan struct{}
}

func (p *pausedCommits) Begin(ctx context.Context) (storage.Tx, error) {
	tx, err := p.Beginner.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return pausedTx{Tx: tx, pause: p}, nil
}

type pausedTx struct {
	storage.Tx
	pause *pausedCommits
}

func (tx pausedTx) Commit(ctx context.Context) error {
	var pid int32
	if err := tx.QueryRow(ctx, "select pg_backend_pid()").Scan(&pid); err != nil {
		return err
	}
	tx.pause.reached <- pid
	select {
	case <-tx.pause.resume:
		return tx.Tx.Commit(ctx)
	case <-ctx.Done():
		return ctx.Err()
	}
}
