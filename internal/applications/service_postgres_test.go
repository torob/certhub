package applications_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/auth"
	"github.com/torob/certhub/internal/config"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/migrations"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/users"
)

// accessFixture is an Application with one manager and one viewer.
type accessFixture struct {
	ctx     context.Context
	pool    *storage.Pool
	keys    *security.KeySet
	repo    applications.Repository
	app     applications.Application
	tokenID string
	admin   applications.Actor
	manager applications.Actor
	viewer  applications.Actor
}

func newAccessFixture(t *testing.T) *accessFixture {
	t.Helper()
	url := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	migrationDB, err := migrations.OpenDB(url)
	if err != nil {
		t.Fatal(err)
	}
	defer migrationDB.Close()
	if _, err := migrations.NewRunner(migrations.DefaultDir).Up(ctx, migrationDB); err != nil {
		t.Fatal(err)
	}
	pool, err := storage.Open(ctx, storage.Config{URL: url})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	// Runs before Close, which waits for every open transaction.
	t.Cleanup(cancel)
	keys, err := security.NewKeySet(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	f := &accessFixture{ctx: ctx, pool: pool, keys: keys, repo: applications.NewRepository(pool)}
	f.admin = f.createActor(t, users.GlobalRoleAdmin)
	f.manager = f.createActor(t, users.GlobalRoleUser)
	f.viewer = f.createActor(t, users.GlobalRoleUser)
	f.app = f.createApplication(t)
	f.setRole(t, f.manager.ID, applications.GrantRoleManager)
	f.setRole(t, f.viewer.ID, applications.GrantRoleViewer)
	token, err := f.repo.CreateToken(ctx, applications.CreateTokenParams{ApplicationID: f.app.ID, Name: "first", TokenHash: keys.HashToken(f.app.ID)})
	if err != nil {
		t.Fatal(err)
	}
	f.tokenID = token.ID
	return f
}

// createActor returns the actor of a request that a User sent with a session.
func (f *accessFixture) createActor(t *testing.T, role users.GlobalRole) applications.Actor {
	t.Helper()
	id, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := users.NewRepository(f.pool).Create(f.ctx, users.CreateUserParams{ID: id, Email: id + "@example.com", DisplayName: "Access Test", GlobalRole: role}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, statement := range []string{
			`delete from user_session_token_history where user_session_id in (select id from user_sessions where user_id = $1)`,
			`delete from user_sessions where user_id = $1`,
			`delete from users where id = $1`,
		} {
			if _, err := f.pool.Exec(context.Background(), statement, id); err != nil {
				t.Errorf("clean up user: %v", err)
			}
		}
	})
	session, err := auth.NewRepository(f.pool).CreateSession(f.ctx, auth.CreateSessionParams{
		UserID:           id,
		AuthMethod:       auth.AuthMethodPassword,
		AccessTokenHash:  f.keys.HashToken(id),
		AccessExpiresAt:  time.Now().Add(time.Hour),
		SessionExpiresAt: time.Now().Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	return applications.Actor{ID: id, GlobalRole: role, SessionID: session.ID}
}

func (f *accessFixture) createApplication(t *testing.T) applications.Application {
	t.Helper()
	id, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	app, err := f.repo.Create(f.ctx, applications.CreateApplicationParams{ID: id, Name: "access_" + strings.ReplaceAll(id, "-", ""), DisplayName: "Access Test"})
	if err != nil {
		t.Fatal(err)
	}
	// This cleanup runs before the cleanup of the users, who own grants.
	t.Cleanup(func() {
		if _, err := f.pool.Exec(context.Background(), `delete from applications where id = $1`, app.ID); err != nil {
			t.Errorf("clean up application: %v", err)
		}
	})
	return app
}

func (f *accessFixture) setRole(t *testing.T, userID string, role applications.GrantRole) {
	t.Helper()
	if _, err := f.repo.UpsertGrant(f.ctx, applications.UpsertGrantParams{ApplicationID: f.app.ID, UserID: userID, Role: role}); err != nil {
		t.Fatal(err)
	}
}

// role returns the grant role of the User, or an empty string.
func (f *accessFixture) role(t *testing.T, userID string) applications.GrantRole {
	t.Helper()
	grant, err := f.repo.GetGrant(f.ctx, f.app.ID, userID)
	if err != nil && !errors.Is(err, storage.ErrNoRows) {
		t.Fatal(err)
	}
	return grant.Role
}

// state is everything that a write on the Application can change.
func (f *accessFixture) state(t *testing.T) string {
	t.Helper()
	var state string
	if err := f.pool.QueryRow(f.ctx, `
select concat_ws(' ', a.display_name, a.status, a.trusted_source_cidrs,
    (select string_agg(concat_ws(':', id, status, token_hash), ',' order by id) from application_tokens where application_id = a.id),
    (select string_agg(value, ',' order by value) from application_domain_scopes where application_id = a.id),
    (select string_agg(issuer_id::text, ',' order by issuer_id) from application_issuers where application_id = a.id),
    (select string_agg(concat_ws(':', user_id, role), ',' order by user_id) from application_user_grants where application_id = a.id))
from applications a
where a.id = $1`, f.app.ID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func (f *accessFixture) service(db storage.Beginner) *applications.Service {
	return applications.NewService(applications.ServiceConfig{
		Repository:      f.repo,
		UserRepository:  users.NewRepository(f.pool),
		AuditRepository: audit.NewRepository(f.pool),
		KeySet:          f.keys,
		Config:          config.ApplicationTokenConfig{DefaultTTLSeconds: 3600, MaxTTLSeconds: 86400},
		Storage:         db,
	})
}

// waitForBlocked waits until count backends wait for a lock of the backend pid.
// It fails when the call that must wait ends first.
func (f *accessFixture) waitForBlocked(t *testing.T, pid int32, count int, done <-chan error) {
	t.Helper()
	for {
		var blocked int
		if err := f.pool.QueryRow(f.ctx, `select count(*) from pg_stat_activity where $1 = any(pg_blocking_pids(pid))`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked >= count {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("the call did not wait for the open transaction, err = %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func backendPID(t *testing.T, ctx context.Context, db storage.DBTX) int32 {
	t.Helper()
	var pid int32
	if err := db.QueryRow(ctx, `select pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid
}

// hookedStorage calls the hooks inside the write transactions of a service.
type hookedStorage struct {
	storage.Beginner
	beforeQueryRow func(query string)
	beforeCommit   func(tx storage.Tx)
}

func (h hookedStorage) Begin(ctx context.Context) (storage.Tx, error) {
	tx, err := h.Beginner.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return hookedTx{Tx: tx, hooks: h}, nil
}

type hookedTx struct {
	storage.Tx
	hooks hookedStorage
}

func (h hookedTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	if h.hooks.beforeQueryRow != nil {
		h.hooks.beforeQueryRow(query)
	}
	return h.Tx.QueryRow(ctx, query, args...)
}

func (h hookedTx) Commit(ctx context.Context) error {
	if h.hooks.beforeCommit != nil {
		h.hooks.beforeCommit(h.Tx)
	}
	return h.Tx.Commit(ctx)
}

func start(call func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- call() }()
	return done
}

func (f *accessFixture) managerWrites(svc *applications.Service) map[string]func() error {
	return map[string]func() error{
		"grant to self": func() error {
			_, err := svc.UpsertGrant(f.ctx, f.manager, f.app.ID, f.manager.ID, applications.GrantRoleManager, applications.AuditContext{})
			return err
		},
		"grant to another user": func() error {
			_, err := svc.UpsertGrant(f.ctx, f.manager, f.app.ID, f.viewer.ID, applications.GrantRoleManager, applications.AuditContext{})
			return err
		},
		"remove a grant": func() error {
			return svc.DeleteGrant(f.ctx, f.manager, f.app.ID, f.viewer.ID, applications.AuditContext{})
		},
		"create a token": func() error {
			_, err := svc.CreateToken(f.ctx, f.manager, f.app.ID, applications.CreateTokenServiceParams{Name: "second"}, applications.AuditContext{})
			return err
		},
		"rotate a token": func() error {
			_, err := svc.RotateToken(f.ctx, f.manager, f.app.ID, f.tokenID, applications.CreateTokenServiceParams{}, applications.AuditContext{})
			return err
		},
		"revoke a token": func() error {
			return svc.RevokeToken(f.ctx, f.manager, f.app.ID, f.tokenID, applications.AuditContext{})
		},
	}
}

func TestManagerWriteAfterGrantChangeWithPostgres(t *testing.T) {
	f := newAccessFixture(t)
	for _, change := range []struct {
		name string
		role applications.GrantRole
		want error
	}{
		{name: "removal", want: applications.ErrNotFound},
		{name: "demotion", role: applications.GrantRoleViewer, want: applications.ErrForbidden},
	} {
		for name, write := range f.managerWrites(f.service(f.pool)) {
			t.Run(change.name+"/"+name, func(t *testing.T) {
				f.setRole(t, f.manager.ID, applications.GrantRoleManager)
				tx, err := f.pool.Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(context.Background())
				repo := applications.NewRepository(tx)
				if change.role == "" {
					_, err = repo.DeleteGrant(f.ctx, f.app.ID, f.manager.ID)
				} else {
					_, err = repo.UpsertGrant(f.ctx, applications.UpsertGrantParams{ApplicationID: f.app.ID, UserID: f.manager.ID, Role: change.role})
				}
				if err != nil {
					t.Fatal(err)
				}
				pid := backendPID(t, f.ctx, tx)
				done := start(write)
				f.waitForBlocked(t, pid, 1, done)
				if err := tx.Commit(f.ctx); err != nil {
					t.Fatal(err)
				}
				before := f.state(t)
				if err := <-done; !errors.Is(err, change.want) {
					t.Fatalf("write after the %s: err = %v, want %v", change.name, err, change.want)
				}
				if after := f.state(t); after != before {
					t.Fatalf("the refused write changed the application:\n%s\n%s", before, after)
				}
				if role := f.role(t, f.manager.ID); role != change.role {
					t.Fatalf("role after the %s = %q", change.name, role)
				}
			})
		}
	}
}

func TestGrantChangeAfterManagerWriteWithPostgres(t *testing.T) {
	f := newAccessFixture(t)
	direct := f.service(f.pool)
	for _, change := range []struct {
		name string
		role applications.GrantRole
		run  func() error
	}{
		{name: "removal", run: func() error {
			return direct.DeleteGrant(f.ctx, f.admin, f.app.ID, f.manager.ID, applications.AuditContext{})
		}},
		{name: "demotion", role: applications.GrantRoleViewer, run: func() error {
			_, err := direct.UpsertGrant(f.ctx, f.admin, f.app.ID, f.manager.ID, applications.GrantRoleViewer, applications.AuditContext{})
			return err
		}},
	} {
		for _, name := range []string{"grant to self", "create a token"} {
			t.Run(change.name+"/"+name, func(t *testing.T) {
				f.setRole(t, f.manager.ID, applications.GrantRoleManager)
				reached, paused := make(chan int32, 1), make(chan struct{})
				resume := sync.OnceFunc(func() { close(paused) })
				defer resume()
				pausing := f.service(hookedStorage{Beginner: f.pool, beforeCommit: func(tx storage.Tx) {
					reached <- backendPID(t, f.ctx, tx)
					<-paused
				}})
				first := start(f.managerWrites(pausing)[name])
				var firstPID int32
				select {
				case firstPID = <-reached:
				case err := <-first:
					t.Fatalf("write before the %s: %v", change.name, err)
				}
				changed := start(change.run)
				f.waitForBlocked(t, firstPID, 1, changed)

				// The change is next in the queue for the grant. A manager who
				// repeats the write must not get in front of it.
				repeated := start(f.managerWrites(direct)[name])
				f.waitForBlocked(t, firstPID, 2, repeated)
				resume()
				if err := <-first; err != nil {
					t.Fatalf("write before the %s: %v", change.name, err)
				}
				if err := <-changed; err != nil {
					t.Fatalf("%s after the write: %v", change.name, err)
				}
				if err := <-repeated; !errors.Is(err, applications.ErrNotFound) && !errors.Is(err, applications.ErrForbidden) {
					t.Fatalf("repeated write: err = %v, want a refusal", err)
				}
				if role := f.role(t, f.manager.ID); role != change.role {
					t.Fatalf("role after the %s = %q, want %q", change.name, role, change.role)
				}
			})
		}
	}
}

func TestRevokedActorCannotWriteWithPostgres(t *testing.T) {
	f := newAccessFixture(t)
	svc := f.service(f.pool)
	issuerID, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	auditCtx := applications.AuditContext{}
	adminWrites := func(actor applications.Actor) map[string]func() error {
		return map[string]func() error{
			"create": func() error {
				_, err := svc.CreateApplication(f.ctx, actor, applications.CreateApplicationParams{Name: "revoked_" + strings.ReplaceAll(actor.ID, "-", ""), DisplayName: "Revoked"}, auditCtx)
				return err
			},
			"update": func() error {
				_, err := svc.UpdateApplication(f.ctx, actor, f.app.ID, applications.UpdateApplicationParams{TrustedSourceCIDRs: &[]string{"203.0.113.0/24"}}, auditCtx)
				return err
			},
			"delete": func() error { return svc.DeleteApplication(f.ctx, actor, f.app.ID, auditCtx) },
			"create token": func() error {
				_, err := svc.CreateToken(f.ctx, actor, f.app.ID, applications.CreateTokenServiceParams{Name: "revoked"}, auditCtx)
				return err
			},
			"create domain scope": func() error {
				_, err := svc.CreateDomainScope(f.ctx, actor, f.app.ID, "*.example.com", auditCtx)
				return err
			},
			"delete domain scope": func() error { return svc.DeleteDomainScope(f.ctx, actor, f.app.ID, issuerID, auditCtx) },
			"add issuer": func() error {
				_, err := svc.AddApplicationIssuer(f.ctx, actor, f.app.ID, issuerID, auditCtx)
				return err
			},
			"remove issuer": func() error { return svc.RemoveApplicationIssuer(f.ctx, actor, f.app.ID, issuerID, auditCtx) },
			"grant": func() error {
				_, err := svc.UpsertGrant(f.ctx, actor, f.app.ID, actor.ID, applications.GrantRoleManager, auditCtx)
				return err
			},
		}
	}
	userRepo := users.NewRepository(f.pool)
	update := func(id string, params users.UpdateUserParams) {
		t.Helper()
		if _, err := userRepo.Update(f.ctx, id, params); err != nil {
			t.Fatal(err)
		}
	}
	// The request of an active admin works, so the refusals below come from
	// the revocation.
	if _, err := svc.CreateDomainScope(f.ctx, f.admin, f.app.ID, "active.example.com", auditCtx); err != nil {
		t.Fatalf("active admin: %v", err)
	}
	before := f.state(t)
	for _, tc := range []struct {
		name   string
		revoke func(id string)
		// want is the result of a write on the Application. The actor has no
		// grant, so a demoted admin does not see it any more.
		want error
	}{
		{"demoted admin", func(id string) {
			update(id, users.UpdateUserParams{GlobalRole: storage.SetString(string(users.GlobalRoleUser))})
		}, applications.ErrNotFound},
		{"disabled admin", func(id string) {
			update(id, users.UpdateUserParams{Status: storage.SetString(string(users.StatusDisabled))})
		}, applications.ErrForbidden},
		{"logged out admin", func(id string) {
			if _, err := auth.NewRepository(f.pool).RevokeUserSessions(f.ctx, id, auth.SessionRevokedPasswordReset); err != nil {
				t.Fatal(err)
			}
		}, applications.ErrForbidden},
	} {
		// The actor keeps the role that the request had when it was
		// authenticated.
		actor := f.createActor(t, users.GlobalRoleAdmin)
		tc.revoke(actor.ID)
		for name, write := range adminWrites(actor) {
			want := tc.want
			if name == "create" {
				want = applications.ErrForbidden
			}
			if err := write(); !errors.Is(err, want) {
				t.Errorf("%s: %s: err = %v, want %v", tc.name, name, err, want)
			}
		}
	}

	// A disabled manager keeps the grant, but cannot use it.
	update(f.manager.ID, users.UpdateUserParams{Status: storage.SetString(string(users.StatusDisabled))})
	for name, write := range f.managerWrites(svc) {
		if err := write(); !errors.Is(err, applications.ErrForbidden) {
			t.Errorf("disabled manager: %s: err = %v, want forbidden", name, err)
		}
	}
	if after := f.state(t); after != before {
		t.Fatalf("a revoked actor changed the application:\n%s\n%s", before, after)
	}
}

// Two managers who change each other hold their own grant and need the other
// one. The hook lets both reach the write at the same time when nothing orders
// their locks.
func TestManagersWhoChangeEachOtherDoNotDeadlockWithPostgres(t *testing.T) {
	f := newAccessFixture(t)
	f.setRole(t, f.viewer.ID, applications.GrantRoleManager)
	var arrivals sync.WaitGroup
	arrivals.Add(2)
	both := make(chan struct{})
	go func() {
		arrivals.Wait()
		close(both)
	}()
	demote := func(actor, target applications.Actor) <-chan error {
		var once sync.Once
		svc := f.service(hookedStorage{Beginner: f.pool, beforeQueryRow: func(query string) {
			if !strings.Contains(query, "insert into application_user_grants") {
				return
			}
			once.Do(arrivals.Done)
			select {
			case <-both:
			case <-time.After(300 * time.Millisecond):
			}
		}})
		return start(func() error {
			_, err := svc.UpsertGrant(f.ctx, actor, f.app.ID, target.ID, applications.GrantRoleViewer, applications.AuditContext{})
			if err != nil {
				once.Do(arrivals.Done)
			}
			return err
		})
	}
	first, second := demote(f.manager, f.viewer), demote(f.viewer, f.manager)
	results := []error{<-first, <-second}
	refused := 0
	for _, err := range results {
		if errors.Is(err, applications.ErrForbidden) {
			refused++
		} else if err != nil {
			t.Fatalf("results = %v, want one demotion and one refusal", results)
		}
	}
	if refused != 1 {
		t.Fatalf("results = %v, want one demotion and one refusal", results)
	}
}

// The deletion of an Application locks the Application first and the grants
// last. A manager write must not hold a grant while it waits for the
// Application.
func TestManagerWriteDoesNotDeadlockApplicationDeletionWithPostgres(t *testing.T) {
	f := newAccessFixture(t)
	for name, write := range f.managerWrites(f.service(f.pool)) {
		t.Run(name, func(t *testing.T) {
			tx, err := f.pool.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := tx.Exec(f.ctx, `select id from applications where id = $1 for update`, f.app.ID); err != nil {
				t.Fatal(err)
			}
			done := start(write)
			f.waitForBlocked(t, backendPID(t, f.ctx, tx), 1, done)
			if _, err := applications.NewRepository(tx).DeleteApplication(f.ctx, f.app.ID); err != nil {
				t.Fatalf("deletion during a manager write: %v", err)
			}
			// Keep the Application for the next write.
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatalf("write after the deletion was rolled back: %v", err)
			}
			f.setRole(t, f.viewer.ID, applications.GrantRoleViewer)
			if _, err := f.pool.Exec(f.ctx, `update application_tokens set status = 'active', revoked_at = null where id = $1`, f.tokenID); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A User who may not write must not wait for the locks of others, and so must
// not hold them either.
func TestCallerWithoutAccessTakesNoLocksWithPostgres(t *testing.T) {
	f := newAccessFixture(t)
	outsider := f.createActor(t, users.GlobalRoleUser)
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(f.ctx, `select 1 from application_user_grants where application_id = $1 and user_id = $2 for update`, f.app.ID, f.manager.ID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	svc := f.service(f.pool)
	demoteManager := func(actor applications.Actor) error {
		_, err := svc.UpsertGrant(ctx, actor, f.app.ID, f.manager.ID, applications.GrantRoleViewer, applications.AuditContext{})
		return err
	}
	if err := demoteManager(f.viewer); !errors.Is(err, applications.ErrForbidden) {
		t.Fatalf("viewer: err = %v, want forbidden without a wait", err)
	}
	if _, err := tx.Exec(f.ctx, `select 1 from applications where id = $1 for update`, f.app.ID); err != nil {
		t.Fatal(err)
	}
	if err := demoteManager(outsider); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("user without a grant: err = %v, want not found without a wait", err)
	}
	if _, err := svc.CreateToken(ctx, outsider, f.app.ID, applications.CreateTokenServiceParams{Name: "ci"}, applications.AuditContext{}); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("user without a grant: err = %v, want not found without a wait", err)
	}
}

func TestAuditFailureRollsBackApplicationDeleteWithPostgres(t *testing.T) {
	f := newAccessFixture(t)
	before := f.state(t)
	err := f.service(f.pool).DeleteApplication(f.ctx, f.admin, f.app.ID, applications.AuditContext{CorrelationID: "not a correlation id"})
	if err == nil {
		t.Fatal("the deletion succeeded without its audit event")
	}
	if after := f.state(t); after != before {
		t.Fatalf("the deletion was not rolled back:\n%s\n%s", before, after)
	}
}
