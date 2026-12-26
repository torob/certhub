package storage_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/torob/certhub/internal/auth"
	"github.com/torob/certhub/internal/migrations"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/users"
)

func TestActorReloadWithPostgres(t *testing.T) {
	url := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set; skipping actor reload integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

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
	defer pool.Close()

	// The IDs are ordered, so the test covers both lock orders.
	const (
		lowID  = "00000000-0000-4000-8000-00000000a001"
		highID = "ffffffff-ffff-4fff-8fff-ffffffffa001"
	)
	userRepo := users.NewRepository(pool)
	authRepo := auth.NewRepository(pool)
	cleanup := func() {
		for _, statement := range []string{
			`delete from user_session_token_history where user_session_id in (select id from user_sessions where user_id in ($1, $2))`,
			`delete from user_sessions where user_id in ($1, $2)`,
			`delete from users where id in ($1, $2)`,
		} {
			if _, err := pool.Exec(context.Background(), statement, lowID, highID); err != nil {
				t.Errorf("clean up: %v", err)
			}
		}
	}
	cleanup()
	defer cleanup()
	sessions := map[string]string{}
	for id, email := range map[string]string{lowID: "actor-low@example.com", highID: "actor-high@example.com"} {
		if _, err := userRepo.Create(ctx, users.CreateUserParams{ID: id, Email: email, DisplayName: "Actor", GlobalRole: users.GlobalRoleAdmin}); err != nil {
			t.Fatal(err)
		}
		session, err := authRepo.CreateSession(ctx, auth.CreateSessionParams{
			UserID:           id,
			AuthMethod:       auth.AuthMethodPassword,
			AccessTokenHash:  testTokenHash("actor-reload-" + id),
			AccessExpiresAt:  time.Now().Add(time.Hour),
			SessionExpiresAt: time.Now().Add(2 * time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		sessions[id] = session.ID
	}

	role, err := users.ReloadActor(ctx, pool, lowID, sessions[lowID])
	if err != nil || role != users.GlobalRoleAdmin {
		t.Fatalf("active admin = %q, %v", role, err)
	}
	if _, err := users.ReloadActor(ctx, pool, lowID, sessions[highID]); !errors.Is(err, users.ErrActorRevoked) {
		t.Fatalf("session of another User = %v, want ErrActorRevoked", err)
	}
	if _, err := users.ReloadActor(ctx, pool, "11111111-1111-4111-8111-111111111111", ""); !errors.Is(err, users.ErrActorRevoked) {
		t.Fatalf("unknown User = %v, want ErrActorRevoked", err)
	}
	for _, pair := range [][2]string{{lowID, highID}, {highID, lowID}, {lowID, lowID}} {
		role, target, err := users.ReloadActorAndLockUser(ctx, pool, pair[0], sessions[pair[0]], pair[1])
		if err != nil || role != users.GlobalRoleAdmin || target.ID != pair[1] {
			t.Fatalf("actor %s target %s = %q, %q, %v", pair[0], pair[1], role, target.ID, err)
		}
	}
	if _, _, err := users.ReloadActorAndLockUser(ctx, pool, highID, sessions[highID], "11111111-1111-4111-8111-111111111111"); !errors.Is(err, storage.ErrNoRows) {
		t.Fatalf("unknown target = %v, want ErrNoRows", err)
	}

	// A write that waits for the demotion must see the demoted role, not the
	// role that the request had when it was authenticated.
	demotion, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer demotion.Rollback(context.Background())
	if _, err := users.NewRepository(demotion).Update(ctx, highID, users.UpdateUserParams{GlobalRole: storage.SetString(string(users.GlobalRoleUser))}); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.NewRepository(demotion).RevokeUserSessions(ctx, highID, auth.SessionRevokedPasswordReset); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		role users.GlobalRole
		err  error
	}
	withoutSession, withSession := make(chan outcome, 1), make(chan outcome, 1)
	reload := func(sessionID string, result chan<- outcome) {
		err := storage.WithTx(ctx, pool, func(ctx context.Context, tx storage.Tx) error {
			role, err := users.ReloadActor(ctx, tx, highID, sessionID)
			result <- outcome{role: role, err: err}
			return err
		})
		_ = err
	}
	go reload("", withoutSession)
	go reload(sessions[highID], withSession)
	select {
	case got := <-withoutSession:
		t.Fatalf("reload did not wait for the open demotion: %+v", got)
	case got := <-withSession:
		t.Fatalf("reload did not wait for the open demotion: %+v", got)
	case <-time.After(200 * time.Millisecond):
	}
	if err := demotion.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-withoutSession; got.err != nil || got.role != users.GlobalRoleUser {
		t.Fatalf("reload after demotion = %+v, want the user role", got)
	}
	if got := <-withSession; !errors.Is(got.err, users.ErrActorRevoked) {
		t.Fatalf("reload with a revoked session = %+v, want ErrActorRevoked", got)
	}

	if _, err := userRepo.Update(ctx, lowID, users.UpdateUserParams{Status: storage.SetString(string(users.StatusDisabled))}); err != nil {
		t.Fatal(err)
	}
	if _, err := users.ReloadActor(ctx, pool, lowID, ""); !errors.Is(err, users.ErrActorRevoked) {
		t.Fatalf("disabled User = %v, want ErrActorRevoked", err)
	}
	if _, _, err := users.ReloadActorAndLockUser(ctx, pool, lowID, "", lowID); !errors.Is(err, users.ErrActorRevoked) {
		t.Fatalf("disabled User who changes themself = %v, want ErrActorRevoked", err)
	}
}

// Two admins who change each other must lock both rows in the same order.
func TestActorReloadLocksUsersInOneOrderWithPostgres(t *testing.T) {
	url := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set; skipping actor lock order integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := storage.Open(ctx, storage.Config{URL: url})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	const (
		lowID  = "00000000-0000-4000-8000-00000000a002"
		highID = "ffffffff-ffff-4fff-8fff-ffffffffa002"
	)
	cleanup := func() {
		if _, err := pool.Exec(context.Background(), `delete from users where id in ($1, $2)`, lowID, highID); err != nil {
			t.Errorf("clean up: %v", err)
		}
	}
	cleanup()
	defer cleanup()
	for id, email := range map[string]string{lowID: "order-low@example.com", highID: "order-high@example.com"} {
		if _, err := users.NewRepository(pool).Create(ctx, users.CreateUserParams{ID: id, Email: email, DisplayName: "Order", GlobalRole: users.GlobalRoleAdmin}); err != nil {
			t.Fatal(err)
		}
	}
	for name, pair := range map[string]struct{ actor, target string }{
		"the actor has the lower ID":  {lowID, highID},
		"the target has the lower ID": {highID, lowID},
	} {
		t.Run(name, func(t *testing.T) {
			holder, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer holder.Rollback(context.Background())
			var pid int32
			if err := holder.QueryRow(ctx, `select pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			if _, err := users.NewRepository(holder).GetForUpdate(ctx, lowID); err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				result <- storage.WithTx(ctx, pool, func(ctx context.Context, tx storage.Tx) error {
					_, _, err := users.ReloadActorAndLockUser(ctx, tx, pair.actor, "", pair.target)
					return err
				})
			}()
			for blocked := false; !blocked; time.Sleep(5 * time.Millisecond) {
				if err := pool.QueryRow(ctx, `select exists (select 1 from pg_stat_activity where $1 = any(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
					t.Fatalf("the reload does not wait for the lower ID: %v", err)
				}
			}
			var id string
			if err := pool.QueryRow(ctx, `select id from users where id = $1 for no key update nowait`, highID).Scan(&id); err != nil {
				t.Fatalf("the reload holds the higher ID while it waits for the lower one: %v", err)
			}
			if err := holder.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		})
	}
}
