package issuers

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/acme"
	"github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/auth"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/migrations"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/users"
)

func TestIssuerWritesCheckActorAgainWithPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	fixture := newIssuerPostgresFixture(t, ctx, 4)
	service, vault, pool := fixture.service, fixture.vault, fixture.pool
	repo := NewRepository(pool)
	issuer, err := service.CreateIssuer(ctx, fixture.createAdmin(t), fixture.vaultParams(t), AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	moveParams := UpdateIssuerParams{VaultAddress: storage.SetString("https://vault-2.example.com:8443")}

	revocations := map[string]func(context.Context, Actor) error{
		"demoted": func(ctx context.Context, actor Actor) error {
			_, err := users.NewRepository(pool).Update(ctx, actor.ID, users.UpdateUserParams{GlobalRole: storage.SetString(string(users.GlobalRoleUser))})
			return err
		},
		"disabled": func(ctx context.Context, actor Actor) error {
			_, err := users.NewRepository(pool).Update(ctx, actor.ID, users.UpdateUserParams{Status: storage.SetString(string(users.StatusDisabled))})
			return err
		},
		"logged out": func(ctx context.Context, actor Actor) error {
			_, err := auth.NewRepository(pool).RevokeSession(ctx, actor.SessionID, auth.SessionRevokedLogout)
			return err
		},
	}
	// The actor keeps the admin role of the authenticated request in each case.
	for name, revokeActor := range revocations {
		// The deadline ends a revocation that waits for a row lock of the
		// service. No lock may be held during an outbound call.
		revoke := func(t *testing.T, actor Actor) {
			revokeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if err := revokeActor(revokeCtx, actor); err != nil {
				t.Errorf("revoke: %v", err)
			}
		}
		t.Run(name+" before the write", func(t *testing.T) {
			actor := fixture.createAdmin(t)
			revoke(t, actor)
			logins, registrations := len(vault.logins), fixture.registrations
			acmeParams, vaultParams := fixture.acmeParams(t), fixture.vaultParams(t)
			for call, write := range map[string]func() error{
				"create an acme issuer": func() error { _, err := service.CreateIssuer(ctx, actor, acmeParams, AuditContext{}); return err },
				"create a vault issuer": func() error { _, err := service.CreateIssuer(ctx, actor, vaultParams, AuditContext{}); return err },
				"disable the issuer": func() error {
					return fixture.update(ctx, actor, issuer.ID, UpdateIssuerParams{Status: storage.SetString("disabled")}, "")
				},
				"move the vault address": func() error { return fixture.update(ctx, actor, issuer.ID, moveParams, "") },
			} {
				if err := write(); err != ErrForbidden {
					t.Fatalf("%s: err = %v, want ErrForbidden", call, err)
				}
			}
			if len(vault.logins) != logins || fixture.registrations != registrations {
				t.Fatalf("a revoked admin caused %d logins and %d registrations", len(vault.logins)-logins, fixture.registrations-registrations)
			}
			for _, name := range []string{acmeParams.Name, vaultParams.Name} {
				if _, err := repo.GetByName(ctx, name); !errors.Is(err, storage.ErrNoRows) {
					t.Fatalf("issuer %s: err = %v, want no rows", name, err)
				}
			}
			if stored, err := repo.Get(ctx, issuer.ID); err != nil || !reflect.DeepEqual(stored, issuer) {
				t.Fatalf("issuer = %#v, %v, want it unchanged", stored, err)
			}
		})

		// The outbound call runs before the write transaction, so that
		// transaction must check the actor once more.
		t.Run(name+" during the outbound call", func(t *testing.T) {
			actor := fixture.createAdmin(t)
			vault.onLogin = func() { revoke(t, actor) }
			defer func() { vault.onLogin = nil }()
			if err := fixture.update(ctx, actor, issuer.ID, moveParams, ""); err != ErrForbidden {
				t.Fatalf("update: err = %v, want ErrForbidden", err)
			}
			if stored, err := repo.Get(ctx, issuer.ID); err != nil || !reflect.DeepEqual(stored, issuer) {
				t.Fatalf("issuer = %#v, %v, want it unchanged", stored, err)
			}

			actor = fixture.createAdmin(t)
			fixture.onRegister = func(context.Context) { revoke(t, actor) }
			defer func() { fixture.onRegister = nil }()
			params := fixture.acmeParams(t)
			if _, err := service.CreateIssuer(ctx, actor, params, AuditContext{}); err != ErrForbidden {
				t.Fatalf("create: err = %v, want ErrForbidden", err)
			}
			if _, err := repo.GetByName(ctx, params.Name); !errors.Is(err, storage.ErrNoRows) {
				t.Fatalf("issuer %s: err = %v, want no rows", params.Name, err)
			}
		})
	}

	t.Run("an active admin moves the issuer", func(t *testing.T) {
		correlationID := newPostgresTestID(t)
		if err := fixture.update(ctx, fixture.createAdmin(t), issuer.ID, moveParams, correlationID); err != nil {
			t.Fatal(err)
		}
		if result, _ := fixture.issuerUpdatedEvent(t, ctx, correlationID); result != string(audit.ResultSuccess) {
			t.Fatalf("audit result = %s", result)
		}
	})
}

// One database connection is enough for both outbound calls. A slow CA or Vault
// must not keep a connection that logins and workers need.
func TestIssuerOutboundCallsHoldNoConnectionWithPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	fixture := newIssuerPostgresFixture(t, ctx, 1)
	actor := fixture.createAdmin(t)
	needConnection := func(ctx context.Context) {
		pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := fixture.pool.Ping(pingCtx); err != nil {
			t.Errorf("the outbound call holds the only database connection: %v", err)
		}
	}
	fixture.onRegister = needConnection
	fixture.vault.onLogin = func() { needConnection(ctx) }

	params := fixture.acmeParams(t)
	acmeIssuer, err := fixture.service.CreateIssuer(ctx, actor, params, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if acmeIssuer.Status != StatusActive || !acmeIssuer.ActiveACMEAccount || fixture.registrations != 1 {
		t.Fatalf("issuer = %#v registrations = %d", acmeIssuer, fixture.registrations)
	}
	account, err := NewRepository(fixture.pool).GetActiveACMEAccount(ctx, acmeIssuer.ID)
	if err != nil {
		t.Fatal(err)
	}
	if key, err := fixture.keys.OpenDatabaseValue(account.PrivateKeyPEMEncrypted, acmeAccountPrivateKeyAAD(account.ID)); err != nil || string(key) != "ACME-ACCOUNT-KEY" {
		t.Fatalf("stored account key does not open: %v", err)
	}
	// A taken name does not reach the CA.
	params.ID = ""
	if _, err := fixture.service.CreateIssuer(ctx, actor, params, AuditContext{}); err != ErrConflict {
		t.Fatalf("second issuer with the same name: err = %v, want ErrConflict", err)
	}
	if fixture.registrations != 1 {
		t.Fatal("a taken name caused an account registration")
	}

	vaultIssuer, err := fixture.service.CreateIssuer(ctx, actor, fixture.vaultParams(t), AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.update(ctx, actor, vaultIssuer.ID, UpdateIssuerParams{VaultAuthMount: storage.SetString("approle2")}, ""); err != nil {
		t.Fatal(err)
	}
	if len(fixture.vault.logins) != 2 {
		t.Fatalf("logins = %v", fixture.vault.logins)
	}
}

type issuerPostgresFixture struct {
	pool          *storage.Pool
	keys          *security.KeySet
	vault         *fakeVaultAuthenticator
	service       *Service
	registrations int
	onRegister    func(context.Context)
}

func newIssuerPostgresFixture(t *testing.T, ctx context.Context, maxConnections int) *issuerPostgresFixture {
	t.Helper()
	databaseURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set; skipping issuer integration test")
	}
	migrationDB, err := migrations.OpenDB(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer migrationDB.Close()
	if _, err := migrations.NewRunner(migrations.DefaultDir).Up(ctx, migrationDB); err != nil {
		t.Fatal(err)
	}
	poolURL, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	query := poolURL.Query()
	query.Set("pool_max_conns", strconv.Itoa(maxConnections))
	poolURL.RawQuery = query.Encode()
	pool, err := storage.Open(ctx, storage.Config{URL: poolURL.String()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	keys, err := security.NewKeySet(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	fixture := &issuerPostgresFixture{pool: pool, keys: keys, vault: &fakeVaultAuthenticator{}}
	fixture.service = NewService(ServiceConfig{
		Repository:      NewRepository(pool),
		AuditRepository: audit.NewRepository(pool),
		AccountRegistrar: staticRegistrar{
			registration: acme.AccountRegistration{AccountURL: "https://acme.example/acct/" + newPostgresTestID(t), PrivateKeyPEM: []byte("ACME-ACCOUNT-KEY")},
			onRegister: func(ctx context.Context, _ acme.AccountRegistrationParams) {
				fixture.registrations++
				if fixture.onRegister != nil {
					fixture.onRegister(ctx)
				}
			},
		},
		VaultAuthenticator: fixture.vault,
		KeySet:             keys,
		Storage:            pool,
	})
	return fixture
}

func (f *issuerPostgresFixture) createAdmin(t *testing.T) Actor {
	t.Helper()
	id := newPostgresTestID(t)
	f.cleanup(t, id,
		`delete from user_session_token_history where user_session_id in (select id from user_sessions where user_id = $1)`,
		`delete from user_sessions where user_id = $1`,
		`delete from users where id = $1`)
	if _, err := users.NewRepository(f.pool).Create(context.Background(), users.CreateUserParams{ID: id, Email: id + "@example.com", DisplayName: "Issuer admin", GlobalRole: users.GlobalRoleAdmin}); err != nil {
		t.Fatal(err)
	}
	session, err := auth.NewRepository(f.pool).CreateSession(context.Background(), auth.CreateSessionParams{
		UserID: id, AuthMethod: auth.AuthMethodPassword, AccessTokenHash: f.keys.HashToken(id),
		AccessExpiresAt: time.Now().Add(time.Hour), SessionExpiresAt: time.Now().Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	return Actor{ID: id, GlobalRole: users.GlobalRoleAdmin, SessionID: session.ID}
}

func (f *issuerPostgresFixture) acmeParams(t *testing.T) CreateIssuerParams {
	t.Helper()
	params := acmeCreateParams()
	f.identify(t, &params)
	return params
}

func (f *issuerPostgresFixture) vaultParams(t *testing.T) CreateIssuerParams {
	t.Helper()
	params := vaultCreateParams()
	f.identify(t, &params)
	return params
}

// identify gives an issuer a unique ID and name, and removes it after the test.
func (f *issuerPostgresFixture) identify(t *testing.T, params *CreateIssuerParams) {
	t.Helper()
	params.ID = newPostgresTestID(t)
	params.Name = "pg_issuer_" + strings.ReplaceAll(params.ID, "-", "")
	f.cleanup(t, params.ID,
		`update issuers set status = 'disabled' where id = $1`,
		`delete from acme_accounts where issuer_id = $1`,
		`delete from issuers where id = $1`)
}

func (f *issuerPostgresFixture) cleanup(t *testing.T, id string, statements ...string) {
	t.Cleanup(func() {
		for _, statement := range statements {
			if _, err := f.pool.Exec(context.Background(), statement, id); err != nil {
				t.Errorf("clean up: %v", err)
			}
		}
	})
}

func (f *issuerPostgresFixture) update(ctx context.Context, actor Actor, id string, params UpdateIssuerParams, correlationID string) error {
	_, err := f.service.UpdateIssuer(ctx, actor, id, params, AuditContext{CorrelationID: correlationID})
	return err
}

func (f *issuerPostgresFixture) issuerUpdatedEvent(t *testing.T, ctx context.Context, correlationID string) (string, map[string]any) {
	t.Helper()
	events, err := audit.NewRepository(f.pool).List(ctx, audit.ListEventsParams{CorrelationID: &correlationID})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Action != "issuer_updated" {
		t.Fatalf("audit events = %#v, want one issuer_updated event", events)
	}
	var metadata map[string]any
	if err := json.Unmarshal(events[0].Metadata, &metadata); err != nil {
		t.Fatal(err)
	}
	return string(events[0].Result), metadata
}

func newPostgresTestID(t *testing.T) string {
	t.Helper()
	id, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}
