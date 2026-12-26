package dnsproviders

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/auth"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/migrations"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/users"
)

func TestDNSProviderWritesCheckActorAgainWithPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool := dnsProviderTestPool(t, ctx)
	keys, err := security.NewKeySet(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	repo := NewRepository(pool)
	service := NewService(ServiceConfig{Repository: repo, AuditRepository: audit.NewRepository(pool), KeySet: keys, Storage: pool})
	cleanup := func(id string, statements ...string) {
		t.Cleanup(func() {
			for _, statement := range statements {
				if _, err := pool.Exec(context.Background(), statement, id); err != nil {
					t.Errorf("clean up: %v", err)
				}
			}
		})
	}
	createAdmin := func(t *testing.T) Actor {
		t.Helper()
		id := newPostgresTestID(t)
		cleanup(id,
			`delete from user_session_token_history where user_session_id in (select id from user_sessions where user_id = $1)`,
			`delete from user_sessions where user_id = $1`,
			`delete from users where id = $1`)
		if _, err := users.NewRepository(pool).Create(ctx, users.CreateUserParams{ID: id, Email: id + "@example.com", DisplayName: "DNS admin", GlobalRole: users.GlobalRoleAdmin}); err != nil {
			t.Fatal(err)
		}
		session, err := auth.NewRepository(pool).CreateSession(ctx, auth.CreateSessionParams{
			UserID: id, AuthMethod: auth.AuthMethodPassword, AccessTokenHash: keys.HashToken(id),
			AccessExpiresAt: time.Now().Add(time.Hour), SessionExpiresAt: time.Now().Add(2 * time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		return Actor{ID: id, GlobalRole: users.GlobalRoleAdmin, SessionID: session.ID}
	}
	updateUser := func(t *testing.T, id string, params users.UpdateUserParams) {
		t.Helper()
		if _, err := users.NewRepository(pool).Update(ctx, id, params); err != nil {
			t.Fatal(err)
		}
	}
	providerName := func(t *testing.T) string {
		return "pg_dns_" + strings.ReplaceAll(newPostgresTestID(t), "-", "")
	}
	createParams := func(name string, mode ZoneMode) CreateProviderServiceParams {
		return CreateProviderServiceParams{Name: name, Type: ProviderTypeCloudflare, ZoneMode: mode, Status: StatusActive, Credentials: json.RawMessage(`{"api_token":"first-token"}`)}
	}

	// These writes of an active admin succeed.
	admin := createAdmin(t)
	createProvider := func(t *testing.T, mode ZoneMode) Provider {
		t.Helper()
		provider, err := service.CreateProvider(ctx, admin, createParams(providerName(t), mode), AuditContext{})
		if err != nil {
			t.Fatal(err)
		}
		cleanup(provider.ID,
			`delete from dns_provider_zone_refresh_jobs where dns_provider_id = $1`,
			`delete from dns_provider_zones where dns_provider_id = $1`,
			`delete from dns_providers where id = $1`)
		return provider
	}
	manual, auto := createProvider(t, ZoneModeManual), createProvider(t, ZoneModeAuto)
	zoneName := strings.ReplaceAll(manual.Name, "_", "-") + ".example"
	zone, err := service.AddZone(ctx, admin, manual.ID, zoneName, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	manual, err = service.UpdateProvider(ctx, admin, manual.ID, UpdateProviderServiceParams{Credentials: json.RawMessage(`{"api_token":"second-token"}`)}, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := repo.GetCredentialsEncrypted(ctx, manual.ID)
	if err != nil {
		t.Fatal(err)
	}

	for name, revoke := range map[string]func(*testing.T, Actor){
		"demoted": func(t *testing.T, actor Actor) {
			updateUser(t, actor.ID, users.UpdateUserParams{GlobalRole: storage.SetString(string(users.GlobalRoleUser))})
		},
		"disabled": func(t *testing.T, actor Actor) {
			updateUser(t, actor.ID, users.UpdateUserParams{Status: storage.SetString(string(users.StatusDisabled))})
		},
		"logged out": func(t *testing.T, actor Actor) {
			if _, err := auth.NewRepository(pool).RevokeSession(ctx, actor.SessionID, auth.SessionRevokedLogout); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			// The actor keeps the admin role of the authenticated request.
			actor := createAdmin(t)
			revoke(t, actor)
			newName := providerName(t)
			cleanup(newName, `delete from dns_providers where name = $1`)
			for call, write := range map[string]func() error{
				"create a provider": func() error {
					_, err := service.CreateProvider(ctx, actor, createParams(newName, ZoneModeManual), AuditContext{})
					return err
				},
				"replace credentials and disable": func() error {
					_, err := service.UpdateProvider(ctx, actor, manual.ID, UpdateProviderServiceParams{
						Status: storage.SetString(string(StatusDisabled)), Credentials: json.RawMessage(`{"api_token":"third-token"}`),
					}, AuditContext{})
					return err
				},
				"add a zone": func() error {
					_, err := service.AddZone(ctx, actor, manual.ID, "other-"+zoneName, AuditContext{})
					return err
				},
				"delete a zone": func() error { return service.DeleteZone(ctx, actor, manual.ID, zone.ID, AuditContext{}) },
				"refresh zones": func() error {
					_, err := service.RefreshZones(ctx, actor, auto.ID, AuditContext{})
					return err
				},
			} {
				if err := write(); err != ErrForbidden {
					t.Fatalf("%s: err = %v, want ErrForbidden", call, err)
				}
			}
			for _, want := range []Provider{manual, auto} {
				if stored, err := repo.Get(ctx, want.ID); err != nil || stored.Status != want.Status || stored.ZoneRefreshStatus != want.ZoneRefreshStatus || !stored.UpdatedAt.Equal(want.UpdatedAt) {
					t.Fatalf("provider = %#v, %v, want it unchanged", stored, err)
				}
			}
			if stored, err := repo.GetCredentialsEncrypted(ctx, manual.ID); err != nil || stored != credentials {
				t.Fatalf("credentials changed: %v", err)
			}
			if zones, err := repo.ListZones(ctx, manual.ID, storage.ListOptions{}); err != nil || !reflect.DeepEqual(zones, []Zone{zone}) {
				t.Fatalf("zones = %#v, %v", zones, err)
			}
			if _, err := repo.GetByName(ctx, newName); classifyReadError(err) != ErrNotFound {
				t.Fatalf("provider %s: err = %v, want no rows", newName, err)
			}
		})
	}
}

// accountZoneLister returns the zones of the account that a token belongs to.
type accountZoneLister map[string][]string

func (l accountZoneLister) ListZones(_ context.Context, raw json.RawMessage) ([]string, error) {
	var creds CloudflareCredentials
	if err := json.Unmarshal(raw, &creds); err != nil {
		return nil, err
	}
	return slices.Clone(l[creds.APIToken]), nil
}

func dnsProviderTestPool(t *testing.T, ctx context.Context) *storage.Pool {
	t.Helper()
	databaseURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set; skipping DNS provider integration test")
	}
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
	return pool
}

func newPostgresTestID(t *testing.T) string {
	t.Helper()
	id, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}
