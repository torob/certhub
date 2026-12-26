package certificates

import (
	"context"
	neturl "net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
	auditdomain "github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/auth"
	security "github.com/torob/certhub/internal/crypto"
	issuerdomain "github.com/torob/certhub/internal/issuers"
	"github.com/torob/certhub/internal/migrations"
	"github.com/torob/certhub/internal/storage"
	userdomain "github.com/torob/certhub/internal/users"
)

// postgresFixture is a service on a database of its own. A claim takes the next
// job of the whole database, so these tests cannot share one with other tests.
type postgresFixture struct {
	ctx     context.Context
	pool    *storage.Pool
	repo    Repository
	apps    appdomain.Repository
	keys    *security.KeySet
	issuer  issuerdomain.Issuer
	created int
}

func newPostgresFixture(t *testing.T) *postgresFixture {
	t.Helper()
	url := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	admin, err := migrations.OpenDB(url)
	if err != nil {
		t.Fatal(err)
	}
	database := "certificates_test_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if _, err := admin.ExecContext(ctx, "create database "+database); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "drop database if exists "+database+" with (force)"); err != nil {
			t.Errorf("drop test database: %v", err)
		}
		_ = admin.Close()
	})
	parsed, err := neturl.Parse(url)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Path = "/" + database
	db, err := migrations.OpenDB(parsed.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrations.NewRunner(migrations.DefaultDir).Up(ctx, db); err != nil {
		t.Fatal(err)
	}
	pool, err := storage.Open(ctx, storage.Config{URL: parsed.String()})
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
	f := &postgresFixture{ctx: ctx, pool: pool, repo: NewRepository(pool), apps: appdomain.NewRepository(pool), keys: keys}

	issuers := issuerdomain.NewRepository(pool)
	f.issuer, err = issuers.Create(ctx, issuerdomain.CreateIssuerParams{Name: "letsencrypt", DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory", ContactEmail: "acme@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuers.CreateACMEAccount(ctx, issuerdomain.CreateACMEAccountParams{IssuerID: f.issuer.ID, Email: "acme@example.com", AccountURL: "https://acme-staging-v02.api.letsencrypt.org/acct/1", PrivateKeyPEMEncrypted: `{"version":"1"}`}); err != nil {
		t.Fatal(err)
	}
	if f.issuer, err = issuers.Update(ctx, f.issuer.ID, issuerdomain.UpdateIssuerParams{Status: storage.SetString(string(issuerdomain.StatusActive))}); err != nil {
		t.Fatal(err)
	}
	return f
}

// service returns a service whose write transactions come from db.
func (f *postgresFixture) service(db storage.Beginner, maxNewCertificatesPerDay int) *Service {
	return NewService(ServiceConfig{
		Repository:               f.repo,
		ApplicationReader:        f.apps,
		IssuerReader:             issuerdomain.NewRepository(f.pool),
		AuditRepository:          auditdomain.NewRepository(f.pool),
		KeySet:                   f.keys,
		Storage:                  db,
		MaxNewCertificatesPerDay: maxNewCertificatesPerDay,
	})
}

func (f *postgresFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(f.ctx, sql, args...); err != nil {
		t.Fatalf("%v in %s", err, sql)
	}
}

func (f *postgresFixture) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var count int
	if err := f.pool.QueryRow(f.ctx, sql, args...).Scan(&count); err != nil {
		t.Fatalf("%v in %s", err, sql)
	}
	return count
}

// application creates an application that may request every name below
// example.com from the issuer.
func (f *postgresFixture) application(t *testing.T, name string) appdomain.Application {
	t.Helper()
	app, err := f.apps.Create(f.ctx, appdomain.CreateApplicationParams{Name: name, DisplayName: name})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.apps.AddDomainScope(f.ctx, appdomain.AddDomainScopeParams{ApplicationID: app.ID, Value: "*.example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.apps.AddApplicationIssuer(f.ctx, appdomain.AddApplicationIssuerParams{ApplicationID: app.ID, IssuerID: f.issuer.ID}); err != nil {
		t.Fatal(err)
	}
	return app
}

// user returns the actor of a request that a user sent with a session.
func (f *postgresFixture) user(t *testing.T, role userdomain.GlobalRole) Actor {
	t.Helper()
	id, err := storage.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := userdomain.NewRepository(f.pool).Create(f.ctx, userdomain.CreateUserParams{ID: id, Email: id + "@example.com", DisplayName: "User", GlobalRole: role}); err != nil {
		t.Fatal(err)
	}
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
	return Actor{ID: id, SessionID: session.ID, GlobalRole: role}
}

func (f *postgresFixture) grant(t *testing.T, app appdomain.Application, actor Actor, role appdomain.GrantRole) {
	t.Helper()
	if _, err := f.apps.UpsertGrant(f.ctx, appdomain.UpsertGrantParams{ApplicationID: app.ID, UserID: actor.ID, Role: role}); err != nil {
		t.Fatal(err)
	}
}

func (f *postgresFixture) nextName() string {
	f.created++
	return "n" + strconv.Itoa(f.created) + ".example.com"
}

func (f *postgresFixture) certificate(t *testing.T, app appdomain.Application) Certificate {
	t.Helper()
	cert, err := f.repo.CreateOrReuse(f.ctx, CreateOrReuseCertificateParams{ApplicationID: app.ID, IssuerID: f.issuer.ID, NormalizedSANs: []string{f.nextName()}})
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// issue gives the certificate a new valid version that expires at notAfter.
func (f *postgresFixture) issue(t *testing.T, cert Certificate, reason IssuanceReason, notAfter time.Time) CertificateVersion {
	t.Helper()
	version, err := f.repo.CreateIssuingVersion(f.ctx, CreateIssuingVersionParams{CertificateID: cert.ID, Reason: reason})
	if err != nil {
		t.Fatal(err)
	}
	key, err := f.keys.SealDatabaseValue([]byte("key of version "+version.ID), certificatePrivateKeyAAD(version.ID))
	if err != nil {
		t.Fatal(err)
	}
	version, err = f.repo.StoreMaterial(f.ctx, StoreMaterialParams{
		CertificateVersionID:   version.ID,
		CertPEM:                "leaf",
		ChainPEM:               "chain",
		FullchainPEM:           "leaf and chain",
		PrivateKeyPEMEncrypted: key,
		NotBefore:              time.Now().Add(-time.Hour),
		NotAfter:               notAfter,
		SerialNumber:           "01",
		FingerprintSHA256:      strings.Repeat("a", 64),
		KeyFingerprintSHA256:   strings.Repeat("b", 64),
		MaterialETag:           f.keys.MaterialETag(version.ID),
	})
	if err != nil {
		t.Fatal(err)
	}
	return version
}
