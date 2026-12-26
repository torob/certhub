package selfcert

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/certificates"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/issuers"
	"github.com/torob/certhub/internal/migrations"
	"github.com/torob/certhub/internal/storage"
)

// savepointBeginner runs each write transaction of the service as a savepoint
// of the test transaction, so the test leaves no rows behind.
type savepointBeginner struct{ tx storage.Tx }

func (b savepointBeginner) Begin(ctx context.Context) (storage.Tx, error) {
	_, err := b.tx.Exec(ctx, "savepoint selfcert_sync")
	return savepointTx{b.tx}, err
}

type savepointTx struct{ storage.Tx }

func (s savepointTx) Commit(ctx context.Context) error {
	_, err := s.Exec(ctx, "release savepoint selfcert_sync")
	return err
}

func (s savepointTx) Rollback(ctx context.Context) error {
	_, err := s.Exec(ctx, "rollback to savepoint selfcert_sync")
	return err
}

// TestSyncOnceRefusesAStoredBadPairWithPostgres proves that the sync keeps the
// published pair and reports a failure when the newest stored pair is bad.
func TestSyncOnceRefusesAStoredBadPairWithPostgres(t *testing.T) {
	databaseURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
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
	defer pool.Close()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())

	issuerRepo := issuers.NewRepository(tx)
	issuer, err := issuerRepo.Create(ctx, issuers.CreateIssuerParams{Name: "selfcert_issuer", DirectoryURL: "https://acme.example.com/directory", ContactEmail: "selfcert@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuerRepo.CreateACMEAccount(ctx, issuers.CreateACMEAccountParams{IssuerID: issuer.ID, Email: "selfcert@example.com", AccountURL: "https://acme.example.com/acct/1", PrivateKeyPEMEncrypted: `{"version":"1"}`}); err != nil {
		t.Fatal(err)
	}
	if _, err := issuerRepo.Update(ctx, issuer.ID, issuers.UpdateIssuerParams{Status: storage.SetString(string(issuers.StatusActive))}); err != nil {
		t.Fatal(err)
	}
	keys, err := security.NewKeySet(bytes.Repeat([]byte{7}, security.RootKeySize))
	if err != nil {
		t.Fatal(err)
	}
	const hostname = "certhub.example.com"
	dir := t.TempDir()
	service := NewService(ServiceConfig{
		Runtime: RuntimeConfig{Enabled: true, Hostname: hostname, OutputDir: dir, Issuer: issuer.Name, KeyType: "ecdsa-p256"},
		DB:      tx,
		Storage: savepointBeginner{tx: tx},
		KeySet:  keys,
	})
	pending, err := service.SyncOnce(ctx)
	if !errors.Is(err, ErrMaterialPending) {
		t.Fatalf("first sync error = %v; want ErrMaterialPending", err)
	}

	certRepo := certificates.NewRepository(tx)
	seal := func(versionID, keyPEM string) string {
		t.Helper()
		sealed, err := keys.SealDatabaseValue([]byte(keyPEM), privateKeyAAD(versionID))
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	store := func(certPEM, keyPEM string) string {
		t.Helper()
		version, err := certRepo.CreateIssuingVersion(ctx, certificates.CreateIssuingVersionParams{CertificateID: pending.CertificateID, Reason: certificates.IssuanceReasonRenewal})
		if err != nil {
			t.Fatal(err)
		}
		material := testMaterial(hostname, certPEM, "")
		if _, err := certRepo.StoreMaterial(ctx, certificates.StoreMaterialParams{
			CertificateVersionID:   version.ID,
			CertPEM:                certPEM,
			ChainPEM:               certPEM,
			FullchainPEM:           certPEM,
			PrivateKeyPEMEncrypted: seal(version.ID, keyPEM),
			NotBefore:              time.Now().Add(-time.Hour),
			NotAfter:               time.Now().Add(90 * 24 * time.Hour),
			SerialNumber:           material.SerialNumber,
			FingerprintSHA256:      material.FingerprintSHA256,
			KeyFingerprintSHA256:   material.KeyFingerprintSHA256,
			MaterialETag:           material.MaterialETag,
		}); err != nil {
			t.Fatal(err)
		}
		return version.ID
	}
	goodCert, goodKey := generateTLSPEM(t, hostname)
	store(goodCert, goodKey)
	published, err := service.SyncOnce(ctx)
	if err != nil || !published.Published {
		t.Fatalf("sync of a good pair = %#v, %v", published, err)
	}

	// Give the next version the key of another certificate.
	badVersionID := store(generateTLSPEM(t, hostname))
	_, otherKey := generateTLSPEM(t, hostname)
	if _, err := tx.Exec(ctx, "update certificate_versions set private_key_pem = $2 where id = $1", badVersionID, seal(badVersionID, otherKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SyncOnce(ctx); err == nil || !strings.Contains(err.Error(), "does not match tls.key_file") {
		t.Fatalf("sync of a bad pair: error = %v", err)
	}
	if status := service.Status(); status.State != "failed" || status.ReadinessStatus() != "failed" {
		t.Fatalf("status = %s/%s; want failed", status.State, status.Reason)
	}
	if got := currentReleaseDir(dir); got != published.ReleaseDir {
		t.Fatalf("current = %q; want %q", got, published.ReleaseDir)
	}
	if live, err := os.ReadFile(filepath.Join(dir, "current", "fullchain.pem")); err != nil || string(live) != goodCert {
		t.Fatalf("the live certificate changed: %v", err)
	}
	var synced int
	if err := tx.QueryRow(ctx, "select count(*) from audit_events where action = 'server_self_certificate_synced' and scope_certificate_id = $1", pending.CertificateID).Scan(&synced); err != nil || synced != 1 {
		t.Fatalf("sync audit events = %d, %v; want 1", synced, err)
	}
}
