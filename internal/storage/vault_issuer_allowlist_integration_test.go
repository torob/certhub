package storage_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/issuers"
	"github.com/torob/certhub/internal/migrations"
	"github.com/torob/certhub/internal/storage"
)

const testVaultAuthEnvelope = `{"version":"1","alg":"AES-256-GCM","key_id":"default","nonce":"n","ciphertext":"c","aad_context":"a"}`

// TestVaultIssuersAndIssuerAllowlistWithPostgres checks migrations 00007 to
// 00009: the vault issuer columns and constraints, the trigger changes, the
// renamed revocation columns, and the application issuer allowlist.
func TestVaultIssuersAndIssuerAllowlistWithPostgres(t *testing.T) {
	url := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set; skipping vault issuer and allowlist integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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

	// inTx runs fn in a transaction that is always rolled back.
	inTx := func(t *testing.T, fn func(tx storage.Tx) error) error {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		return fn(tx)
	}
	createVault := func(tx storage.Tx, name string, status issuers.Status) (issuers.Issuer, error) {
		return issuers.NewRepository(tx).Create(ctx, issuers.CreateIssuerParams{
			Name: name, Type: issuers.TypeVault, Status: status, RenewalWindowSeconds: 1296000,
			Vault: &issuers.CreateVaultParams{Address: "https://vault-pki.example.com:8443", Mount: "torob-intermediates", Role: "leaf-example-com", AuthEncrypted: testVaultAuthEnvelope},
		})
	}

	t.Run("an active vault issuer needs no ACME account", func(t *testing.T) {
		if err := inTx(t, func(tx storage.Tx) error {
			repo := issuers.NewRepository(tx)
			issuer, err := createVault(tx, "pg_vault_active", issuers.StatusActive)
			if err != nil {
				return err
			}
			if issuer.Status != issuers.StatusActive || issuer.Vault == nil || issuer.Vault.AuthMount != "approle" || issuer.Vault.AuthUpdatedAt.IsZero() || issuer.DirectoryURL != "" {
				t.Fatalf("issuer = %#v", issuer)
			}
			sealed, err := repo.GetVaultAuthEncrypted(ctx, issuer.ID)
			if err != nil || sealed != testVaultAuthEnvelope {
				t.Fatalf("sealed credentials = %q, %v", sealed, err)
			}
			replacement := strings.Replace(testVaultAuthEnvelope, `"c"`, `"d"`, 1)
			if _, err := repo.ReplaceVaultAuth(ctx, issuer.ID, replacement); err != nil {
				return err
			}
			if sealed, _ := repo.GetVaultAuthEncrypted(ctx, issuer.ID); sealed != replacement {
				t.Fatalf("credentials were not replaced: %q", sealed)
			}
			updated, err := repo.Update(ctx, issuer.ID, issuers.UpdateIssuerParams{
				VaultAddress: storage.SetString("https://vault-pki-2.example.com:8443"),
				Status:       storage.SetString(string(issuers.StatusDisabled)),
			})
			if err != nil {
				return err
			}
			if updated.Vault.Address != "https://vault-pki-2.example.com:8443" {
				t.Fatalf("address = %q", updated.Vault.Address)
			}
			// Re-activation must not ask for an ACME account.
			_, err = repo.Update(ctx, issuer.ID, issuers.UpdateIssuerParams{Status: storage.SetString(string(issuers.StatusActive))})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("database constraints refuse invalid issuers", func(t *testing.T) {
		for name, statement := range map[string]string{
			"vault with directory_url": `insert into issuers (id, name, type, directory_url, status, renewal_window_seconds, vault_address, vault_mount, vault_role, vault_auth_mount, vault_auth_encrypted, vault_auth_updated_at)
				values (gen_random_uuid(), 'pg_bad_vault_1', 'vault', 'https://acme.example.com/dir', 'disabled', 1296000, 'https://v.example.com', 'm', 'r', 'approle', '{"a":1}', now())`,
			"default vault": `insert into issuers (id, name, type, is_default, status, renewal_window_seconds, vault_address, vault_mount, vault_role, vault_auth_mount, vault_auth_encrypted, vault_auth_updated_at)
				values (gen_random_uuid(), 'pg_bad_vault_2', 'vault', true, 'disabled', 1296000, 'https://v.example.com', 'm', 'r', 'approle', '{"a":1}', now())`,
			"vault without credentials": `insert into issuers (id, name, type, status, renewal_window_seconds, vault_address, vault_mount, vault_role, vault_auth_mount)
				values (gen_random_uuid(), 'pg_bad_vault_3', 'vault', 'disabled', 1296000, 'https://v.example.com', 'm', 'r', 'approle')`,
			"mount with a path": `insert into issuers (id, name, type, status, renewal_window_seconds, vault_address, vault_mount, vault_role, vault_auth_mount, vault_auth_encrypted, vault_auth_updated_at)
				values (gen_random_uuid(), 'pg_bad_vault_4', 'vault', 'disabled', 1296000, 'https://v.example.com', 'pki/int', 'r', 'approle', '{"a":1}', now())`,
			"plain http address": `insert into issuers (id, name, type, status, renewal_window_seconds, vault_address, vault_mount, vault_role, vault_auth_mount, vault_auth_encrypted, vault_auth_updated_at)
				values (gen_random_uuid(), 'pg_bad_vault_5', 'vault', 'disabled', 1296000, 'http://v.example.com', 'm', 'r', 'approle', '{"a":1}', now())`,
			"acme without contact email": `insert into issuers (id, name, type, directory_url, status)
				values (gen_random_uuid(), 'pg_bad_acme_1', 'acme', 'https://acme.example.com/dir', 'disabled')`,
			"acme with vault fields": `insert into issuers (id, name, type, directory_url, contact_email, status, vault_mount)
				values (gen_random_uuid(), 'pg_bad_acme_2', 'acme', 'https://acme.example.com/dir', 'ops@example.com', 'disabled', 'm')`,
			"unknown type": `insert into issuers (id, name, type, status) values (gen_random_uuid(), 'pg_bad_type', 'step_ca', 'disabled')`,
			"active acme without account": `insert into issuers (id, name, type, directory_url, contact_email, status)
				values (gen_random_uuid(), 'pg_bad_acme_3', 'acme', 'https://acme.example.com/dir', 'ops@example.com', 'active')`,
		} {
			err := inTx(t, func(tx storage.Tx) error {
				_, err := tx.Exec(ctx, statement)
				return err
			})
			if err == nil {
				t.Fatalf("%s: the database accepted an invalid issuer", name)
			}
		}
	})

	t.Run("vault mount is immutable", func(t *testing.T) {
		err := inTx(t, func(tx storage.Tx) error {
			issuer, err := createVault(tx, "pg_vault_immutable", issuers.StatusDisabled)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, `update issuers set vault_mount = 'other' where id = $1`, issuer.ID)
			return err
		})
		// The trigger raises an exception (SQLSTATE P0001); the storage layer
		// does not pass the message text on.
		if err == nil || !strings.Contains(err.Error(), "P0001") {
			t.Fatalf("vault_mount update: err = %v", err)
		}
	})

	t.Run("vault role is mutable", func(t *testing.T) {
		if err := inTx(t, func(tx storage.Tx) error {
			issuer, err := createVault(tx, "pg_vault_role_change", issuers.StatusDisabled)
			if err != nil {
				return err
			}
			repo := issuers.NewRepository(tx)
			locked, err := repo.GetForUpdate(ctx, issuer.ID)
			if err != nil {
				return err
			}
			updated, err := repo.Update(ctx, issuer.ID, issuers.UpdateIssuerParams{VaultRole: storage.SetString(locked.Vault.Role + "-v2")})
			if err != nil {
				return err
			}
			if updated.Vault.Role != locked.Vault.Role+"-v2" || updated.Vault.Mount != locked.Vault.Mount {
				t.Fatalf("updated vault = %#v, before %#v", updated.Vault, locked.Vault)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("revocation columns use the issuer_revocation names", func(t *testing.T) {
		if err := inTx(t, func(tx storage.Tx) error {
			_, err := tx.Exec(ctx, `select issuer_revocation_status, issuer_revocation_attempts, issuer_revoked_at, issuer_revocation_failure_code, issuer_revocation_failure_message from certificate_versions limit 0`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("issuer allowlist", func(t *testing.T) {
		if err := inTx(t, func(tx storage.Tx) error {
			appRepo := applications.NewRepository(tx)
			app, err := appRepo.Create(ctx, applications.CreateApplicationParams{Name: "pg_allowlist_app", DisplayName: "Allowlist App"})
			if err != nil {
				return err
			}
			vault, err := createVault(tx, "pg_vault_allowlist", issuers.StatusActive)
			if err != nil {
				return err
			}
			other, err := createVault(tx, "pg_vault_other", issuers.StatusActive)
			if err != nil {
				return err
			}
			if allowed, err := appRepo.ApplicationIssuerAllowed(ctx, app.ID, vault.ID); err != nil || allowed {
				t.Fatalf("issuer allowed before the entry: %v %v", allowed, err)
			}
			entry, err := appRepo.AddApplicationIssuer(ctx, applications.AddApplicationIssuerParams{ApplicationID: app.ID, IssuerID: vault.ID})
			if err != nil {
				return err
			}
			if entry.IssuerName != "pg_vault_allowlist" || entry.IssuerType != "vault" {
				t.Fatalf("entry = %#v", entry)
			}
			if allowed, _ := appRepo.ApplicationIssuerAllowed(ctx, app.ID, vault.ID); !allowed {
				t.Fatal("issuer not allowed after the entry")
			}
			if allowed, _ := appRepo.ApplicationIssuerAllowed(ctx, app.ID, other.ID); allowed {
				t.Fatal("another issuer is allowed")
			}
			list, err := appRepo.ListApplicationIssuers(ctx, app.ID, storage.ListOptions{})
			if err != nil || len(list) != 1 {
				t.Fatalf("list = %#v, %v", list, err)
			}
			// The system application is always allowed.
			var systemID string
			if err := tx.QueryRow(ctx, `select id from applications where system_kind = 'certhub_server'`).Scan(&systemID); err == nil {
				if allowed, _ := appRepo.ApplicationIssuerAllowed(ctx, systemID, other.ID); !allowed {
					t.Fatal("the certhub_server system application must be exempt")
				}
			}
			// Deleting the application removes its allowlist by cascade.
			if _, err := appRepo.DeleteApplication(ctx, app.ID); err != nil {
				return err
			}
			var remaining int
			if err := tx.QueryRow(ctx, `select count(*) from application_issuers where application_id = $1`, app.ID).Scan(&remaining); err != nil {
				return err
			}
			if remaining != 0 {
				t.Fatalf("allowlist rows after delete = %d", remaining)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		// A duplicate entry is a conflict.
		err := inTx(t, func(tx storage.Tx) error {
			appRepo := applications.NewRepository(tx)
			app, err := appRepo.Create(ctx, applications.CreateApplicationParams{Name: "pg_allowlist_dup", DisplayName: "Allowlist Dup"})
			if err != nil {
				t.Fatal(err)
			}
			vault, err := createVault(tx, "pg_vault_dup", issuers.StatusActive)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := appRepo.AddApplicationIssuer(ctx, applications.AddApplicationIssuerParams{ApplicationID: app.ID, IssuerID: vault.ID}); err != nil {
				t.Fatal(err)
			}
			_, err = appRepo.AddApplicationIssuer(ctx, applications.AddApplicationIssuerParams{ApplicationID: app.ID, IssuerID: vault.ID})
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "23505") {
			t.Fatalf("duplicate entry: err = %v", err)
		}
	})
}
