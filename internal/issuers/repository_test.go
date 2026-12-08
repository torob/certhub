package issuers

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/storage"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestCreateIssuerNormalizesEmailAndDefaultsDisabled(t *testing.T) {
	now := time.Now()
	db := &fakeDB{row: fakeRow{values: issuerRowValues(now, "admin@example.com", string(StatusDisabled))}}
	repo := NewRepository(db)
	issuer, err := repo.Create(context.Background(), CreateIssuerParams{
		ID:           "12345678-1234-4234-9234-123456789abc",
		Name:         "letsencrypt_staging",
		DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
		ContactEmail: "ADMIN@Example.COM",
	})
	if err != nil {
		t.Fatal(err)
	}
	if issuer.ContactEmail != "admin@example.com" || issuer.Status != StatusDisabled {
		t.Fatalf("issuer = %#v", issuer)
	}
	if strings.Contains(db.query, "ADMIN@Example.COM") {
		t.Fatalf("query contains unsanitized email: %s", db.query)
	}
	if db.args[5] != string(StatusDisabled) || *db.args[7].(*string) != "admin@example.com" {
		t.Fatalf("args = %#v", db.args)
	}
	for i := 8; i <= 12; i++ {
		if v, ok := db.args[i].(*string); !ok || v != nil {
			t.Fatalf("acme issuer arg %d must be a nil vault field: %#v", i, db.args[i])
		}
	}
}

const testVaultAuthEnvelope = `{"version":"1","alg":"AES-256-GCM","key_id":"default","nonce":"n","ciphertext":"c","aad_context":"a"}`

func validVaultCreateParams() CreateIssuerParams {
	return CreateIssuerParams{
		ID:                   "12345678-1234-4234-9234-123456789abc",
		Name:                 "torob_pki_trob_ir",
		Type:                 TypeVault,
		Status:               StatusActive,
		RenewalWindowSeconds: 1296000,
		Vault: &CreateVaultParams{
			Address:       "https://vault-pki.torob.ir:8443",
			Mount:         "torob-intermediates",
			Role:          "leaf-trob-ir",
			AuthEncrypted: testVaultAuthEnvelope,
		},
	}
}

func TestCreateVaultIssuerStoresVaultFieldsAndNoACMEFields(t *testing.T) {
	now := time.Now()
	db := &fakeDB{row: fakeRow{values: vaultIssuerRowValues(now)}}
	repo := NewRepository(db)
	issuer, err := repo.Create(context.Background(), validVaultCreateParams())
	if err != nil {
		t.Fatal(err)
	}
	if issuer.Type != TypeVault || issuer.Vault == nil || issuer.Vault.Role != "leaf-trob-ir" || issuer.DirectoryURL != "" || issuer.ContactEmail != "" {
		t.Fatalf("issuer = %#v", issuer)
	}
	if v := db.args[3].(*string); v != nil {
		t.Fatalf("directory_url arg = %v", *v)
	}
	if v := db.args[7].(*string); v != nil {
		t.Fatalf("contact_email arg = %v", *v)
	}
	want := []string{"https://vault-pki.torob.ir:8443", "torob-intermediates", "leaf-trob-ir", "approle", testVaultAuthEnvelope}
	for i, value := range want {
		if got := db.args[8+i].(*string); got == nil || *got != value {
			t.Fatalf("vault arg %d = %v, want %q", i, got, value)
		}
	}
	if db.args[5] != string(StatusActive) {
		t.Fatalf("a vault issuer can be created active: args = %#v", db.args)
	}
}

func TestCreateVaultIssuerRejectsInvalidFields(t *testing.T) {
	for name, mutate := range map[string]func(*CreateIssuerParams){
		"default":                func(p *CreateIssuerParams) { p.IsDefault = true },
		"directory url":          func(p *CreateIssuerParams) { p.DirectoryURL = "https://acme.example.com/dir" },
		"contact email":          func(p *CreateIssuerParams) { p.ContactEmail = "ops@example.com" },
		"missing renewal window": func(p *CreateIssuerParams) { p.RenewalWindowSeconds = 0 },
		"short renewal window":   func(p *CreateIssuerParams) { p.RenewalWindowSeconds = 3600 },
		"missing vault fields":   func(p *CreateIssuerParams) { p.Vault = nil },
		"plain http address":     func(p *CreateIssuerParams) { p.Vault.Address = "http://vault.example.com" },
		"loopback address":       func(p *CreateIssuerParams) { p.Vault.Address = "https://127.0.0.1:8200" },
		"mount with a path":      func(p *CreateIssuerParams) { p.Vault.Mount = "pki/int" },
		"role with a path":       func(p *CreateIssuerParams) { p.Vault.Role = "../sys" },
		"auth mount with a path": func(p *CreateIssuerParams) { p.Vault.AuthMount = "auth/approle" },
		"credentials not sealed": func(p *CreateIssuerParams) { p.Vault.AuthEncrypted = "role-id:secret-id" },
	} {
		t.Run(name, func(t *testing.T) {
			db := &fakeDB{}
			params := validVaultCreateParams()
			mutate(&params)
			if _, err := NewRepository(db).Create(context.Background(), params); err == nil {
				t.Fatal("invalid vault issuer was accepted")
			}
			if db.query != "" {
				t.Fatalf("invalid vault issuer reached the database: %s", db.query)
			}
		})
	}
}

func TestCreateACMEIssuerRejectsVaultFields(t *testing.T) {
	_, err := NewRepository(&fakeDB{}).Create(context.Background(), CreateIssuerParams{
		ID:           "12345678-1234-4234-9234-123456789abc",
		Name:         "letsencrypt_staging",
		DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
		ContactEmail: "admin@example.com",
		Vault:        &CreateVaultParams{Address: "https://vault.example.com", Mount: "pki", Role: "r", AuthEncrypted: testVaultAuthEnvelope},
	})
	if err == nil {
		t.Fatal("acme issuer with vault fields was accepted")
	}
}

func TestIssuerQueriesNeverSelectVaultCredentials(t *testing.T) {
	for _, query := range []string{issuerSelectColumnsSQL(), issuerReturningSQL()} {
		if strings.Contains(query, "vault_auth_encrypted") {
			t.Fatalf("issuer query reads the vault credentials: %s", query)
		}
	}
}

func TestReplaceVaultAuthOnlyTouchesVaultIssuers(t *testing.T) {
	db := &fakeDB{row: fakeRow{values: vaultIssuerRowValues(time.Now())}}
	if _, err := NewRepository(db).ReplaceVaultAuth(context.Background(), "12345678-1234-4234-9234-123456789abc", testVaultAuthEnvelope); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(db.query, "type = 'vault'") || !strings.Contains(db.query, "vault_auth_updated_at = now()") {
		t.Fatalf("query = %s", db.query)
	}
	if _, err := NewRepository(&fakeDB{}).ReplaceVaultAuth(context.Background(), "12345678-1234-4234-9234-123456789abc", "plain"); err == nil {
		t.Fatal("an unsealed credential was accepted")
	}
}

func TestCreateIssuerRejectsActiveWithoutAccount(t *testing.T) {
	repo := NewRepository(&fakeDB{})
	_, err := repo.Create(context.Background(), CreateIssuerParams{
		ID:           "12345678-1234-4234-9234-123456789abc",
		Name:         "letsencrypt_production",
		DirectoryURL: "https://acme-v02.api.letsencrypt.org/directory",
		Status:       StatusActive,
		ContactEmail: "admin@example.com",
	})
	if err == nil {
		t.Fatalf("active issuer without account was accepted")
	}
}

func TestUpdateIssuerOnlyTouchesMutableColumns(t *testing.T) {
	now := time.Now()
	db := &fakeDB{row: fakeRow{values: issuerRowValues(now, "ops@example.com", string(StatusDisabled))}}
	repo := NewRepository(db)
	_, err := repo.Update(context.Background(), "12345678-1234-4234-9234-123456789abc", UpdateIssuerParams{
		IsDefault:            storage.SetBool(true),
		RenewalWindowSeconds: storage.SetInt(1209600),
		ContactEmail:         storage.SetString("OPS@Example.COM"),
	})
	if err != nil {
		t.Fatal(err)
	}
	setClause := strings.Split(db.query, "where id")[0]
	for _, forbidden := range []string{"name =", "type =", "directory_url =", "vault_mount ="} {
		if strings.Contains(setClause, forbidden) {
			t.Fatalf("immutable column appeared in update: %s", db.query)
		}
	}
	if db.args[0] != true || db.args[1] != 1209600 || db.args[2] != "ops@example.com" {
		t.Fatalf("args = %#v", db.args)
	}
}

func TestUpdateIssuerChangesVaultRoleButNeverVaultMount(t *testing.T) {
	now := time.Now()
	db := &fakeDB{row: fakeRow{values: issuerRowValues(now, "ops@example.com", string(StatusDisabled))}}
	repo := NewRepository(db)
	if _, err := repo.Update(context.Background(), "12345678-1234-4234-9234-123456789abc", UpdateIssuerParams{
		VaultRole: storage.SetString("leaf-trob-ir-v2"),
	}); err != nil {
		t.Fatal(err)
	}
	setClause := strings.Split(db.query, "where id")[0]
	if !strings.Contains(setClause, "vault_role = $1") || strings.Contains(setClause, "vault_mount =") {
		t.Fatalf("update query = %s", db.query)
	}
	if db.args[0] != "leaf-trob-ir-v2" {
		t.Fatalf("args = %#v", db.args)
	}
	for name, role := range map[string]storage.OptionalString{
		"path":  storage.SetString("leaf/other"),
		"empty": storage.SetString(""),
		"null":  {Set: true},
	} {
		if _, err := repo.Update(context.Background(), "12345678-1234-4234-9234-123456789abc", UpdateIssuerParams{VaultRole: role}); err == nil {
			t.Fatalf("%s role was accepted", name)
		}
	}
}

func TestGetIssuerForUpdateLocksTheIssuerRow(t *testing.T) {
	now := time.Now()
	db := &fakeDB{row: fakeRow{values: issuerRowValues(now, "ops@example.com", string(StatusActive))}}
	repo := NewRepository(db)
	if _, err := repo.GetForUpdate(context.Background(), "12345678-1234-4234-9234-123456789abc"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(strings.TrimSpace(db.query), "for update of i") {
		t.Fatalf("query = %s", db.query)
	}
	if _, err := repo.GetForUpdate(context.Background(), "not-a-uuid"); err == nil {
		t.Fatal("invalid issuer ID was accepted")
	}
}

func TestCreateACMEAccountStoresEncryptedPrivateKey(t *testing.T) {
	now := time.Now()
	db := &fakeDB{row: fakeRow{values: acmeAccountRowValues(now, `{"kid":"key"}`, string(ACMEAccountStatusActive))}}
	repo := NewRepository(db)
	account, err := repo.CreateACMEAccount(context.Background(), CreateACMEAccountParams{
		ID:                     "12345678-1234-4234-9234-123456789abc",
		IssuerID:               "22345678-1234-4234-9234-123456789abc",
		Email:                  "ACME@Example.COM",
		AccountURL:             "https://acme.example.com/acct/1",
		PrivateKeyPEMEncrypted: `{"kid":"key"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if account.Email != "acme@example.com" || account.PrivateKeyPEMEncrypted != `{"kid":"key"}` {
		t.Fatalf("account = %#v", account)
	}
	if db.args[4] != `{"kid":"key"}` {
		t.Fatalf("args = %#v", db.args)
	}
}

type fakeDB struct {
	query string
	args  []any
	row   pgx.Row
}

func (f *fakeDB) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.NewCommandTag("UPDATE 1"), nil
}

func (f *fakeDB) QueryRow(_ context.Context, query string, args ...any) pgx.Row {
	f.query = query
	f.args = args
	if f.row != nil {
		return f.row
	}
	return fakeRow{err: pgx.ErrNoRows}
}

func (f *fakeDB) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("not implemented")
}

type fakeRow struct {
	values []any
	err    error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != len(r.values) {
		return errors.New("scan destination count mismatch")
	}
	for i := range dest {
		switch d := dest[i].(type) {
		case *string:
			*d = r.values[i].(string)
		case *bool:
			*d = r.values[i].(bool)
		case *int:
			*d = r.values[i].(int)
		case *int64:
			*d = r.values[i].(int64)
		case *time.Time:
			*d = r.values[i].(time.Time)
		case *sql.NullString:
			if r.values[i] == nil {
				*d = sql.NullString{}
			} else {
				*d = sql.NullString{String: r.values[i].(string), Valid: true}
			}
		case *sql.NullTime:
			if r.values[i] == nil {
				*d = sql.NullTime{}
			} else {
				*d = sql.NullTime{Time: r.values[i].(time.Time), Valid: true}
			}
		default:
			return errors.New("unsupported scan target")
		}
	}
	return nil
}

func issuerRowValues(now time.Time, email, status string) []any {
	return []any{
		"12345678-1234-4234-9234-123456789abc",
		"letsencrypt_staging",
		string(TypeACME),
		"https://acme-staging-v02.api.letsencrypt.org/directory",
		false,
		status,
		2592000,
		email,
		now,
		now,
		int64(0),
		false,
		nil, nil, nil, nil, nil,
		int64(0),
	}
}

func vaultIssuerRowValues(now time.Time) []any {
	return []any{
		"12345678-1234-4234-9234-123456789abc",
		"torob_pki_trob_ir",
		string(TypeVault),
		nil,
		false,
		string(StatusActive),
		1296000,
		nil,
		now,
		now,
		int64(0),
		false,
		"https://vault-pki.torob.ir:8443", "torob-intermediates", "leaf-trob-ir", "approle", now,
		int64(2),
	}
}

func acmeAccountRowValues(now time.Time, encryptedKey, status string) []any {
	return []any{
		"12345678-1234-4234-9234-123456789abc",
		"22345678-1234-4234-9234-123456789abc",
		"acme@example.com",
		"https://acme.example.com/acct/1",
		encryptedKey,
		status,
		now,
		now,
	}
}
