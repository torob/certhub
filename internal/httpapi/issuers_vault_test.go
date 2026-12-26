package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/auth"
	issuerdomain "github.com/torob/certhub/internal/issuers"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/vaultpki"
)

const (
	httpVaultRoleIDCanary   = "ROLE-ID-HTTP-CANARY"
	httpVaultSecretIDCanary = "SECRET-ID-HTTP-CANARY"
)

type httpIssuerStore struct {
	now       time.Time
	issuer    issuerdomain.Issuer
	vaultAuth string
	replaced  int
}

func (s *httpIssuerStore) Create(_ context.Context, params issuerdomain.CreateIssuerParams) (issuerdomain.Issuer, error) {
	s.issuer = issuerdomain.Issuer{
		ID: params.ID, Name: params.Name, Type: params.Type, Status: params.Status,
		RenewalWindowSeconds: params.RenewalWindowSeconds, CreatedAt: s.now, UpdatedAt: s.now,
	}
	if params.Vault != nil {
		s.vaultAuth = params.Vault.AuthEncrypted
		s.issuer.Vault = &issuerdomain.VaultConfig{Address: params.Vault.Address, Mount: params.Vault.Mount, Role: params.Vault.Role, AuthMount: params.Vault.AuthMount, AuthUpdatedAt: s.now}
	}
	return s.issuer, nil
}

func (s *httpIssuerStore) Get(context.Context, string) (issuerdomain.Issuer, error) {
	return s.issuer, nil
}

func (s *httpIssuerStore) GetByName(context.Context, string) (issuerdomain.Issuer, error) {
	return issuerdomain.Issuer{}, storage.ErrNoRows
}

// GetForUpdate returns a copy, like the real repository: Update changes
// s.issuer.Vault in place.
func (s *httpIssuerStore) GetForUpdate(context.Context, string) (issuerdomain.Issuer, error) {
	out := s.issuer
	if s.issuer.Vault != nil {
		vault := *s.issuer.Vault
		out.Vault = &vault
	}
	return out, nil
}

func (s *httpIssuerStore) List(context.Context, issuerdomain.ListIssuersParams) ([]issuerdomain.Issuer, error) {
	return []issuerdomain.Issuer{s.issuer}, nil
}

func (s *httpIssuerStore) Count(context.Context, issuerdomain.ListIssuersParams) (int64, error) {
	return 1, nil
}

func (s *httpIssuerStore) Update(_ context.Context, _ string, params issuerdomain.UpdateIssuerParams) (issuerdomain.Issuer, error) {
	if params.VaultAddress.Set {
		s.issuer.Vault.Address = *params.VaultAddress.Value
	}
	if params.VaultRole.Set {
		s.issuer.Vault.Role = *params.VaultRole.Value
	}
	return s.issuer, nil
}

func (s *httpIssuerStore) EnsureACMEAccount(context.Context, issuerdomain.CreateACMEAccountParams) (issuerdomain.ACMEAccount, error) {
	return issuerdomain.ACMEAccount{}, nil
}

func (s *httpIssuerStore) GetVaultAuthEncrypted(context.Context, string) (string, error) {
	if s.vaultAuth == "" {
		return "", storage.ErrNoRows
	}
	return s.vaultAuth, nil
}

func (s *httpIssuerStore) ReplaceVaultAuth(_ context.Context, _ string, encrypted string) (issuerdomain.Issuer, error) {
	s.vaultAuth = encrypted
	s.replaced++
	return s.issuer, nil
}

type httpFakeVault struct {
	rejected bool
	logins   int
}

func (f *httpFakeVault) Login(context.Context, string, string, vaultpki.Credentials) (vaultpki.Token, error) {
	f.logins++
	if f.rejected {
		return vaultpki.Token{}, &vaultpki.Error{Op: vaultpki.OpLogin, StatusCode: http.StatusBadRequest}
	}
	return vaultpki.Token{}, nil
}

func (f *httpFakeVault) RevokeSelf(context.Context, string, vaultpki.Token) error { return nil }

func vaultIssuerTestHandler(t *testing.T, store *httpIssuerStore, vault *httpFakeVault) (http.Handler, string) {
	t.Helper()
	keys := testKeySet(t)
	user := fakeUser()
	userToken := auth.UserAccessTokenPrefix + strings.Repeat("V", 43)
	authSvc := auth.NewService(auth.ServiceConfig{
		AuthRepository: &identityFakeAuthRepo{session: auth.Session{
			ID:               "52345678-1234-4234-9234-123456789abc",
			UserID:           user.ID,
			AuthMethod:       auth.AuthMethodPassword,
			AccessTokenHash:  keys.HashToken(userToken),
			Status:           auth.SessionStatusActive,
			AccessExpiresAt:  time.Now().Add(time.Minute),
			SessionExpiresAt: time.Now().Add(time.Hour),
		}},
		UserRepository:  &identityFakeUserRepo{user: user},
		AuditRepository: identityFakeAudit{},
		KeySet:          keys,
		Config:          testConfig(t, "").Auth,
	})
	issuerSvc := issuerdomain.NewService(issuerdomain.ServiceConfig{
		Repository:         store,
		AuditRepository:    identityFakeAudit{},
		VaultAuthenticator: vault,
		KeySet:             keys,
	})
	return New(testConfig(t, ""), WithIdentityServices(authSvc, nil), WithIssuerService(issuerSvc)).Handler(), userToken
}

func serveJSON(handler http.Handler, token, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

const vaultIssuerCreateBody = `{
	"name":"torob_pki_trob_ir",
	"type":"vault",
	"status":"active",
	"renewal_window_seconds":1296000,
	"vault":{
		"address":"https://vault-pki.torob.ir:8443",
		"mount":"torob-intermediates",
		"role":"leaf-trob-ir",
		"auth":{"role_id":"` + httpVaultRoleIDCanary + `","secret_id":"` + httpVaultSecretIDCanary + `"}
	}
}`

func TestCreateVaultIssuerResponseIsWriteOnlyForCredentials(t *testing.T) {
	store := &httpIssuerStore{now: time.Now().UTC()}
	vault := &httpFakeVault{}
	handler, token := vaultIssuerTestHandler(t, store, vault)
	rec := serveJSON(handler, token, http.MethodPost, "/v1/issuers", vaultIssuerCreateBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	for _, canary := range []string{httpVaultRoleIDCanary, httpVaultSecretIDCanary, "role_id", "secret_id", store.vaultAuth} {
		if strings.Contains(rec.Body.String(), canary) {
			t.Fatalf("response leaks %q: %s", canary, rec.Body.String())
		}
	}
	if strings.Contains(store.vaultAuth, httpVaultSecretIDCanary) || vault.logins != 1 {
		t.Fatalf("credentials not sealed or login not tested (logins=%d)", vault.logins)
	}
	var body struct {
		Issuer map[string]any `json:"issuer"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if _, ok := body.Issuer["directory_url"]; ok {
		t.Fatalf("vault issuer response has directory_url: %s", rec.Body.String())
	}
	vaultJSON, _ := body.Issuer["vault"].(map[string]any)
	authJSON, _ := vaultJSON["auth"].(map[string]any)
	if vaultJSON["mount"] != "torob-intermediates" || vaultJSON["role"] != "leaf-trob-ir" || authJSON["mount"] != "approle" || authJSON["updated_at"] == nil {
		t.Fatalf("vault fields = %#v", vaultJSON)
	}
}

func TestCreateVaultIssuerRefusesInvalidBodies(t *testing.T) {
	for name, body := range map[string]string{
		"acme fields on vault":   `{"name":"v","type":"vault","renewal_window_seconds":1296000,"directory_url":"https://acme.example/dir","vault":{"address":"https://v.example","mount":"m","role":"r","auth":{"role_id":"a","secret_id":"b"}}}`,
		"default vault":          `{"name":"v","type":"vault","default":true,"renewal_window_seconds":1296000,"vault":{"address":"https://v.example","mount":"m","role":"r","auth":{"role_id":"a","secret_id":"b"}}}`,
		"no renewal window":      `{"name":"v","type":"vault","vault":{"address":"https://v.example","mount":"m","role":"r","auth":{"role_id":"a","secret_id":"b"}}}`,
		"no secret id":           `{"name":"v","type":"vault","renewal_window_seconds":1296000,"vault":{"address":"https://v.example","mount":"m","role":"r","auth":{"role_id":"a"}}}`,
		"unknown vault field":    `{"name":"v","type":"vault","renewal_window_seconds":1296000,"vault":{"address":"https://v.example","mount":"m","role":"r","issuer_ref":"x","auth":{"role_id":"a","secret_id":"b"}}}`,
		"vault fields on acme":   `{"name":"a","type":"acme","directory_url":"https://acme.example/dir","contact_email":"ops@example.com","vault":{"address":"https://v.example"}}`,
		"unknown issuer type":    `{"name":"a","type":"step_ca"}`,
		"vault without the body": `{"name":"v","type":"vault","renewal_window_seconds":1296000}`,
	} {
		t.Run(name, func(t *testing.T) {
			vault := &httpFakeVault{}
			handler, token := vaultIssuerTestHandler(t, &httpIssuerStore{now: time.Now().UTC()}, vault)
			rec := serveJSON(handler, token, http.MethodPost, "/v1/issuers", body)
			if rec.Code != http.StatusBadRequest || vault.logins != 0 {
				t.Fatalf("status = %d logins = %d body = %s", rec.Code, vault.logins, rec.Body.String())
			}
		})
	}
}

func TestCreateVaultIssuerRejectedLoginIsInvalidRequest(t *testing.T) {
	handler, token := vaultIssuerTestHandler(t, &httpIssuerStore{now: time.Now().UTC()}, &httpFakeVault{rejected: true})
	rec := serveJSON(handler, token, http.MethodPost, "/v1/issuers", vaultIssuerCreateBody)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Vault refused the AppRole login") {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestPatchVaultIssuerFields(t *testing.T) {
	store := &httpIssuerStore{now: time.Now().UTC()}
	vault := &httpFakeVault{}
	handler, token := vaultIssuerTestHandler(t, store, vault)
	if rec := serveJSON(handler, token, http.MethodPost, "/v1/issuers", vaultIssuerCreateBody); rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	path := "/v1/issuers/" + store.issuer.ID
	for name, body := range map[string]string{
		"immutable mount":     `{"vault":{"mount":"other"}}`,
		"role with a slash":   `{"vault":{"role":"leaf/other"}}`,
		"empty role":          `{"vault":{"role":""}}`,
		"role not string":     `{"vault":{"role":1}}`,
		"role id alone":       `{"vault":{"auth":{"role_id":"new"}}}`,
		"secret id alone":     `{"vault":{"auth":{"secret_id":"new"}}}`,
		"unknown auth field":  `{"vault":{"auth":{"token":"x"}}}`,
		"empty vault object":  `{"vault":{}}`,
		"default true":        `{"default":true}`,
		"contact email":       `{"contact_email":"ops@example.com"}`,
		"plain http address":  `{"vault":{"address":"http://vault.example.com"}}`,
		"empty credentials":   `{"vault":{"auth":{"role_id":"","secret_id":""}}}`,
		"address not string":  `{"vault":{"address":1}}`,
		"vault is not object": `{"vault":"x"}`,
	} {
		rec := serveJSON(handler, token, http.MethodPatch, path, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d body = %s", name, rec.Code, rec.Body.String())
		}
	}
	rec := serveJSON(handler, token, http.MethodPatch, path, `{"vault":{"auth":{"role_id":"new-role","secret_id":"NEW-SECRET-CANARY"}}}`)
	if rec.Code != http.StatusOK || store.replaced != 1 || strings.Contains(rec.Body.String(), "NEW-SECRET-CANARY") {
		t.Fatalf("replace credentials: status = %d replaced = %d body = %s", rec.Code, store.replaced, rec.Body.String())
	}
	rec = serveJSON(handler, token, http.MethodPatch, path, `{"vault":{"address":"https://vault-pki-2.torob.ir:8443"}}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "vault-pki-2.torob.ir") {
		t.Fatalf("address: status = %d body = %s", rec.Code, rec.Body.String())
	}
	logins := vault.logins
	rec = serveJSON(handler, token, http.MethodPatch, path, `{"vault":{"role":"leaf-other"}}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"role":"leaf-other"`) {
		t.Fatalf("role: status = %d body = %s", rec.Code, rec.Body.String())
	}
	if vault.logins != logins {
		t.Fatal("a role change alone must not call Vault")
	}
}
