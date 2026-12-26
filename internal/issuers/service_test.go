package issuers

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/acme"
	"github.com/torob/certhub/internal/audit"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/users"
	"github.com/torob/certhub/internal/vaultpki"
)

func TestCreateIssuerCreatesEncryptedACMEAccountAndAuditsNoSecret(t *testing.T) {
	keys, err := security.NewKeySet(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	store := &issuerServiceStore{now: time.Now().UTC()}
	auditRepo := &issuerAuditStore{}
	service := NewService(ServiceConfig{
		Repository:      store,
		AuditRepository: auditRepo,
		AccountRegistrar: staticRegistrar{
			registration: acme.AccountRegistration{
				AccountURL:    "https://acme.example/acct/123",
				PrivateKeyPEM: []byte("SECRET-PRIVATE-KEY-CANARY"),
			},
		},
		KeySet: keys,
	})
	issuer, err := service.CreateIssuer(context.Background(), Actor{
		ID:         "12345678-1234-4234-9234-123456789abc",
		GlobalRole: users.GlobalRoleAdmin,
	}, CreateIssuerParams{
		Name:         "letsencrypt_staging",
		Type:         TypeACME,
		DirectoryURL: "https://acme.example/directory",
		IsDefault:    true,
		Status:       StatusActive,
		ContactEmail: "Platform@Example.COM",
	}, AuditContext{CorrelationID: "req-1"})
	if err != nil {
		t.Fatal(err)
	}
	if issuer.Status != StatusActive || !issuer.IsDefault || !issuer.ActiveACMEAccount {
		t.Fatalf("issuer = %#v", issuer)
	}
	if store.created.Status != StatusDisabled || store.created.IsDefault {
		t.Fatalf("issuer was not staged disabled before account creation: %#v", store.created)
	}
	if store.account.PrivateKeyPEMEncrypted == "" || strings.Contains(store.account.PrivateKeyPEMEncrypted, "SECRET-PRIVATE-KEY-CANARY") {
		t.Fatalf("private key was not encrypted: %s", store.account.PrivateKeyPEMEncrypted)
	}
	auditJSON, _ := json.Marshal(auditRepo.events)
	if strings.Contains(string(auditJSON), "SECRET-PRIVATE-KEY-CANARY") || strings.Contains(string(auditJSON), store.account.PrivateKeyPEMEncrypted) {
		t.Fatalf("audit leaked secret material: %s", auditJSON)
	}
}

func TestCreateIssuerWithSystemActorAuditsSystemIdentity(t *testing.T) {
	keys, err := security.NewKeySet(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	auditRepo := &issuerAuditStore{}
	service := NewService(ServiceConfig{
		Repository:      &issuerServiceStore{now: time.Now().UTC()},
		AuditRepository: auditRepo,
		AccountRegistrar: staticRegistrar{
			registration: acme.AccountRegistration{
				AccountURL:    "https://acme.example/acct/123",
				PrivateKeyPEM: []byte("SECRET-PRIVATE-KEY-CANARY"),
			},
		},
		KeySet: keys,
	})
	_, err = service.CreateIssuer(context.Background(), Actor{
		ID:         "12345678-1234-4234-9234-123456789abc",
		GlobalRole: users.GlobalRoleAdmin,
		System:     true,
	}, CreateIssuerParams{
		Name:         "letsencrypt_staging",
		Type:         TypeACME,
		DirectoryURL: "https://acme.example/directory",
		Status:       StatusActive,
		ContactEmail: "platform@example.com",
	}, AuditContext{CorrelationID: "bootstrap-create-issuer", Command: "certhub-server bootstrap create-issuer"})
	if err != nil {
		t.Fatal(err)
	}
	if len(auditRepo.events) == 0 {
		t.Fatalf("no audit events recorded")
	}
	event := auditRepo.events[len(auditRepo.events)-1]
	if event.IdentityType != audit.IdentityTypeSystem || event.IdentityID != nil {
		t.Fatalf("audit identity = %s %#v", event.IdentityType, event.IdentityID)
	}
	var metadata map[string]any
	if err := json.Unmarshal(event.Metadata, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata["command"] != "certhub-server bootstrap create-issuer" {
		t.Fatalf("metadata = %#v", metadata)
	}
}

func TestCreateACMEIssuerRegistersAccountBeforeTheFirstWrite(t *testing.T) {
	service, store, _, _ := newVaultIssuerService(t, &fakeVaultAuthenticator{})
	registrations := 0
	service.accounts = staticRegistrar{
		registration: acme.AccountRegistration{AccountURL: "https://acme.example/acct/123", PrivateKeyPEM: []byte("key")},
		onRegister: func(ctx context.Context, params acme.AccountRegistrationParams) {
			registrations++
			if store.createCalls != 0 {
				t.Fatal("the CA was called after the issuer was written")
			}
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > acmeRegistrationTimeout {
				t.Fatalf("registration deadline = %v, %v", deadline, ok)
			}
			if params.DirectoryURL != "https://acme.example/directory" || params.Email != "platform@example.com" {
				t.Fatalf("registration params = %#v", params)
			}
		},
	}
	issuer, err := service.CreateIssuer(context.Background(), adminActor(), acmeCreateParams(), AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if registrations != 1 || issuer.Status != StatusActive || store.account.IssuerID != issuer.ID || store.account.AccountURL != "https://acme.example/acct/123" {
		t.Fatalf("registrations = %d issuer = %#v account = %#v", registrations, issuer, store.account)
	}
}

func TestCreateACMEIssuerRefusesBeforeRegistration(t *testing.T) {
	for name, tt := range map[string]struct {
		mutate func(*CreateIssuerParams)
		actor  Actor
		want   error
	}{
		"taken name":            {mutate: func(p *CreateIssuerParams) { p.Name = "taken" }, actor: adminActor(), want: ErrConflict},
		"private directory url": {mutate: func(p *CreateIssuerParams) { p.DirectoryURL = "https://127.0.0.1/dir" }, actor: adminActor(), want: ErrInvalidRequest},
		"bad contact email":     {mutate: func(p *CreateIssuerParams) { p.ContactEmail = "platform" }, actor: adminActor(), want: ErrInvalidRequest},
		"bad status":            {mutate: func(p *CreateIssuerParams) { p.Status = "paused" }, actor: adminActor(), want: ErrInvalidRequest},
		"short renewal window":  {mutate: func(p *CreateIssuerParams) { p.RenewalWindowSeconds = 60 }, actor: adminActor(), want: ErrInvalidRequest},
		"vault fields":          {mutate: func(p *CreateIssuerParams) { p.Vault = &CreateVaultParams{} }, actor: adminActor(), want: ErrInvalidRequest},
		"not an admin":          {mutate: func(*CreateIssuerParams) {}, actor: Actor{ID: adminActor().ID, GlobalRole: users.GlobalRoleUser}, want: ErrForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			service, store, _, _ := newVaultIssuerService(t, &fakeVaultAuthenticator{})
			store.issuer.Name = "taken"
			service.accounts = staticRegistrar{onRegister: func(context.Context, acme.AccountRegistrationParams) {
				t.Fatal("the CA was called")
			}}
			params := acmeCreateParams()
			tt.mutate(&params)
			if _, err := service.CreateIssuer(context.Background(), tt.actor, params, AuditContext{}); err != tt.want {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if store.createCalls != 0 {
				t.Fatal("a refused issuer was stored")
			}
		})
	}
}

func TestCreateACMEIssuerStoresNothingWhenRegistrationFails(t *testing.T) {
	service, store, auditRepo, _ := newVaultIssuerService(t, &fakeVaultAuthenticator{})
	service.accounts = staticRegistrar{err: acme.ErrAccountRegistration}
	if _, err := service.CreateIssuer(context.Background(), adminActor(), acmeCreateParams(), AuditContext{}); err != ErrUpstreamDependency {
		t.Fatalf("err = %v", err)
	}
	if store.createCalls != 0 || len(auditRepo.events) != 0 {
		t.Fatalf("create calls = %d events = %d", store.createCalls, len(auditRepo.events))
	}
}

func acmeCreateParams() CreateIssuerParams {
	return CreateIssuerParams{
		Name:         "letsencrypt_staging",
		Type:         TypeACME,
		DirectoryURL: "https://acme.example/directory",
		ContactEmail: "Platform@Example.COM",
	}
}

type staticRegistrar struct {
	registration acme.AccountRegistration
	err          error
	onRegister   func(context.Context, acme.AccountRegistrationParams)
}

func (s staticRegistrar) RegisterOrReuseAccount(ctx context.Context, params acme.AccountRegistrationParams) (acme.AccountRegistration, error) {
	if s.onRegister != nil {
		s.onRegister(ctx, params)
	}
	return s.registration, s.err
}

type issuerServiceStore struct {
	now          time.Time
	issuer       Issuer
	created      CreateIssuerParams
	createCalls  int
	updateCalls  int
	updateErr    error
	account      CreateACMEAccountParams
	vaultAuth    string
	replacedAuth []string
	lockCalls    int
}

func (s *issuerServiceStore) Create(_ context.Context, params CreateIssuerParams) (Issuer, error) {
	s.created = params
	s.createCalls++
	if params.ID == "" {
		params.ID = "22345678-1234-4234-9234-123456789abc"
	}
	if err := validateCreateIssuer(&params); err != nil {
		return Issuer{}, err
	}
	s.issuer = Issuer{
		ID:                   params.ID,
		Name:                 params.Name,
		Type:                 params.Type,
		DirectoryURL:         params.DirectoryURL,
		IsDefault:            params.IsDefault,
		Status:               params.Status,
		RenewalWindowSeconds: params.RenewalWindowSeconds,
		ContactEmail:         strings.ToLower(params.ContactEmail),
		CreatedAt:            s.now,
		UpdatedAt:            s.now,
	}
	if params.Vault != nil {
		s.vaultAuth = params.Vault.AuthEncrypted
		s.issuer.Vault = &VaultConfig{Address: params.Vault.Address, Mount: params.Vault.Mount, Role: params.Vault.Role, AuthMount: params.Vault.AuthMount, AuthUpdatedAt: s.now}
	}
	return s.issuer, nil
}

func (s *issuerServiceStore) GetVaultAuthEncrypted(context.Context, string) (string, error) {
	if s.vaultAuth == "" {
		return "", storage.ErrNoRows
	}
	return s.vaultAuth, nil
}

func (s *issuerServiceStore) ReplaceVaultAuth(_ context.Context, _ string, encrypted string) (Issuer, error) {
	s.vaultAuth = encrypted
	s.replacedAuth = append(s.replacedAuth, encrypted)
	return s.issuer, nil
}

func (s *issuerServiceStore) Get(context.Context, string) (Issuer, error) { return s.issuer, nil }

func (s *issuerServiceStore) GetByName(_ context.Context, name string) (Issuer, error) {
	if s.issuer.Name != name {
		return Issuer{}, storage.ErrNoRows
	}
	return s.issuer, nil
}

// GetForUpdate returns a copy, like the real repository: Update changes
// s.issuer.Vault in place.
func (s *issuerServiceStore) GetForUpdate(context.Context, string) (Issuer, error) {
	s.lockCalls++
	out := s.issuer
	if s.issuer.Vault != nil {
		vault := *s.issuer.Vault
		out.Vault = &vault
	}
	return out, nil
}

func (s *issuerServiceStore) List(context.Context, ListIssuersParams) ([]Issuer, error) {
	return []Issuer{s.issuer}, nil
}

func (s *issuerServiceStore) Count(context.Context, ListIssuersParams) (int64, error) { return 1, nil }

func (s *issuerServiceStore) Update(_ context.Context, _ string, params UpdateIssuerParams) (Issuer, error) {
	s.updateCalls++
	if s.updateErr != nil {
		return Issuer{}, s.updateErr
	}
	if params.VaultAddress.Set {
		s.issuer.Vault.Address = *params.VaultAddress.Value
	}
	if params.VaultAuthMount.Set {
		s.issuer.Vault.AuthMount = *params.VaultAuthMount.Value
	}
	if params.VaultRole.Set {
		s.issuer.Vault.Role = *params.VaultRole.Value
	}
	if params.RenewalWindowSeconds.Set {
		s.issuer.RenewalWindowSeconds = params.RenewalWindowSeconds.Value
	}
	if params.ContactEmail.Set {
		s.issuer.ContactEmail = *params.ContactEmail.Value
	}
	if params.IsDefault.Set {
		s.issuer.IsDefault = params.IsDefault.Value
	}
	if params.Status.Set {
		s.issuer.Status = Status(*params.Status.Value)
	}
	s.issuer.ActiveACMEAccount = s.account.ID != ""
	return s.issuer, nil
}

func (s *issuerServiceStore) EnsureACMEAccount(_ context.Context, params CreateACMEAccountParams) (ACMEAccount, error) {
	s.account = params
	return ACMEAccount{
		ID:                     params.ID,
		IssuerID:               params.IssuerID,
		Email:                  params.Email,
		AccountURL:             params.AccountURL,
		PrivateKeyPEMEncrypted: params.PrivateKeyPEMEncrypted,
		Status:                 params.Status,
		CreatedAt:              s.now,
		UpdatedAt:              s.now,
	}, nil
}

type issuerAuditStore struct {
	events []audit.AppendEventParams
}

// Append fails like the database when the request is already closed.
func (s *issuerAuditStore) Append(ctx context.Context, params audit.AppendEventParams) (audit.Event, error) {
	if err := ctx.Err(); err != nil {
		return audit.Event{}, err
	}
	s.events = append(s.events, params)
	return audit.Event{}, nil
}

const (
	vaultRoleIDCanary   = "role-id-SERVICE-CANARY"
	vaultSecretIDCanary = "secret-id-SERVICE-CANARY"
)

type fakeVaultAuthenticator struct {
	err         error
	onLogin     func()
	logins      []string
	revokedSelf int
	lastCreds   vaultpki.Credentials
}

func (f *fakeVaultAuthenticator) Login(_ context.Context, address, authMount string, creds vaultpki.Credentials) (vaultpki.Token, error) {
	f.logins = append(f.logins, address+"|"+authMount)
	f.lastCreds = creds
	if f.onLogin != nil {
		f.onLogin()
	}
	if f.err != nil {
		return vaultpki.Token{}, f.err
	}
	return vaultpki.Token{}, nil
}

func (f *fakeVaultAuthenticator) RevokeSelf(context.Context, string, vaultpki.Token) error {
	f.revokedSelf++
	return nil
}

func newVaultIssuerService(t *testing.T, vault *fakeVaultAuthenticator) (*Service, *issuerServiceStore, *issuerAuditStore, *security.KeySet) {
	t.Helper()
	keys, err := security.NewKeySet(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	store := &issuerServiceStore{now: time.Now().UTC()}
	auditRepo := &issuerAuditStore{}
	return NewService(ServiceConfig{Repository: store, AuditRepository: auditRepo, VaultAuthenticator: vault, KeySet: keys}), store, auditRepo, keys
}

func adminActor() Actor {
	return Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: users.GlobalRoleAdmin}
}

func vaultCreateParams() CreateIssuerParams {
	return CreateIssuerParams{
		Name:                 "torob_pki_trob_ir",
		Type:                 TypeVault,
		RenewalWindowSeconds: 1296000,
		Vault: &CreateVaultParams{
			Address:     "https://vault-pki.torob.ir:8443",
			Mount:       "torob-intermediates",
			Role:        "leaf-trob-ir",
			Credentials: vaultpki.Credentials{RoleID: vaultRoleIDCanary, SecretID: vaultSecretIDCanary},
		},
	}
}

func TestCreateVaultIssuerTestsLoginAndStoresSealedCredentials(t *testing.T) {
	vault := &fakeVaultAuthenticator{}
	service, store, auditRepo, keys := newVaultIssuerService(t, vault)
	issuer, err := service.CreateIssuer(context.Background(), adminActor(), vaultCreateParams(), AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if issuer.Type != TypeVault || issuer.Status != StatusActive || issuer.IsDefault {
		t.Fatalf("issuer = %#v", issuer)
	}
	if len(vault.logins) != 1 || vault.logins[0] != "https://vault-pki.torob.ir:8443|approle" || vault.revokedSelf != 1 {
		t.Fatalf("login test = %#v revoke-self=%d", vault.logins, vault.revokedSelf)
	}
	if store.created.Vault.Credentials != (vaultpki.Credentials{}) {
		t.Fatal("plain credentials reached the repository")
	}
	if strings.Contains(store.vaultAuth, vaultSecretIDCanary) || strings.Contains(store.vaultAuth, vaultRoleIDCanary) {
		t.Fatalf("credentials were not sealed: %s", store.vaultAuth)
	}
	creds, err := OpenVaultCredentials(keys, issuer.ID, store.vaultAuth)
	if err != nil || creds.RoleID != vaultRoleIDCanary || creds.SecretID != vaultSecretIDCanary {
		t.Fatalf("sealed credentials do not open with the issuer AAD: %v", err)
	}
	if _, err := OpenVaultCredentials(keys, "32345678-1234-4234-9234-123456789abc", store.vaultAuth); err == nil {
		t.Fatal("sealed credentials opened with another issuer ID")
	}
	auditJSON, _ := json.Marshal(auditRepo.events)
	for _, canary := range []string{vaultRoleIDCanary, vaultSecretIDCanary, store.vaultAuth} {
		if strings.Contains(string(auditJSON), canary) {
			t.Fatalf("audit leaks credentials: %s", auditJSON)
		}
	}
	if len(auditRepo.events) != 1 || auditRepo.events[0].Action != "issuer_created" {
		t.Fatalf("audit events = %#v", auditRepo.events)
	}
}

func TestCreateVaultIssuerRefusesWhenLoginFails(t *testing.T) {
	for name, tt := range map[string]struct {
		err  error
		want error
	}{
		"rejected":    {err: &vaultpki.Error{Op: vaultpki.OpLogin, StatusCode: 400}, want: ErrVaultLoginRejected},
		"unavailable": {err: &vaultpki.Error{Op: vaultpki.OpLogin, StatusCode: 503}, want: ErrUpstreamDependency},
		"network":     {err: &vaultpki.Error{Op: vaultpki.OpLogin}, want: ErrUpstreamDependency},
	} {
		t.Run(name, func(t *testing.T) {
			service, store, _, _ := newVaultIssuerService(t, &fakeVaultAuthenticator{err: tt.err})
			_, err := service.CreateIssuer(context.Background(), adminActor(), vaultCreateParams(), AuditContext{})
			if err != tt.want {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if store.createCalls != 0 {
				t.Fatal("issuer was stored after a failed login test")
			}
		})
	}
}

func TestCreateVaultIssuerRefusesInvalidInputBeforeLogin(t *testing.T) {
	for name, mutate := range map[string]func(*CreateIssuerParams){
		"default":             func(p *CreateIssuerParams) { p.IsDefault = true },
		"contact email":       func(p *CreateIssuerParams) { p.ContactEmail = "ops@example.com" },
		"directory url":       func(p *CreateIssuerParams) { p.DirectoryURL = "https://acme.example/dir" },
		"no renewal window":   func(p *CreateIssuerParams) { p.RenewalWindowSeconds = 0 },
		"empty secret id":     func(p *CreateIssuerParams) { p.Vault.Credentials.SecretID = "" },
		"secret with newline": func(p *CreateIssuerParams) { p.Vault.Credentials.SecretID = "a\nb" },
		"untrimmed role id":   func(p *CreateIssuerParams) { p.Vault.Credentials.RoleID = " role" },
		"bad mount":           func(p *CreateIssuerParams) { p.Vault.Mount = "pki/int" },
		"no vault fields":     func(p *CreateIssuerParams) { p.Vault = nil },
	} {
		t.Run(name, func(t *testing.T) {
			vault := &fakeVaultAuthenticator{}
			service, store, _, _ := newVaultIssuerService(t, vault)
			params := vaultCreateParams()
			mutate(&params)
			if _, err := service.CreateIssuer(context.Background(), adminActor(), params, AuditContext{}); err != ErrInvalidRequest {
				t.Fatalf("err = %v", err)
			}
			if len(vault.logins) != 0 || store.createCalls != 0 {
				t.Fatalf("invalid input reached Vault (%d) or the store (%d)", len(vault.logins), store.createCalls)
			}
		})
	}
}

func TestCreateVaultIssuerRequiresAdmin(t *testing.T) {
	vault := &fakeVaultAuthenticator{}
	service, _, _, _ := newVaultIssuerService(t, vault)
	_, err := service.CreateIssuer(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: users.GlobalRoleUser}, vaultCreateParams(), AuditContext{})
	if err != ErrForbidden || len(vault.logins) != 0 {
		t.Fatalf("err = %v logins = %d", err, len(vault.logins))
	}
}

func TestUpdateVaultIssuerReplacesCredentialsTogetherAfterLoginTest(t *testing.T) {
	vault := &fakeVaultAuthenticator{}
	service, store, auditRepo, keys := newVaultIssuerService(t, vault)
	issuer, err := service.CreateIssuer(context.Background(), adminActor(), vaultCreateParams(), AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	auditRepo.events = nil
	newCreds := vaultpki.Credentials{RoleID: "new-role-id", SecretID: "new-secret-id-CANARY"}
	if _, err := service.UpdateIssuer(context.Background(), adminActor(), issuer.ID, UpdateIssuerParams{VaultCredentials: &newCreds}, AuditContext{}); err != nil {
		t.Fatal(err)
	}
	if vault.lastCreds != newCreds || len(store.replacedAuth) != 1 {
		t.Fatalf("login used %v, replaced %d", vault.lastCreds.RoleID, len(store.replacedAuth))
	}
	opened, err := OpenVaultCredentials(keys, issuer.ID, store.vaultAuth)
	if err != nil || opened != newCreds {
		t.Fatalf("stored credentials = %v, %v", opened.RoleID, err)
	}
	if store.updateCalls != 0 {
		t.Fatal("a credentials-only change must not run a field update")
	}
	if len(auditRepo.events) != 1 || auditRepo.events[0].Action != "issuer_credentials_replaced" {
		t.Fatalf("audit events = %#v", auditRepo.events)
	}
	if strings.Contains(string(auditRepo.events[0].Metadata), "CANARY") {
		t.Fatalf("audit leaks credentials: %s", auditRepo.events[0].Metadata)
	}
}

func TestUpdateVaultIssuerAddressTestsLoginWithStoredCredentials(t *testing.T) {
	vault := &fakeVaultAuthenticator{}
	service, store, _, _ := newVaultIssuerService(t, vault)
	issuer, err := service.CreateIssuer(context.Background(), adminActor(), vaultCreateParams(), AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	newAddress := "https://vault-pki-2.torob.ir:8443"
	if _, err := service.UpdateIssuer(context.Background(), adminActor(), issuer.ID, UpdateIssuerParams{VaultAddress: storage.SetString(newAddress)}, AuditContext{}); err != nil {
		t.Fatal(err)
	}
	if got := vault.logins[len(vault.logins)-1]; got != newAddress+"|approle" || vault.lastCreds.SecretID != vaultSecretIDCanary {
		t.Fatalf("login = %s", got)
	}
	if len(store.replacedAuth) != 0 || store.issuer.Vault.Address != newAddress {
		t.Fatalf("address update: replaced=%d address=%s", len(store.replacedAuth), store.issuer.Vault.Address)
	}
	// A failed login test refuses the change.
	vault.err = &vaultpki.Error{Op: vaultpki.OpLogin, StatusCode: 403}
	if _, err := service.UpdateIssuer(context.Background(), adminActor(), issuer.ID, UpdateIssuerParams{VaultAuthMount: storage.SetString("approle2")}, AuditContext{}); err != ErrVaultLoginRejected {
		t.Fatalf("err = %v", err)
	}
	if store.issuer.Vault.AuthMount != "approle" {
		t.Fatal("auth mount changed after a failed login test")
	}
}

func TestUpdateVaultIssuerRefusesDefaultAndContactEmail(t *testing.T) {
	vault := &fakeVaultAuthenticator{}
	service, _, _, _ := newVaultIssuerService(t, vault)
	issuer, err := service.CreateIssuer(context.Background(), adminActor(), vaultCreateParams(), AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	for name, params := range map[string]UpdateIssuerParams{
		"default":       {IsDefault: storage.SetBool(true)},
		"contact email": {ContactEmail: storage.SetString("ops@example.com")},
		"bad address":   {VaultAddress: storage.SetString("http://vault.example.com")},
		"bad secret":    {VaultCredentials: &vaultpki.Credentials{RoleID: "r", SecretID: ""}},
		"bad role":      {VaultRole: storage.SetString("leaf/other")},
		"empty role":    {VaultRole: storage.SetString("")},
		"null role":     {VaultRole: storage.OptionalString{Set: true}},
	} {
		if _, err := service.UpdateIssuer(context.Background(), adminActor(), issuer.ID, params, AuditContext{}); err != ErrInvalidRequest {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	// default=false is allowed: a vault issuer is never the default.
	if _, err := service.UpdateIssuer(context.Background(), adminActor(), issuer.ID, UpdateIssuerParams{IsDefault: storage.SetBool(false)}, AuditContext{}); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateACMEIssuerRefusesVaultFields(t *testing.T) {
	service, store, _, _ := newVaultIssuerService(t, &fakeVaultAuthenticator{})
	store.issuer = Issuer{ID: "22345678-1234-4234-9234-123456789abc", Type: TypeACME}
	for _, params := range []UpdateIssuerParams{
		{VaultAddress: storage.SetString("https://vault.example.com")},
		{VaultAuthMount: storage.SetString("approle")},
		{VaultCredentials: &vaultpki.Credentials{RoleID: "r", SecretID: "s"}},
		{VaultRole: storage.SetString("leaf-other")},
	} {
		if _, err := service.UpdateIssuer(context.Background(), adminActor(), store.issuer.ID, params, AuditContext{}); err != ErrInvalidRequest {
			t.Fatalf("err = %v", err)
		}
	}
}

// issuerUpdatedChanges returns the changes object of the only
// issuer_updated event.
func issuerUpdatedChanges(t *testing.T, events []audit.AppendEventParams) map[string]any {
	t.Helper()
	var found []audit.AppendEventParams
	for _, event := range events {
		if event.Action == "issuer_updated" {
			found = append(found, event)
		}
	}
	if len(found) != 1 {
		t.Fatalf("issuer_updated events = %d, want 1 (%#v)", len(found), events)
	}
	var metadata map[string]any
	if err := json.Unmarshal(found[0].Metadata, &metadata); err != nil {
		t.Fatal(err)
	}
	changes, ok := metadata["changes"].(map[string]any)
	if !ok {
		t.Fatalf("metadata has no changes object: %s", found[0].Metadata)
	}
	return changes
}

func TestUpdateVaultIssuerRoleMakesNoVaultCallAndAuditsOldAndNewRole(t *testing.T) {
	vault := &fakeVaultAuthenticator{}
	service, store, auditRepo, _ := newVaultIssuerService(t, vault)
	issuer, err := service.CreateIssuer(context.Background(), adminActor(), vaultCreateParams(), AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	auditRepo.events = nil
	logins := len(vault.logins)
	updated, err := service.UpdateIssuer(context.Background(), adminActor(), issuer.ID, UpdateIssuerParams{VaultRole: storage.SetString("leaf-trob-ir-v2")}, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Vault.Role != "leaf-trob-ir-v2" || updated.Vault.Mount != "torob-intermediates" {
		t.Fatalf("vault = %#v", updated.Vault)
	}
	if len(vault.logins) != logins {
		t.Fatal("a role change alone must not call Vault")
	}
	if store.lockCalls != 1 || store.updateCalls != 1 {
		t.Fatalf("lock calls = %d update calls = %d", store.lockCalls, store.updateCalls)
	}
	changes := issuerUpdatedChanges(t, auditRepo.events)
	want := map[string]any{"vault_role": map[string]any{"old": "leaf-trob-ir", "new": "leaf-trob-ir-v2"}}
	gotJSON, _ := json.Marshal(changes)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("changes = %s, want %s", gotJSON, wantJSON)
	}
}

func TestUpdateVaultIssuerAuditsAddressAndAuthMountChanges(t *testing.T) {
	vault := &fakeVaultAuthenticator{}
	service, _, auditRepo, _ := newVaultIssuerService(t, vault)
	issuer, err := service.CreateIssuer(context.Background(), adminActor(), vaultCreateParams(), AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	auditRepo.events = nil
	newCreds := vaultpki.Credentials{RoleID: "new-role-id", SecretID: "new-secret-id-CANARY"}
	if _, err := service.UpdateIssuer(context.Background(), adminActor(), issuer.ID, UpdateIssuerParams{
		VaultAddress:     storage.SetString("https://vault-pki-2.torob.ir:8443"),
		VaultAuthMount:   storage.SetString("approle2"),
		VaultCredentials: &newCreds,
	}, AuditContext{}); err != nil {
		t.Fatal(err)
	}
	changes := issuerUpdatedChanges(t, auditRepo.events)
	want := map[string]any{
		"vault_address":    map[string]any{"old": "https://vault-pki.torob.ir:8443", "new": "https://vault-pki-2.torob.ir:8443"},
		"vault_auth_mount": map[string]any{"old": "approle", "new": "approle2"},
	}
	gotJSON, _ := json.Marshal(changes)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("changes = %s, want %s", gotJSON, wantJSON)
	}
	// The credentials have their own event and never appear in the changes.
	eventsJSON, _ := json.Marshal(auditRepo.events)
	if strings.Contains(string(eventsJSON), "CANARY") || strings.Contains(string(eventsJSON), "new-role-id") {
		t.Fatalf("audit leaks credentials: %s", eventsJSON)
	}
	if len(auditRepo.events) != 2 || auditRepo.events[1].Action != "issuer_credentials_replaced" {
		t.Fatalf("audit events = %#v", auditRepo.events)
	}
}

func TestUpdateACMEIssuerAuditsChangedFields(t *testing.T) {
	service, store, auditRepo, _ := newVaultIssuerService(t, &fakeVaultAuthenticator{})
	store.issuer = Issuer{
		ID: "22345678-1234-4234-9234-123456789abc", Name: "letsencrypt_production", Type: TypeACME,
		Status: StatusActive, RenewalWindowSeconds: 2592000, ContactEmail: "admin@example.com",
	}
	if _, err := service.UpdateIssuer(context.Background(), adminActor(), store.issuer.ID, UpdateIssuerParams{
		Status:               storage.SetString(string(StatusDisabled)),
		RenewalWindowSeconds: storage.SetInt(1296000),
		ContactEmail:         storage.SetString("admin@example.com"),
	}, AuditContext{}); err != nil {
		t.Fatal(err)
	}
	changes := issuerUpdatedChanges(t, auditRepo.events)
	want := map[string]any{
		"renewal_window_seconds": map[string]any{"old": 2592000, "new": 1296000},
		"status":                 map[string]any{"old": "active", "new": "disabled"},
	}
	gotJSON, _ := json.Marshal(changes)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("changes = %s, want %s", gotJSON, wantJSON)
	}
}

func TestUpdateIssuerWithoutRealChangeAuditsEmptyChanges(t *testing.T) {
	service, store, auditRepo, _ := newVaultIssuerService(t, &fakeVaultAuthenticator{})
	issuer, err := service.CreateIssuer(context.Background(), adminActor(), vaultCreateParams(), AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	auditRepo.events = nil
	if _, err := service.UpdateIssuer(context.Background(), adminActor(), issuer.ID, UpdateIssuerParams{
		Status:    storage.SetString(string(store.issuer.Status)),
		VaultRole: storage.SetString(store.issuer.Vault.Role),
	}, AuditContext{}); err != nil {
		t.Fatal(err)
	}
	if changes := issuerUpdatedChanges(t, auditRepo.events); len(changes) != 0 {
		t.Fatalf("changes = %#v, want none", changes)
	}
}
