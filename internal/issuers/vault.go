package issuers

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/vaultpki"
)

// ErrVaultLoginRejected means that Vault refused the AppRole login that
// Certhub tests before it stores a vault issuer or new credentials.
var ErrVaultLoginRejected = errors.New("vault login rejected")

// VaultAuthenticator tests AppRole logins. vaultpki.Client implements it.
type VaultAuthenticator interface {
	Login(ctx context.Context, address, authMount string, creds vaultpki.Credentials) (vaultpki.Token, error)
	RevokeSelf(ctx context.Context, address string, token vaultpki.Token) error
}

const maxVaultSecretLength = 4096

// VaultAuthAAD is the AEAD context of issuers.vault_auth_encrypted.
func VaultAuthAAD(issuerID string) string {
	return "v1:table=issuers:column=vault_auth_encrypted:row_id=" + issuerID
}

// SealVaultCredentials encrypts the AppRole credentials of a vault issuer.
func SealVaultCredentials(keys *security.KeySet, issuerID string, creds vaultpki.Credentials) (string, error) {
	if keys == nil {
		return "", ErrIssuerServiceUnavailable
	}
	data, err := json.Marshal(creds)
	if err != nil {
		return "", err
	}
	return keys.SealDatabaseValue(data, VaultAuthAAD(issuerID))
}

// OpenVaultCredentials decrypts the AppRole credentials of a vault issuer.
func OpenVaultCredentials(keys *security.KeySet, issuerID, encrypted string) (vaultpki.Credentials, error) {
	if keys == nil {
		return vaultpki.Credentials{}, ErrIssuerServiceUnavailable
	}
	data, err := keys.OpenDatabaseValue(encrypted, VaultAuthAAD(issuerID))
	if err != nil {
		return vaultpki.Credentials{}, err
	}
	var creds vaultpki.Credentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return vaultpki.Credentials{}, errors.New("vault credentials envelope is invalid")
	}
	if !validVaultSecret(creds.RoleID) || !validVaultSecret(creds.SecretID) {
		return vaultpki.Credentials{}, errors.New("vault credentials envelope is invalid")
	}
	return creds, nil
}

// validVaultSecret checks a role_id or secret_id: not empty, already
// trimmed, at most 4096 bytes, and without control characters.
func validVaultSecret(value string) bool {
	if value == "" || len(value) > maxVaultSecretLength || value != strings.TrimSpace(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// recheckAdmin checks the actor again right before a login test. The test
// sends credentials to the given address before the write transaction starts,
// so the check in that transaction is too late for it.
func (s *Service) recheckAdmin(ctx context.Context, actor Actor) error {
	return s.withWriteTx(ctx, actor, func(_ *Service, actor Actor) error {
		if !actor.admin() {
			return ErrForbidden
		}
		return nil
	})
}

// testVaultLogin logs in with the AppRole credentials, then revokes the
// token. Vault refusing the login gives ErrVaultLoginRejected; a network
// error or a Vault error status gives ErrUpstreamDependency.
func (s *Service) testVaultLogin(ctx context.Context, address, authMount string, creds vaultpki.Credentials) error {
	if s.vault == nil {
		return ErrIssuerServiceUnavailable
	}
	token, err := s.vault.Login(ctx, address, authMount, creds)
	if err != nil {
		if vaultpki.IsRejected(err) {
			return ErrVaultLoginRejected
		}
		return ErrUpstreamDependency
	}
	revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_ = s.vault.RevokeSelf(revokeCtx, address, token)
	return nil
}

// prepareVaultCreate checks a new vault issuer, tests its AppRole login, and
// seals its credentials. It runs before the write transaction, so no
// transaction stays open during the Vault call.
func (s *Service) prepareVaultCreate(ctx context.Context, actor Actor, params *CreateIssuerParams) error {
	if err := s.ready(); err != nil {
		return err
	}
	if s.keys == nil || s.vault == nil {
		return ErrIssuerServiceUnavailable
	}
	if !actor.admin() {
		return ErrForbidden
	}
	if params.Vault == nil {
		return ErrInvalidRequest
	}
	creds := params.Vault.Credentials
	params.Vault.Credentials = vaultpki.Credentials{}
	if !validVaultSecret(creds.RoleID) || !validVaultSecret(creds.SecretID) {
		return ErrInvalidRequest
	}
	if params.ID == "" {
		id, err := newIssuerID()
		if err != nil {
			return err
		}
		params.ID = id
	}
	if params.Status == "" {
		params.Status = StatusActive
	}
	sealed, err := SealVaultCredentials(s.keys, params.ID, creds)
	if err != nil {
		return err
	}
	params.Vault.AuthEncrypted = sealed
	// Check all fields before the network call.
	check := *params
	vaultCopy := *params.Vault
	check.Vault = &vaultCopy
	if err := validateCreateIssuer(&check); err != nil {
		return ErrInvalidRequest
	}
	params.Vault.AuthMount = vaultCopy.AuthMount
	if err := s.recheckAdmin(ctx, actor); err != nil {
		return err
	}
	return s.testVaultLogin(ctx, params.Vault.Address, params.Vault.AuthMount, creds)
}

// vaultUpdate is the checked vault part of an issuer update.
type vaultUpdate struct {
	sealedCredentials string
}

// prepareVaultUpdate checks an update of a vault issuer. When the address,
// the auth mount, or the credentials change, it tests a login with the new
// values (and the stored credentials when only the address or the auth mount
// changes). It seals new credentials. A role change is checked only for its
// format.
func (s *Service) prepareVaultUpdate(ctx context.Context, actor Actor, id string, params *UpdateIssuerParams) (vaultUpdate, error) {
	if err := s.ready(); err != nil {
		return vaultUpdate{}, err
	}
	if !actor.admin() {
		return vaultUpdate{}, ErrForbidden
	}
	current, err := s.repo.Get(ctx, id)
	if err != nil {
		return vaultUpdate{}, classifyReadError(err)
	}
	newCreds := params.VaultCredentials
	params.VaultCredentials = nil
	if current.Type != TypeVault {
		if params.VaultAddress.Set || params.VaultAuthMount.Set || params.VaultRole.Set || newCreds != nil {
			return vaultUpdate{}, ErrInvalidRequest
		}
		return vaultUpdate{}, nil
	}
	if (params.IsDefault.Set && params.IsDefault.Value) || params.ContactEmail.Set {
		return vaultUpdate{}, ErrInvalidRequest
	}
	check := *params
	if err := validateUpdateIssuer(&check); err != nil {
		return vaultUpdate{}, ErrInvalidRequest
	}
	// A role change alone makes no Vault call: Certhub cannot test a role
	// without a real sign call. The next issuance uses the new role.
	if !params.VaultAddress.Set && !params.VaultAuthMount.Set && newCreds == nil {
		return vaultUpdate{}, nil
	}
	if s.keys == nil || s.vault == nil || current.Vault == nil {
		return vaultUpdate{}, ErrIssuerServiceUnavailable
	}
	address := current.Vault.Address
	if params.VaultAddress.Set {
		address = *params.VaultAddress.Value
	}
	authMount := current.Vault.AuthMount
	if params.VaultAuthMount.Set {
		authMount = *params.VaultAuthMount.Value
	}
	var creds vaultpki.Credentials
	var out vaultUpdate
	if newCreds != nil {
		if !validVaultSecret(newCreds.RoleID) || !validVaultSecret(newCreds.SecretID) {
			return vaultUpdate{}, ErrInvalidRequest
		}
		creds = *newCreds
		sealed, err := SealVaultCredentials(s.keys, id, creds)
		if err != nil {
			return vaultUpdate{}, err
		}
		out.sealedCredentials = sealed
	} else {
		encrypted, err := s.repo.GetVaultAuthEncrypted(ctx, id)
		if err != nil {
			return vaultUpdate{}, classifyReadError(err)
		}
		creds, err = OpenVaultCredentials(s.keys, id, encrypted)
		if err != nil {
			return vaultUpdate{}, ErrIssuerServiceUnavailable
		}
	}
	if err := s.recheckAdmin(ctx, actor); err != nil {
		return vaultUpdate{}, err
	}
	if err := s.testVaultLogin(ctx, address, authMount, creds); err != nil {
		return vaultUpdate{}, err
	}
	return out, nil
}
