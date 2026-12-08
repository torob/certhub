package certificates

import (
	"context"
	"errors"
	"testing"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
	issuerdomain "github.com/torob/certhub/internal/issuers"
	userdomain "github.com/torob/certhub/internal/users"
)

// allowlistService returns the lifecycle fixture with an issuer reader and an
// application reader that the test controls.
func allowlistService(issuer issuerdomain.Issuer, denied bool) lifecycleServiceFixture {
	fixture := newLifecycleServiceFixture()
	apps := lifecycleApps{
		app: appdomain.Application{ID: fixture.store.cert.ApplicationID, Status: appdomain.StatusActive},
		scopes: []appdomain.DomainScope{{
			ID:            "42345678-1234-4234-9234-123456789abc",
			ApplicationID: fixture.store.cert.ApplicationID,
			Value:         "api.example.com",
			Kind:          appdomain.DomainScopeKindExact,
		}},
	}
	if denied {
		apps.deniedIssuers = map[string]bool{issuer.ID: true}
	}
	fixture.service = NewService(ServiceConfig{Repository: fixture.store, ApplicationReader: apps, IssuerReader: lifecycleIssuers{issuer: issuer}, AuditRepository: fixture.audit})
	return fixture
}

func testIssuer(typ issuerdomain.Type) issuerdomain.Issuer {
	return issuerdomain.Issuer{
		ID:                   "32345678-1234-4234-9234-123456789abc",
		Name:                 "letsencrypt",
		Type:                 typ,
		Status:               issuerdomain.StatusActive,
		RenewalWindowSeconds: 2592000,
	}
}

func TestEnsureRefusesAnIssuerThatIsNotOnTheAllowlist(t *testing.T) {
	for _, named := range []bool{true, false} {
		fixture := allowlistService(testIssuer(issuerdomain.TypeACME), true)
		criteria := Criteria{Domains: []string{"api.example.com"}, KeyType: "ecdsa-p256"}
		if named {
			criteria.Issuer = "letsencrypt"
		}
		_, err := fixture.service.EnsureForApplicationToken(context.Background(), ApplicationActor{ApplicationID: fixture.store.cert.ApplicationID}, criteria, AuditContext{})
		if !errors.Is(err, ErrIssuerNotAuthorized) {
			t.Fatalf("named=%v: err = %v", named, err)
		}
		if fixture.store.createVersionCalls != 0 || len(fixture.store.ensureJobCalls) != 0 {
			t.Fatal("a refused issuer created work")
		}
	}
}

func TestEnsureAllowsAnIssuerOnTheAllowlist(t *testing.T) {
	fixture := allowlistService(testIssuer(issuerdomain.TypeACME), false)
	_, err := fixture.service.EnsureForApplicationToken(context.Background(), ApplicationActor{ApplicationID: fixture.store.cert.ApplicationID}, Criteria{Domains: []string{"api.example.com"}, KeyType: "ecdsa-p256"}, AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
}

func TestMaterialAndLifecycleRefuseAnIssuerThatIsNotOnTheAllowlist(t *testing.T) {
	fixture := allowlistService(testIssuer(issuerdomain.TypeACME), true)
	fixture.store.material = validMaterialVersion(time.Now().UTC().Add(24 * time.Hour))
	fixture.store.versions = []CertificateVersion{fixture.store.material}
	actor := ApplicationActor{ApplicationID: fixture.store.cert.ApplicationID}
	criteria := Criteria{Domains: []string{"api.example.com"}, KeyType: "ecdsa-p256", Issuer: "letsencrypt"}
	if _, err := fixture.service.MaterialForCriteria(context.Background(), actor, criteria, AuditContext{}); !errors.Is(err, ErrIssuerNotAuthorized) {
		t.Fatalf("material: err = %v", err)
	}
	if _, err := fixture.service.MaterialMetadataForCriteria(context.Background(), actor, criteria); !errors.Is(err, ErrIssuerNotAuthorized) {
		t.Fatalf("material metadata: err = %v", err)
	}
	if _, err := fixture.service.StartLifecycle(context.Background(), Actor{GlobalRole: userdomain.GlobalRoleAdmin}, fixture.store.cert.ID, IssuanceReasonKeyRotation, AuditContext{}); !errors.Is(err, ErrIssuerNotAuthorized) {
		t.Fatalf("lifecycle: err = %v", err)
	}
	if fixture.store.createVersionCalls != 0 {
		t.Fatal("a refused issuer created a version")
	}
}

// TestEnsureAcceptsEveryKeyTypeForVaultIssuers checks that Certhub does not
// limit the key types of an issuer. The Vault role decides: a key type that
// the role refuses fails in the issuance job, not in the request.
func TestEnsureAcceptsEveryKeyTypeForVaultIssuers(t *testing.T) {
	for _, issuerType := range []issuerdomain.Type{issuerdomain.TypeVault, issuerdomain.TypeACME} {
		for _, keyType := range []string{"rsa-2048", "rsa-3072", "rsa-4096", "ecdsa-p256", "ecdsa-p384"} {
			fixture := allowlistService(testIssuer(issuerType), false)
			if _, err := fixture.service.EnsureForApplicationToken(context.Background(), ApplicationActor{ApplicationID: fixture.store.cert.ApplicationID}, Criteria{Domains: []string{"api.example.com"}, KeyType: keyType}, AuditContext{}); err != nil {
				t.Fatalf("%s %s: err = %v", issuerType, keyType, err)
			}
		}
	}
}
