package certificates

import (
	"context"
	"errors"
	"testing"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/storage"
	userdomain "github.com/torob/certhub/internal/users"
)

// grantApps is an ApplicationReader with one application and an optional grant
// for every user.
type grantApps struct {
	lifecycleApps
	missing bool
	grant   appdomain.GrantRole
}

func (a grantApps) Get(context.Context, string) (appdomain.Application, error) {
	if a.missing {
		return appdomain.Application{}, storage.ErrNoRows
	}
	return a.app, nil
}

func (a grantApps) GetGrant(context.Context, string, string) (appdomain.UserGrant, error) {
	if a.grant == "" {
		return appdomain.UserGrant{}, storage.ErrNoRows
	}
	return appdomain.UserGrant{Role: a.grant}, nil
}

func TestCreateHidesTheApplicationFromAUserWithoutAGrant(t *testing.T) {
	system := appdomain.SystemKindCerthubServer
	apps := map[string]grantApps{
		"unknown":  {missing: true},
		"active":   {lifecycleApps: lifecycleApps{app: appdomain.Application{Status: appdomain.StatusActive}}},
		"disabled": {lifecycleApps: lifecycleApps{app: appdomain.Application{Status: appdomain.StatusDisabled}}},
		"system":   {lifecycleApps: lifecycleApps{app: appdomain.Application{Status: appdomain.StatusActive, SystemKind: &system}}},
	}
	user := Actor{ID: auditTestUserID, GlobalRole: userdomain.GlobalRoleUser}
	admin := Actor{ID: auditTestUserID, GlobalRole: userdomain.GlobalRoleAdmin}
	tests := []struct {
		name  string
		actor Actor
		grant appdomain.GrantRole
		want  map[string]error
	}{
		{name: "no grant", actor: user, want: map[string]error{"unknown": ErrNotFound, "active": ErrNotFound, "disabled": ErrNotFound, "system": ErrNotFound}},
		{name: "viewer", actor: user, grant: appdomain.GrantRoleViewer, want: map[string]error{"active": ErrForbidden, "disabled": ErrForbidden}},
		{name: "manager", actor: user, grant: appdomain.GrantRoleManager, want: map[string]error{"disabled": ErrNotFound}},
		{name: "admin", actor: admin, want: map[string]error{"unknown": ErrNotFound, "disabled": ErrNotFound, "system": ErrSystemManagedResource}},
	}
	for _, tc := range tests {
		for name, want := range tc.want {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				fixture := newLifecycleServiceFixture()
				reader := apps[name]
				reader.grant = tc.grant
				fixture.service.apps = reader
				_, err := fixture.service.EnsureForUser(context.Background(), tc.actor, fixture.store.cert.ApplicationID, Criteria{Domains: []string{"api.example.com"}}, AuditContext{})
				if !errors.Is(err, want) {
					t.Fatalf("err = %v, want %v", err, want)
				}
				if fixture.store.createVersionCalls != 0 || len(fixture.audit.events) != 0 {
					t.Fatal("the refused creation changed something")
				}
			})
		}
	}
}

func TestStartLifecycleOfADisabledApplicationIsRefused(t *testing.T) {
	for _, reason := range []IssuanceReason{IssuanceReasonRenewal, IssuanceReasonKeyRotation, IssuanceReasonReissue} {
		for _, role := range []userdomain.GlobalRole{userdomain.GlobalRoleUser, userdomain.GlobalRoleAdmin} {
			t.Run(string(reason)+"/"+string(role), func(t *testing.T) {
				fixture := newLifecycleServiceFixture()
				if reason == IssuanceReasonReissue {
					fixture.store.materialErr = storage.ErrNoRows
					fixture.store.cert.Status = StatusExpired
				} else {
					fixture.store.material = validMaterialVersion(time.Now().UTC().Add(10 * 24 * time.Hour))
					fixture.store.versions = []CertificateVersion{fixture.store.material}
				}
				actor := Actor{ID: auditTestUserID, GlobalRole: role}
				apps := fixture.service.apps.(lifecycleApps)
				apps.app.Status = appdomain.StatusDisabled
				fixture.service.apps = apps
				if _, err := fixture.service.StartLifecycle(context.Background(), actor, fixture.store.cert.ID, reason, AuditContext{}); !errors.Is(err, ErrApplicationDisabled) {
					t.Fatalf("err = %v, want ErrApplicationDisabled", err)
				}
				if fixture.store.createVersionCalls != 0 || len(fixture.store.ensureJobCalls) != 0 || len(fixture.audit.events) != 0 {
					t.Fatalf("the disabled application started work: versions=%d jobs=%#v", fixture.store.createVersionCalls, fixture.store.ensureJobCalls)
				}

				apps.app.Status = appdomain.StatusActive
				fixture.service.apps = apps
				if _, err := fixture.service.StartLifecycle(context.Background(), actor, fixture.store.cert.ID, reason, AuditContext{}); err != nil {
					t.Fatalf("active application: %v", err)
				}
			})
		}
	}
}

func TestEnsureRefusesNewCertificatesAboveTheDailyLimit(t *testing.T) {
	const limit = 3
	tests := []struct {
		name     string
		limit    int
		created  int
		existing bool
		want     error
	}{
		{name: "below the limit", limit: limit, created: limit - 1},
		{name: "at the limit", limit: limit, created: limit, want: ErrTooManyNewCertificates},
		{name: "existing certificate at the limit", limit: limit, created: limit, existing: true},
		{name: "no limit", limit: 0, created: 1000},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newLifecycleServiceFixture()
			fixture.service.maxNewCertificatesPerDay = tc.limit
			fixture.store.newCertificates = tc.created
			fixture.store.newCertificate = !tc.existing
			criteria := Criteria{Domains: fixture.store.cert.NormalizedSANs, KeyType: string(fixture.store.cert.KeyType)}
			applicationID := fixture.store.cert.ApplicationID
			ensures := map[string]func() error{
				"token": func() error {
					_, err := fixture.service.EnsureForApplicationToken(context.Background(), ApplicationActor{ApplicationID: applicationID}, criteria, AuditContext{})
					return err
				},
				"user": func() error {
					fixture.store.newCertificate = !tc.existing
					_, err := fixture.service.EnsureForUser(context.Background(), auditTestActor(), applicationID, criteria, AuditContext{})
					return err
				},
			}
			for _, caller := range []string{"token", "user"} {
				if err := ensures[caller](); !errors.Is(err, tc.want) {
					t.Fatalf("%s: err = %v, want %v", caller, err, tc.want)
				}
			}
			if tc.want != nil && (fixture.store.createVersionCalls != 0 || len(fixture.store.ensureJobCalls) != 0 || len(fixture.audit.events) != 0) {
				t.Fatal("the refused creation changed something")
			}
			if tc.limit == 0 && fixture.store.countNewCalls != 0 {
				t.Fatal("the new certificates were counted without a limit")
			}
		})
	}
}

func TestApplicationTokenIsCheckedAgain(t *testing.T) {
	fixture := newDisabledIssuerFixture(t)
	actor := fixture.actor()
	actor.TokenID = "b2345678-1234-4234-9234-123456789abc"
	criteria := fixture.criteria("letsencrypt")
	if _, err := fixture.service.MaterialForCriteria(context.Background(), actor, criteria, AuditContext{}); err != nil {
		t.Fatalf("material with an active token: %v", err)
	}
	fixture.store.inactiveToken = true
	if _, err := fixture.service.MaterialForCriteria(context.Background(), actor, criteria, AuditContext{}); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("material: err = %v, want ErrInvalidToken", err)
	}
	if _, err := fixture.service.MaterialMetadataForCriteria(context.Background(), actor, criteria); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("material metadata: err = %v, want ErrInvalidToken", err)
	}
	if _, err := fixture.service.EnsureForApplicationToken(context.Background(), actor, criteria, AuditContext{}); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("create: err = %v, want ErrInvalidToken", err)
	}

	// An active token without material still gets the state of the certificate.
	fixture.store.inactiveToken = false
	fixture.store.materialErr = storage.ErrNoRows
	fixture.store.versions = []CertificateVersion{{Status: VersionStatusIssuing}}
	if _, err := fixture.service.MaterialForCriteria(context.Background(), actor, criteria, AuditContext{}); !errors.Is(err, ErrCertificateNotReady) {
		t.Fatalf("material that is not ready: err = %v, want ErrCertificateNotReady", err)
	}
}
