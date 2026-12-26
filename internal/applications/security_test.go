package applications

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/users"
)

func TestOnlyAdministratorsCanChangeDomainAuthorization(t *testing.T) {
	for _, role := range []GrantRole{GrantRoleViewer, GrantRoleCertificateReader, GrantRoleManager} {
		t.Run(string(role), func(t *testing.T) {
			store := &scopeSecurityStore{serviceFakeStore: &serviceFakeStore{application: Application{ID: "22345678-1234-4234-9234-123456789abc", Status: StatusActive}}, role: role}
			auditRepo := &serviceFakeAudit{}
			svc := NewService(ServiceConfig{Repository: store, AuditRepository: auditRepo, KeySet: serviceTestKeySet(t)})
			actor := Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: users.GlobalRoleUser}
			if _, err := svc.CreateDomainScope(context.Background(), actor, store.application.ID, "*.other-tenant.example", AuditContext{}); !errors.Is(err, ErrForbidden) {
				t.Fatalf("application role %s authorized another tenant's domain: %v", role, err)
			}
			if err := svc.DeleteDomainScope(context.Background(), actor, store.application.ID, "32345678-1234-4234-9234-123456789abc", AuditContext{}); !errors.Is(err, ErrForbidden) {
				t.Fatalf("application role %s changed administrator-defined scopes: %v", role, err)
			}
			if store.writes != 0 || len(auditRepo.events) != 0 {
				t.Fatal("rejected request changed domain authorization")
			}
			if role == GrantRoleManager {
				result, err := svc.ListDomainScopes(context.Background(), actor, store.application.ID, storage.ListOptions{})
				if err != nil || len(result.DomainScopes) != 1 {
					t.Fatalf("manager cannot inspect authorized domains: %v", err)
				}
			}
			actor.GlobalRole = users.GlobalRoleAdmin
			scope, err := svc.CreateDomainScope(context.Background(), actor, store.application.ID, "api.example.com", AuditContext{})
			if err != nil {
				t.Fatalf("administrator could not authorize domain: %v", err)
			}
			if err := svc.DeleteDomainScope(context.Background(), actor, store.application.ID, scope.ID, AuditContext{}); err != nil || store.writes != 2 {
				t.Fatalf("administrator could not remove authorization: %v", err)
			}
		})
	}
}

type scopeSecurityStore struct {
	*serviceFakeStore
	role   GrantRole
	writes int
}

func (s *scopeSecurityStore) GetGrant(context.Context, string, string) (UserGrant, error) {
	return UserGrant{Role: s.role}, nil
}

func (s *scopeSecurityStore) AddDomainScope(_ context.Context, params AddDomainScopeParams) (DomainScope, error) {
	s.writes++
	return DomainScope{ID: "32345678-1234-4234-9234-123456789abc", ApplicationID: params.ApplicationID, Value: params.Value}, nil
}

func (s *scopeSecurityStore) DeleteDomainScope(context.Context, string, string) (bool, error) {
	s.writes++
	return true, nil
}

func (s *scopeSecurityStore) ListDomainScopes(context.Context, string, storage.ListOptions) ([]DomainScope, error) {
	return []DomainScope{{Value: "api.example.com"}}, nil
}

func (s *scopeSecurityStore) CountDomainScopes(context.Context, string, storage.ListOptions) (int64, error) {
	return 1, nil
}

func TestOnlyAdministratorsCanChangeTheIssuerAllowlist(t *testing.T) {
	const issuerID = "52345678-1234-4234-9234-123456789abc"
	for _, role := range []GrantRole{GrantRoleViewer, GrantRoleCertificateReader, GrantRoleManager} {
		t.Run(string(role), func(t *testing.T) {
			store := &scopeSecurityStore{serviceFakeStore: &serviceFakeStore{application: Application{ID: "22345678-1234-4234-9234-123456789abc", Status: StatusActive}}, role: role}
			auditRepo := &serviceFakeAudit{}
			svc := NewService(ServiceConfig{Repository: store, AuditRepository: auditRepo, KeySet: serviceTestKeySet(t)})
			actor := Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: users.GlobalRoleUser}
			if _, err := svc.AddApplicationIssuer(context.Background(), actor, store.application.ID, issuerID, AuditContext{}); !errors.Is(err, ErrForbidden) {
				t.Fatalf("application role %s added an issuer: %v", role, err)
			}
			if err := svc.RemoveApplicationIssuer(context.Background(), actor, store.application.ID, issuerID, AuditContext{}); !errors.Is(err, ErrForbidden) {
				t.Fatalf("application role %s removed an issuer: %v", role, err)
			}
			if len(store.issuerEntries) != 0 || len(auditRepo.events) != 0 {
				t.Fatal("rejected request changed the issuer allowlist")
			}
			if role == GrantRoleManager {
				if _, err := svc.ListApplicationIssuers(context.Background(), actor, store.application.ID, storage.ListOptions{}); err != nil {
					t.Fatalf("manager cannot read the issuer allowlist: %v", err)
				}
			}
			actor.GlobalRole = users.GlobalRoleAdmin
			entry, err := svc.AddApplicationIssuer(context.Background(), actor, store.application.ID, issuerID, AuditContext{})
			if err != nil || entry.IssuerID != issuerID {
				t.Fatalf("administrator could not add an issuer: %v", err)
			}
			if _, err := svc.AddApplicationIssuer(context.Background(), actor, store.application.ID, issuerID, AuditContext{}); !errors.Is(err, ErrConflict) {
				t.Fatalf("duplicate issuer: err = %v", err)
			}
			if err := svc.RemoveApplicationIssuer(context.Background(), actor, store.application.ID, issuerID, AuditContext{}); err != nil {
				t.Fatalf("administrator could not remove an issuer: %v", err)
			}
			if err := svc.RemoveApplicationIssuer(context.Background(), actor, store.application.ID, issuerID, AuditContext{}); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing entry: err = %v", err)
			}
			if len(auditRepo.events) != 2 || auditRepo.events[0].Action != "application_issuer_added" || auditRepo.events[1].Action != "application_issuer_removed" {
				t.Fatalf("audit events = %#v", auditRepo.events)
			}
		})
	}
}

// applicationCall is a call on one Application. A manager may not do it when it
// is adminOnly.
type applicationCall struct {
	adminOnly bool
	run       func(*Service, Actor) error
}

func applicationCalls(appID string) map[string]applicationCall {
	const otherID = "52345678-1234-4234-9234-123456789abc"
	ctx, opts, auditCtx := context.Background(), storage.ListOptions{}, AuditContext{}
	return map[string]applicationCall{
		"list tokens": {run: func(s *Service, a Actor) error {
			_, err := s.ListTokens(ctx, a, appID, ListTokensParams{})
			return err
		}},
		"list scopes": {run: func(s *Service, a Actor) error {
			_, err := s.ListDomainScopes(ctx, a, appID, opts)
			return err
		}},
		"list issuers": {run: func(s *Service, a Actor) error {
			_, err := s.ListApplicationIssuers(ctx, a, appID, opts)
			return err
		}},
		"list grants": {run: func(s *Service, a Actor) error {
			_, err := s.ListGrants(ctx, a, appID, opts)
			return err
		}},
		"create token": {run: func(s *Service, a Actor) error {
			_, err := s.CreateToken(ctx, a, appID, CreateTokenServiceParams{Name: "ci"}, auditCtx)
			return err
		}},
		"rotate token": {run: func(s *Service, a Actor) error {
			_, err := s.RotateToken(ctx, a, appID, otherID, CreateTokenServiceParams{}, auditCtx)
			return err
		}},
		"revoke token": {run: func(s *Service, a Actor) error { return s.RevokeToken(ctx, a, appID, otherID, auditCtx) }},
		"put grant": {run: func(s *Service, a Actor) error {
			_, err := s.UpsertGrant(ctx, a, appID, otherID, GrantRoleViewer, auditCtx)
			return err
		}},
		"delete grant": {run: func(s *Service, a Actor) error { return s.DeleteGrant(ctx, a, appID, otherID, auditCtx) }},
		"update": {adminOnly: true, run: func(s *Service, a Actor) error {
			_, err := s.UpdateApplication(ctx, a, appID, UpdateApplicationParams{}, auditCtx)
			return err
		}},
		"delete": {adminOnly: true, run: func(s *Service, a Actor) error { return s.DeleteApplication(ctx, a, appID, auditCtx) }},
		"create scope": {adminOnly: true, run: func(s *Service, a Actor) error {
			_, err := s.CreateDomainScope(ctx, a, appID, "api.example.com", auditCtx)
			return err
		}},
		"delete scope": {adminOnly: true, run: func(s *Service, a Actor) error { return s.DeleteDomainScope(ctx, a, appID, otherID, auditCtx) }},
		"add issuer": {adminOnly: true, run: func(s *Service, a Actor) error {
			_, err := s.AddApplicationIssuer(ctx, a, appID, otherID, auditCtx)
			return err
		}},
		"remove issuer": {adminOnly: true, run: func(s *Service, a Actor) error {
			return s.RemoveApplicationIssuer(ctx, a, appID, otherID, auditCtx)
		}},
	}
}

func TestCallerWithoutAGrantCannotTellApplicationsApart(t *testing.T) {
	const appID = "22345678-1234-4234-9234-123456789abc"
	systemKind := SystemKindCerthubServer
	actor := Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: users.GlobalRoleUser}
	calls := applicationCalls(appID)
	calls["get"] = applicationCall{run: func(s *Service, a Actor) error {
		_, err := s.GetApplication(context.Background(), a, appID)
		return err
	}}
	for state, app := range map[string]Application{
		"active":   {ID: appID, Status: StatusActive},
		"disabled": {ID: appID, Status: StatusDisabled},
		"system":   {ID: appID, Status: StatusActive, SystemKind: &systemKind},
		"unknown":  {},
	} {
		for name, call := range calls {
			store := &serviceFakeStore{application: app}
			auditRepo := &serviceFakeAudit{}
			svc := NewService(ServiceConfig{Repository: store, AuditRepository: auditRepo, KeySet: serviceTestKeySet(t)})
			if err := call.run(svc, actor); !errors.Is(err, ErrNotFound) {
				t.Errorf("%s on the %s application without a grant: err = %v, want not found", name, state, err)
			}
			if len(auditRepo.events) != 0 || store.deletedAppID != "" {
				t.Errorf("%s on the %s application without a grant made a change", name, state)
			}
		}
	}
}

func TestCallerWithAGrantIsForbiddenBelowTheNeededRole(t *testing.T) {
	const appID = "22345678-1234-4234-9234-123456789abc"
	actor := Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: users.GlobalRoleUser}
	for _, role := range []GrantRole{GrantRoleViewer, GrantRoleCertificateReader, GrantRoleManager} {
		for _, status := range []Status{StatusActive, StatusDisabled} {
			for name, call := range applicationCalls(appID) {
				if role == GrantRoleManager && !call.adminOnly {
					continue
				}
				store := &serviceFakeStore{application: Application{ID: appID, Status: status}, grantRole: role}
				auditRepo := &serviceFakeAudit{}
				svc := NewService(ServiceConfig{Repository: store, AuditRepository: auditRepo, KeySet: serviceTestKeySet(t)})
				if err := call.run(svc, actor); !errors.Is(err, ErrForbidden) {
					t.Errorf("%s with a %s grant on the %s application: err = %v, want forbidden", name, role, status, err)
				}
				if len(auditRepo.events) != 0 || store.deletedAppID != "" {
					t.Errorf("%s with a %s grant made a change", name, role)
				}
			}
		}
	}
}

func TestFailedGrantReadIsNotReportedAsAMissingApplication(t *testing.T) {
	const appID = "22345678-1234-4234-9234-123456789abc"
	readErr := errors.New("postgresql query: postgresql error: SQLSTATE 57014")
	store := &serviceFakeStore{application: Application{ID: appID, Status: StatusActive}, grantErr: readErr}
	svc := NewService(ServiceConfig{Repository: store, AuditRepository: &serviceFakeAudit{}, KeySet: serviceTestKeySet(t)})
	actor := Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: users.GlobalRoleUser}
	for name, call := range applicationCalls(appID) {
		if err := call.run(svc, actor); !errors.Is(err, readErr) {
			t.Errorf("%s: err = %v, want the read error", name, err)
		}
	}
	if _, err := svc.ApplicationGrantRole(context.Background(), appID, actor.ID); !errors.Is(err, readErr) {
		t.Errorf("grant role: err = %v, want the read error", err)
	}
	store.grantErr = nil
	if role, err := svc.ApplicationGrantRole(context.Background(), appID, actor.ID); err != nil || role != "" {
		t.Errorf("grant role without a grant = %q, %v", role, err)
	}
}

func TestTrustedSourceAllowedAcceptsMappedCIDRs(t *testing.T) {
	for _, tc := range []struct {
		cidr, source string
		want         bool
	}{
		{"203.0.113.0/24", "203.0.113.9", true},
		{"::ffff:203.0.113.0/120", "203.0.113.9", true},
		{"::ffff:203.0.113.0/120", "203.0.114.9", false},
		{"2001:db8::/64", "2001:db8::9", true},
	} {
		if got := trustedSourceAllowed([]string{tc.cidr}, netip.MustParseAddr(tc.source)); got != tc.want {
			t.Errorf("trustedSourceAllowed(%s, %s) = %t, want %t", tc.cidr, tc.source, got, tc.want)
		}
	}
}
