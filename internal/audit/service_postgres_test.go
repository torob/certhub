package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/audit"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/migrations"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/users"
)

func TestAuditEventsFollowTheGrantRoleWithPostgres(t *testing.T) {
	url := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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
	// Audit events are append-only, so the test rolls everything back.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())

	newID := func() string {
		t.Helper()
		id, err := storage.NewUUID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	appRepo, auditRepo := applications.NewRepository(tx), audit.NewRepository(tx)
	createUser := func(role users.GlobalRole) string {
		t.Helper()
		id := newID()
		if _, err := users.NewRepository(tx).Create(ctx, users.CreateUserParams{ID: id, Email: id + "@example.com", DisplayName: "Audit Reader", GlobalRole: role}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	reader, other, admin := createUser(users.GlobalRoleUser), createUser(users.GlobalRoleUser), createUser(users.GlobalRoleAdmin)
	setRole := func(appID string, role applications.GrantRole) {
		t.Helper()
		if _, err := appRepo.UpsertGrant(ctx, applications.UpsertGrantParams{ApplicationID: appID, UserID: reader, Role: role}); err != nil {
			t.Fatal(err)
		}
	}
	const sourceIP = "203.0.113.10"
	// Both Applications have the same events. The first five hold the data of
	// the manager-only endpoints.
	managerOnly := []string{"application_access_granted", "application_access_revoked", "application_token_created", "domain_scope_created", "application_issuer_added"}
	visible := []string{"application_updated", "certificate_created", "certificate_revoked", "private_key_read", "certificate_deleted"}
	type application struct{ id, certificateID string }
	createApplication := func(role applications.GrantRole) application {
		t.Helper()
		app := application{id: newID(), certificateID: newID()}
		if _, err := appRepo.Create(ctx, applications.CreateApplicationParams{ID: app.id, Name: "audit_" + strings.ReplaceAll(app.id, "-", ""), DisplayName: "Audit"}); err != nil {
			t.Fatal(err)
		}
		setRole(app.id, role)
		ip := sourceIP
		for _, event := range []audit.AppendEventParams{
			{IdentityType: audit.IdentityTypeUser, IdentityID: &admin, Action: "application_access_granted", TargetType: "application_access", Metadata: json.RawMessage(`{"user_id":"` + other + `","role":"manager"}`)},
			{IdentityType: audit.IdentityTypeUser, IdentityID: &reader, Action: "application_access_revoked", TargetType: "application_access", Metadata: json.RawMessage(`{"user_id":"` + other + `","role":"manager"}`)},
			{IdentityType: audit.IdentityTypeUser, IdentityID: &other, Action: "application_token_created", TargetType: "application_token", Metadata: json.RawMessage(`{"name":"deploy"}`)},
			{IdentityType: audit.IdentityTypeUser, IdentityID: &admin, Action: "domain_scope_created", TargetType: "domain_scope", Metadata: json.RawMessage(`{"value":"*.example.com"}`)},
			{IdentityType: audit.IdentityTypeUser, IdentityID: &admin, Action: "application_issuer_added", TargetType: "application_issuer", Metadata: json.RawMessage(`{"issuer_name":"private_pki"}`)},
			{IdentityType: audit.IdentityTypeUser, IdentityID: &admin, Action: "application_updated", TargetType: "application", TargetID: &app.id},
			{IdentityType: audit.IdentityTypeUser, IdentityID: &reader, Action: "certificate_created", TargetType: "certificate", TargetID: &app.certificateID, ScopeCertificateID: &app.certificateID},
			{IdentityType: audit.IdentityTypeUser, IdentityID: &other, Action: "certificate_revoked", TargetType: "certificate_version", ScopeCertificateID: &app.certificateID},
			{IdentityType: audit.IdentityTypeApplication, IdentityID: &app.id, Action: "private_key_read", TargetType: "certificate_version", ScopeCertificateID: &app.certificateID},
			{IdentityType: audit.IdentityTypeUser, IdentityID: &other, Action: "certificate_deleted", TargetType: "certificate", TargetID: &app.certificateID},
		} {
			event.ScopeApplicationID, event.SourceIP, event.Result = &app.id, &ip, audit.ResultSuccess
			if _, err := auditRepo.Append(ctx, event); err != nil {
				t.Fatal(err)
			}
		}
		return app
	}
	managed, viewed := createApplication(applications.GrantRoleManager), createApplication(applications.GrantRoleViewer)

	keys, err := security.NewKeySet(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	service := audit.NewService(audit.ServiceConfig{
		Repository:        auditRepo,
		ApplicationReader: applications.NewService(applications.ServiceConfig{Repository: appRepo, AuditRepository: auditRepo, KeySet: keys}),
	})
	readerActor := audit.Actor{ID: reader, GlobalRole: string(users.GlobalRoleUser)}
	adminActor := audit.Actor{ID: admin, GlobalRole: string(users.GlobalRoleAdmin)}
	list := func(actor audit.Actor, params audit.ListEventsParams) audit.ListEventsResult {
		t.Helper()
		result, err := service.ListEvents(ctx, actor, params)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	// check reads the events in pages of three. The pages must be full and the
	// totals must count only the events that the reader gets.
	check := func(name string, actor audit.Actor, params audit.ListEventsParams, want []string, redacted bool) {
		t.Helper()
		var actions []string
		params.Limit = 3
		for params.Offset = 0; params.Offset == 0 || params.Offset < len(want); params.Offset += params.Limit {
			page := list(actor, params)
			if page.Total != int64(len(want)) || len(page.Events) != min(params.Limit, len(want)-params.Offset) {
				t.Fatalf("%s: offset %d has %d events, total %d, want total %d", name, params.Offset, len(page.Events), page.Total, len(want))
			}
			for _, event := range page.Events {
				actions = append(actions, event.Action)
				wantIdentity := event.IdentityType != audit.IdentityTypeUser || !redacted || slices.Contains([]string{"certificate_created", "application_access_revoked"}, event.Action)
				if (event.IdentityID != nil) != wantIdentity {
					t.Fatalf("%s: identity_id of %s = %v, want visible %v", name, event.Action, event.IdentityID, wantIdentity)
				}
				if redacted && event.SourceIP != nil || !redacted && (event.SourceIP == nil || *event.SourceIP != sourceIP) {
					t.Fatalf("%s: source_ip of %s = %v", name, event.Action, event.SourceIP)
				}
			}
		}
		slices.Sort(actions)
		want = slices.Sorted(slices.Values(want))
		if !slices.Equal(actions, want) {
			t.Fatalf("%s: actions = %v, want %v", name, actions, want)
		}
	}
	all := append(slices.Clone(managerOnly), visible...)
	certificateEvents := []string{"certificate_created", "certificate_revoked", "private_key_read"}

	// The same User is a manager of one Application and a viewer of the other.
	check("manager", readerActor, audit.ListEventsParams{ScopeApplicationID: &managed.id}, all, false)
	check("viewer", readerActor, audit.ListEventsParams{ScopeApplicationID: &viewed.id}, visible, true)
	check("admin", adminActor, audit.ListEventsParams{ScopeApplicationID: &viewed.id}, all, false)
	// The certificate event endpoint sets both scopes.
	check("manager of the certificate", readerActor, audit.ListEventsParams{ScopeApplicationID: &managed.id, ScopeCertificateID: &managed.certificateID}, certificateEvents, false)
	check("viewer of the certificate", readerActor, audit.ListEventsParams{ScopeApplicationID: &viewed.id, ScopeCertificateID: &viewed.certificateID}, certificateEvents, true)
	check("viewer with the certificate of another application", readerActor, audit.ListEventsParams{ScopeApplicationID: &viewed.id, ScopeCertificateID: &managed.certificateID}, nil, true)

	// Filters must not reveal what the events leave out.
	targetType := "domain_scope"
	check("viewer filters a hidden target type", readerActor, audit.ListEventsParams{ScopeApplicationID: &viewed.id, TargetType: &targetType}, nil, true)
	check("viewer filters a hidden action", readerActor, audit.ListEventsParams{ScopeApplicationID: &viewed.id, Actions: []string{"application_token_created", "certificate_revoked"}}, []string{"certificate_revoked"}, true)
	check("viewer filters another user", readerActor, audit.ListEventsParams{ScopeApplicationID: &viewed.id, IdentityID: &other}, nil, true)
	check("viewer filters the own ID", readerActor, audit.ListEventsParams{ScopeApplicationID: &viewed.id, IdentityID: &reader}, []string{"certificate_created"}, true)
	check("viewer filters the application identity", readerActor, audit.ListEventsParams{ScopeApplicationID: &viewed.id, IdentityID: &viewed.id}, []string{"private_key_read"}, true)
	check("manager filters another user", readerActor, audit.ListEventsParams{ScopeApplicationID: &managed.id, IdentityID: &other}, []string{"application_token_created", "certificate_deleted", "certificate_revoked"}, false)

	// The role of the moment counts.
	setRole(viewed.id, applications.GrantRoleCertificateReader)
	check("certificate reader", readerActor, audit.ListEventsParams{ScopeApplicationID: &viewed.id}, visible, true)
	setRole(viewed.id, applications.GrantRoleManager)
	check("promoted reader", readerActor, audit.ListEventsParams{ScopeApplicationID: &viewed.id}, all, false)
	if _, err := appRepo.DeleteGrant(ctx, viewed.id, reader); err != nil {
		t.Fatal(err)
	}
	unknown := newID()
	for _, appID := range []*string{&viewed.id, &unknown, nil} {
		if _, err := service.ListEvents(ctx, readerActor, audit.ListEventsParams{ScopeApplicationID: appID}); !errors.Is(err, audit.ErrForbidden) {
			t.Fatalf("reader without a grant: err = %v, want forbidden", err)
		}
	}
}
