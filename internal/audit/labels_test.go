package audit

import (
	"context"
	"strings"
	"testing"
)

func TestListAuditQueryFiltersSeveralActionsAndSelectsLabels(t *testing.T) {
	db := &fakeDB{rows: fakeRows{}}
	repo := NewRepository(db)
	if _, err := repo.List(context.Background(), ListEventsParams{
		Actions:           []string{"certificate_revoked", "private_key_read"},
		IncludeUserLabels: true,
	}); err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"action = any($1::text[])",
		"as identity_label",
		"as target_label",
		"from audit_events e",
		"(select lu.email from users lu where lu.id = e.identity_id)",
		"lc.normalized_sans[1]",
	} {
		if !strings.Contains(db.query, required) {
			t.Fatalf("list query is missing %q: %s", required, db.query)
		}
	}
	if got := db.args[0].([]string); len(got) != 2 || got[0] != "certificate_revoked" || got[1] != "private_key_read" {
		t.Fatalf("actions arg = %#v", db.args[0])
	}
}

func TestListAuditQueryHidesUserEmailsFromNonAdmins(t *testing.T) {
	db := &fakeDB{rows: fakeRows{}}
	if _, err := NewRepository(db).List(context.Background(), ListEventsParams{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(db.query, "users lu") || strings.Contains(db.query, "metadata->>'email'") {
		t.Fatalf("list query reads user emails without IncludeUserLabels: %s", db.query)
	}
	if !strings.Contains(db.query, "when 'application' then (select la.name from applications la where la.id = e.identity_id)") {
		t.Fatalf("list query does not label application identities: %s", db.query)
	}
}

func TestListAuditCountUsesTheSameActionFilter(t *testing.T) {
	db := &fakeDB{row: fakeRow{values: nil}}
	_, _ = NewRepository(db).Count(context.Background(), ListEventsParams{Actions: []string{"user_login_failed"}})
	if !strings.Contains(db.query, "action = any($1::text[])") || strings.Contains(db.query, "identity_label") {
		t.Fatalf("count query = %s", db.query)
	}
}

func TestListAuditRejectsInvalidActions(t *testing.T) {
	tooMany := make([]string, MaxListActions+1)
	for i := range tooMany {
		tooMany[i] = "user_created"
	}
	for name, actions := range map[string][]string{
		"too many": tooMany,
		"invalid":  {"User Created"},
		"empty":    {""},
	} {
		if _, err := NewRepository(&fakeDB{}).List(context.Background(), ListEventsParams{Actions: actions}); err == nil {
			t.Fatalf("%s actions were accepted", name)
		}
	}
}

func TestListEventsSetsUserLabelsOnlyForAdminsAndDedupesActions(t *testing.T) {
	appID := "22345678-1234-4234-9234-123456789abc"
	visibility := serviceFakeVisibility{ids: []string{appID}}

	repo := &serviceFakeEventStore{}
	service := NewService(ServiceConfig{Repository: repo, ApplicationReader: visibility})
	if _, err := service.ListEvents(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: "admin"}, ListEventsParams{Actions: []string{"user_created", "user_created", "user_updated"}}); err != nil {
		t.Fatal(err)
	}
	if !repo.listParams.IncludeUserLabels || len(repo.listParams.Actions) != 2 {
		t.Fatalf("admin params = %#v", repo.listParams)
	}

	repo = &serviceFakeEventStore{}
	service = NewService(ServiceConfig{Repository: repo, ApplicationReader: visibility})
	if _, err := service.ListEvents(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: "user"}, ListEventsParams{ScopeApplicationID: &appID, IncludeUserLabels: true}); err != nil {
		t.Fatal(err)
	}
	if repo.listParams.IncludeUserLabels {
		t.Fatal("a non-admin reader got user email labels")
	}
}

func TestListAuditQuerySelectsTheApplicationTokenAndFiltersByIt(t *testing.T) {
	tokenID := "62345678-1234-4234-9234-123456789abc"
	db := &fakeDB{rows: fakeRows{}}
	if _, err := NewRepository(db).List(context.Background(), ListEventsParams{ApplicationTokenID: &tokenID}); err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"(identity_type = 'application' and metadata->>'application_token_id' = $1)",
		"as application_token_id",
		"(select lt.name from application_tokens lt where lt.id = (case when e.metadata->>'application_token_id' ~",
		"as application_token_name",
	} {
		if !strings.Contains(db.query, required) {
			t.Fatalf("list query is missing %q: %s", required, db.query)
		}
	}
	if db.args[0] != tokenID {
		t.Fatalf("token arg = %#v", db.args[0])
	}

	count := &fakeDB{row: fakeRow{values: nil}}
	_, _ = NewRepository(count).Count(context.Background(), ListEventsParams{ApplicationTokenID: &tokenID})
	if !strings.Contains(count.query, "metadata->>'application_token_id' = $1") || strings.Contains(count.query, "application_token_name") {
		t.Fatalf("count query = %s", count.query)
	}
}

func TestListAuditRejectsAnInvalidApplicationTokenID(t *testing.T) {
	bad := "not-a-uuid"
	if _, err := NewRepository(&fakeDB{rows: fakeRows{}}).List(context.Background(), ListEventsParams{ApplicationTokenID: &bad}); err == nil {
		t.Fatal("an invalid application_token_id was accepted")
	}
}
