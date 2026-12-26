package certificates

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/certificates/certsql"
	issuerdomain "github.com/torob/certhub/internal/issuers"
	"github.com/torob/certhub/internal/storage"
	userdomain "github.com/torob/certhub/internal/users"
)

func TestCertificateListQueryUsesNewFiltersAndTheCountUsesTheSameFilter(t *testing.T) {
	needsAttention := true
	params := ListCertificatesParams{
		ApplicationIDs: []string{"22345678-1234-4234-9234-123456789abc"},
		Statuses:       []Status{StatusPending, StatusIssuing, StatusPending},
		Search:         `API_1%\x`,
		NeedsAttention: &needsAttention,
		Sort:           ListSortExpiresAsc,
	}
	repo := NewRepository(&fakeDB{})
	listQuery, listArgs, err := repo.listQuery(params, false)
	if err != nil {
		t.Fatal(err)
	}
	countQuery, countArgs, err := repo.listQuery(params, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"c.application_id in ($1)",
		"c.status = any($2::text[])",
		"from unnest(c.normalized_sans) as search_san where search_san like $3 escape '\\'",
		"lv.reason in ('renewal', 'key_rotation')",
		"c.deleted_at is null",
	} {
		if !strings.Contains(listQuery, required) || !strings.Contains(countQuery, required) {
			t.Fatalf("list or count query is missing %q\nlist: %s\ncount: %s", required, listQuery, countQuery)
		}
	}
	countWhere := countQuery[strings.Index(countQuery, " from certificates c where "):]
	if !strings.Contains(listQuery, countWhere+" order by ") {
		t.Fatalf("count filter differs from list filter\nlist:  %s\ncount: %s", listQuery, countWhere)
	}
	if got := listArgs[1].([]string); len(got) != 2 || got[0] != "pending" || got[1] != "issuing" {
		t.Fatalf("statuses arg = %#v, want deduped [pending issuing]", got)
	}
	if listArgs[2] != `%api\_1\%\\x%` {
		t.Fatalf("search arg = %#v, want escaped lowercase pattern", listArgs[2])
	}
	if len(countArgs) != 3 || len(listArgs) != 5 {
		t.Fatalf("args: count=%#v list=%#v", countArgs, listArgs)
	}
	if !strings.Contains(listQuery, "limit 1) asc nulls last, c.id asc limit $4 offset $5") {
		t.Fatalf("list query does not sort by expiry with nulls last: %s", listQuery)
	}
}

func TestCertificateListSortOrders(t *testing.T) {
	for sort, want := range map[ListSort]string{
		"":                  " order by c.created_at desc, c.id desc limit",
		ListSortCreatedDesc: " order by c.created_at desc, c.id desc limit",
		ListSortExpiresAsc:  "limit 1) asc nulls last, c.id asc limit",
		ListSortExpiresDesc: "limit 1) desc nulls last, c.id asc limit",
	} {
		query, _, err := NewRepository(&fakeDB{}).listQuery(ListCertificatesParams{Sort: sort}, false)
		if err != nil {
			t.Fatalf("sort %q: %v", sort, err)
		}
		if !strings.Contains(query, want) {
			t.Fatalf("sort %q: query does not contain %q: %s", sort, want, query)
		}
		if sort == ListSortExpiresAsc && !strings.Contains(query, "nv.status = 'valid'") {
			t.Fatalf("expiry sort does not use the newest valid version: %s", query)
		}
	}
}

func TestCertificateListNeedsAttentionFalseNegatesTheFilter(t *testing.T) {
	needsAttention := false
	query, _, err := NewRepository(&fakeDB{}).listQuery(ListCertificatesParams{NeedsAttention: &needsAttention}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(query, "not "+certsql.NeedsAttention("c")) {
		t.Fatalf("needs_attention=false does not negate the attention filter: %s", query)
	}
}

func TestCertificateListRejectsInvalidNewFilters(t *testing.T) {
	tooMany := make([]Status, MaxListStatuses+1)
	for i := range tooMany {
		tooMany[i] = StatusReady
	}
	for name, params := range map[string]ListCertificatesParams{
		"unknown status":   {Statuses: []Status{"almost_ready"}},
		"too many status":  {Statuses: tooMany},
		"unknown sort":     {Sort: "name_asc"},
		"control in query": {Search: "api\x00"},
		"long search":      {Search: strings.Repeat("a", 256)},
	} {
		if _, _, err := NewRepository(&fakeDB{}).listQuery(params, false); err == nil {
			t.Fatalf("%s: the list query accepted invalid params %#v", name, params)
		}
	}
}

func TestEscapeLikeEscapesWildcards(t *testing.T) {
	if got := escapeLike(`a%b_c\d`); got != `a\%b\_c\\d` {
		t.Fatalf("escapeLike = %q", got)
	}
}

func TestAttentionReasonsArrayHasEveryReasonInOrder(t *testing.T) {
	array := certsql.AttentionReasonsArray("c")
	last := -1
	for _, reason := range certsql.AttentionReasons {
		at := strings.Index(array, "'"+string(reason)+"'")
		if at < 0 {
			t.Fatalf("attention array is missing %s: %s", reason, array)
		}
		if at < last {
			t.Fatalf("attention reason %s is out of order", reason)
		}
		last = at
	}
	if !strings.HasPrefix(array, "array_remove(array[") || !strings.HasSuffix(array, "]::text[], null)") {
		t.Fatalf("attention array shape: %s", array)
	}
	for _, needed := range []string{"c.status = 'failed'", "c.status = 'expired' and c.enabled", "di.status from issuers di where di.id = c.issuer_id) = 'disabled'", "rv.issuer_revocation_status = 'failed'", "/ 2"} {
		if !strings.Contains(array, needed) {
			t.Fatalf("attention array is missing %q: %s", needed, array)
		}
	}
}

func TestCertificateSummaryQueryCountsEveryStatusAndTwelveWeeks(t *testing.T) {
	values := make([]any, 0, 1+len(summaryStatuses())+4+SummaryExpiryWeeks+1)
	values = append(values, int64(9))
	for i := range summaryStatuses() {
		values = append(values, int64(i))
	}
	values = append(values, int64(1), int64(2), int64(3), int64(4))
	for i := 0; i < SummaryExpiryWeeks; i++ {
		values = append(values, int64(i))
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	values = append(values, now)
	db := &fakeDB{row: fakeRow{values: values}}
	appID := "22345678-1234-4234-9234-123456789abc"
	summary, err := NewRepository(db).Summary(context.Background(), ListCertificatesParams{ApplicationIDs: []string{appID}})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 9 || summary.Disabled != 1 || summary.ExpiringWithin7Days != 2 || summary.ExpiringWithin30Days != 3 || summary.NeedsAttention != 4 {
		t.Fatalf("summary = %#v", summary)
	}
	if len(summary.ByStatus) != 9 || summary.ByStatus[StatusPending] != 0 || summary.ByStatus[StatusFailed] != 8 {
		t.Fatalf("by status = %#v", summary.ByStatus)
	}
	if _, ok := summary.ByStatus[StatusDeleted]; ok {
		t.Fatal("summary counts the deleted status")
	}
	if len(summary.ExpiryWeeks) != SummaryExpiryWeeks || !summary.ExpiryWeeks[0].StartsAt.Equal(now) || !summary.ExpiryWeeks[11].StartsAt.Equal(now.Add(77*24*time.Hour)) || summary.ExpiryWeeks[11].Count != 11 {
		t.Fatalf("expiry weeks = %#v", summary.ExpiryWeeks)
	}
	for _, required := range []string{
		"c.application_id in ($1)",
		"c.deleted_at is null",
		"count(*) filter (where status = 'rotating_key')",
		"active_not_after >= now() + interval '77 days' and active_not_after < now() + interval '84 days'",
		"active_not_after <= now() + interval '30 days'",
	} {
		if !strings.Contains(db.query, required) {
			t.Fatalf("summary query is missing %q: %s", required, db.query)
		}
	}
}

// summaryApps is an ApplicationReader whose visible applications and
// selectable applications the test sets.
type summaryApps struct {
	lifecycleApps
	byID       map[string]appdomain.Application
	accessible []string
}

func (a summaryApps) Get(_ context.Context, id string) (appdomain.Application, error) {
	app, ok := a.byID[id]
	if !ok {
		return appdomain.Application{}, storage.ErrNoRows
	}
	return app, nil
}

func (a summaryApps) GetByName(_ context.Context, name string) (appdomain.Application, error) {
	for _, app := range a.byID {
		if app.Name == name {
			return app, nil
		}
	}
	return appdomain.Application{}, storage.ErrNoRows
}

func (a summaryApps) ListAccessibleApplicationIDs(context.Context, string) ([]string, error) {
	return a.accessible, nil
}

// ListVisible matches a part of the name, like the application repository.
func (a summaryApps) ListVisible(_ context.Context, _ string, params appdomain.ListApplicationsParams) ([]appdomain.Application, error) {
	var out []appdomain.Application
	for _, id := range a.accessible {
		if app := a.byID[id]; strings.Contains(app.Name, params.Search) {
			out = append(out, app)
		}
	}
	return out, nil
}

func TestCertificateSummaryUsesListVisibility(t *testing.T) {
	granted := "22345678-1234-4234-9234-123456789abc"
	other := "62345678-1234-4234-9234-123456789abc"
	newService := func(accessible []string) (*Service, *lifecycleStore) {
		store := &lifecycleStore{}
		apps := summaryApps{
			byID:       map[string]appdomain.Application{granted: {ID: granted}, other: {ID: other}},
			accessible: accessible,
		}
		return NewService(ServiceConfig{Repository: store, ApplicationReader: apps, IssuerReader: lifecycleIssuers{issuer: issuerdomain.Issuer{}}, AuditRepository: &lifecycleAudit{}}), store
	}
	user := Actor{ID: "72345678-1234-4234-9234-123456789abc", GlobalRole: userdomain.GlobalRoleUser}
	admin := Actor{ID: user.ID, GlobalRole: userdomain.GlobalRoleAdmin}

	service, store := newService([]string{granted})
	if _, err := service.CertificateSummary(context.Background(), admin, SummaryParams{}); err != nil {
		t.Fatal(err)
	}
	if len(store.summaryParams) != 1 || store.summaryParams[0].ApplicationIDs != nil || store.summaryParams[0].ApplicationID != nil {
		t.Fatalf("admin summary params = %#v, want no application filter", store.summaryParams)
	}

	service, store = newService([]string{granted})
	if _, err := service.CertificateSummary(context.Background(), user, SummaryParams{}); err != nil {
		t.Fatal(err)
	}
	if len(store.summaryParams) != 1 || len(store.summaryParams[0].ApplicationIDs) != 1 || store.summaryParams[0].ApplicationIDs[0] != granted {
		t.Fatalf("user summary params = %#v, want only the granted application", store.summaryParams)
	}

	service, store = newService([]string{granted})
	summary, err := service.CertificateSummary(context.Background(), user, SummaryParams{Application: other})
	if err != nil {
		t.Fatal(err)
	}
	if len(store.summaryParams) != 0 || summary.Total != 0 || len(summary.ByStatus) != 9 || len(summary.ExpiryWeeks) != SummaryExpiryWeeks {
		t.Fatalf("summary of a not granted application: params=%#v summary=%#v", store.summaryParams, summary)
	}

	service, store = newService(nil)
	if summary, err := service.CertificateSummary(context.Background(), user, SummaryParams{}); err != nil || summary.Total != 0 || len(store.summaryParams) != 0 {
		t.Fatalf("summary without grants: summary=%#v params=%#v err=%v", summary, store.summaryParams, err)
	}

	service, _ = newService([]string{granted})
	if _, err := service.CertificateSummary(context.Background(), admin, SummaryParams{Application: "82345678-1234-4234-9234-123456789abc"}); err != ErrNotFound {
		t.Fatalf("admin summary of an unknown application ID: err=%v, want ErrNotFound", err)
	}
}

// filterIssuers knows only the issuer vault_internal.
type filterIssuers struct{ lifecycleIssuers }

func (i filterIssuers) GetByName(_ context.Context, name string) (issuerdomain.Issuer, error) {
	if name != i.issuer.Name {
		return issuerdomain.Issuer{}, storage.ErrNoRows
	}
	return i.issuer, nil
}

func newFilterService() (*Service, *lifecycleStore) {
	const granted, hidden = "22345678-1234-4234-9234-123456789abc", "62345678-1234-4234-9234-123456789abc"
	store := &lifecycleStore{}
	apps := summaryApps{
		byID: map[string]appdomain.Application{
			granted: {ID: granted, Name: "shop"},
			hidden:  {ID: hidden, Name: "payments"},
		},
		accessible: []string{granted},
	}
	issuers := filterIssuers{lifecycleIssuers{issuer: issuerdomain.Issuer{ID: "32345678-1234-4234-9234-123456789abc", Name: "vault_internal"}}}
	return NewService(ServiceConfig{Repository: store, ApplicationReader: apps, IssuerReader: issuers}), store
}

func TestFiltersDoNotTellAUserWhichHiddenApplicationsExist(t *testing.T) {
	service, store := newFilterService()
	user := Actor{ID: "72345678-1234-4234-9234-123456789abc", GlobalRole: userdomain.GlobalRoleUser}
	for name, selector := range map[string]string{
		"hidden name":  "payments",
		"unknown name": "billing",
		// The visible application shop contains this text, but has another name.
		"part of a visible name": "sho",
		"hidden ID":              "62345678-1234-4234-9234-123456789abc",
		"unknown ID":             "82345678-1234-4234-9234-123456789abc",
	} {
		t.Run(name, func(t *testing.T) {
			list, err := service.ListCertificates(context.Background(), user, ListParams{Application: selector})
			if err != nil || len(list.Certificates) != 0 || list.Total != 0 || list.Limit != storage.DefaultListLimit {
				t.Fatalf("list = %#v, %v, want the empty list", list, err)
			}
			summary, err := service.CertificateSummary(context.Background(), user, SummaryParams{Application: selector})
			if err != nil || summary.Total != 0 || len(summary.ByStatus) != 9 {
				t.Fatalf("summary = %#v, %v, want zero counts", summary, err)
			}
			// Another invalid filter must not make the answers differ either.
			if _, err := service.ListCertificates(context.Background(), user, ListParams{Application: selector, Domain: "not a domain"}); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("list with an invalid domain: err = %v, want ErrInvalidRequest", err)
			}
		})
	}
	if len(store.listParams) != 0 || len(store.summaryParams) != 0 {
		t.Fatalf("a filter without a visible application reached the store: %#v %#v", store.listParams, store.summaryParams)
	}

	for _, selector := range []string{"shop", "22345678-1234-4234-9234-123456789abc"} {
		if _, err := service.ListCertificates(context.Background(), user, ListParams{Application: selector}); err != nil {
			t.Fatal(err)
		}
		got := store.listParams[len(store.listParams)-1]
		if got.ApplicationID == nil || *got.ApplicationID != "22345678-1234-4234-9234-123456789abc" {
			t.Fatalf("filter for the visible application %s = %#v", selector, got)
		}
	}
	if _, err := service.ListCertificates(context.Background(), user, ListParams{Application: "Not A Name"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("malformed name: err = %v, want ErrInvalidRequest", err)
	}

	admin := Actor{ID: user.ID, GlobalRole: userdomain.GlobalRoleAdmin}
	if _, err := service.ListCertificates(context.Background(), admin, ListParams{Application: "billing"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("admin with an unknown name: err = %v, want ErrInvalidRequest", err)
	}
	if _, err := service.ListCertificates(context.Background(), admin, ListParams{Application: "82345678-1234-4234-9234-123456789abc"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("admin with an unknown ID: err = %v, want ErrNotFound", err)
	}
}

func TestIssuerFilterDoesNotTellAUserWhichIssuersExist(t *testing.T) {
	service, store := newFilterService()
	user := Actor{ID: "72345678-1234-4234-9234-123456789abc", GlobalRole: userdomain.GlobalRoleUser}
	for _, issuer := range []string{"vault_internal", "vault_guess"} {
		if _, err := service.ListCertificates(context.Background(), user, ListParams{Issuer: issuer}); err != nil {
			t.Fatalf("issuer %s: err = %v, want the normal list", issuer, err)
		}
	}
	known, unknown := store.listParams[0], store.listParams[1]
	if known.IssuerID == nil || *known.IssuerID != "32345678-1234-4234-9234-123456789abc" {
		t.Fatalf("filter for the known issuer = %#v", known)
	}
	if unknown.IssuerID == nil || *unknown.IssuerID == *known.IssuerID || len(unknown.ApplicationIDs) != 1 {
		t.Fatalf("filter for the unknown issuer = %#v, want the ID of no issuer", unknown)
	}

	admin := Actor{ID: user.ID, GlobalRole: userdomain.GlobalRoleAdmin}
	if _, err := service.ListCertificates(context.Background(), admin, ListParams{Issuer: "vault_guess"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("admin with an unknown issuer: err = %v, want ErrInvalidRequest", err)
	}
}
