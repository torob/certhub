package audit

import (
	"context"
	"testing"
	"time"
)

func TestListEventsNonAdminRequiresApplicationScope(t *testing.T) {
	repo := &serviceFakeEventStore{}
	visibility := serviceFakeVisibility{
		"22345678-1234-4234-9234-123456789abc": "manager",
		"32345678-1234-4234-9234-123456789abc": "manager",
	}
	service := NewService(ServiceConfig{Repository: repo, ApplicationReader: visibility})

	result, err := service.ListEvents(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: "user"}, ListEventsParams{})
	if err != ErrForbidden {
		t.Fatalf("err = %v result = %#v", err, result)
	}
	if repo.listCalled {
		t.Fatalf("unscoped non-admin query reached repository")
	}
}

func TestListEventsNonAdminRestrictsToAccessibleApplicationScope(t *testing.T) {
	repo := &serviceFakeEventStore{}
	appID := "22345678-1234-4234-9234-123456789abc"
	visibility := serviceFakeVisibility{appID: "manager"}
	service := NewService(ServiceConfig{Repository: repo, ApplicationReader: visibility})

	result, err := service.ListEvents(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: "user"}, ListEventsParams{ScopeApplicationID: &appID})
	if err != nil {
		t.Fatal(err)
	}
	if result.Total != 1 || len(repo.listParams.VisibleApplicationIDs) != 1 || repo.listParams.VisibleApplicationIDs[0] != appID {
		t.Fatalf("result = %#v params = %#v", result, repo.listParams)
	}
}

func TestListEventsNonAdminInaccessibleApplicationFilterReturnsEmpty(t *testing.T) {
	repo := &serviceFakeEventStore{}
	visibility := serviceFakeVisibility{"22345678-1234-4234-9234-123456789abc": "manager"}
	service := NewService(ServiceConfig{Repository: repo, ApplicationReader: visibility})
	otherApp := "32345678-1234-4234-9234-123456789abc"

	_, err := service.ListEvents(context.Background(), Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: "user"}, ListEventsParams{ScopeApplicationID: &otherApp})
	if err != ErrForbidden {
		t.Fatalf("err = %v", err)
	}
	if repo.listCalled {
		t.Fatalf("inaccessible application query reached repository")
	}
}

func TestListEventsRestrictsReadersBelowManager(t *testing.T) {
	const readerID = "12345678-1234-4234-9234-123456789abc"
	managedApp, viewedApp, readApp, newRoleApp := "22345678-1234-4234-9234-123456789abc", "32345678-1234-4234-9234-123456789abc", "42345678-1234-4234-9234-123456789abc", "52345678-1234-4234-9234-123456789abc"
	visibility := serviceFakeVisibility{managedApp: "manager", viewedApp: "viewer", readApp: "certificate_reader", newRoleApp: "a_role_of_a_later_version"}
	otherID := "62345678-1234-4234-9234-123456789abc"
	for _, tc := range []struct {
		name       string
		globalRole string
		appID      string
		restricted bool
	}{
		{"manager", "user", managedApp, false},
		{"viewer who manages another application", "user", viewedApp, true},
		{"certificate reader", "user", readApp, true},
		{"unknown role", "user", newRoleApp, true},
		{"admin", "admin", viewedApp, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &serviceFakeEventStore{}
			service := NewService(ServiceConfig{Repository: repo, ApplicationReader: visibility})
			// The restriction comes from the role, not from the caller.
			_, err := service.ListEvents(context.Background(), Actor{ID: readerID, GlobalRole: tc.globalRole}, ListEventsParams{ScopeApplicationID: &tc.appID, RestrictedReaderID: &otherID})
			if err != nil {
				t.Fatal(err)
			}
			for call, params := range map[string]ListEventsParams{"list": repo.listParams, "count": repo.countParams} {
				got := params.RestrictedReaderID
				if tc.restricted && (got == nil || *got != readerID) || !tc.restricted && got != nil {
					t.Fatalf("%s params = %#v, want restricted %v", call, params, tc.restricted)
				}
			}
		})
	}
}

type serviceFakeEventStore struct {
	countParams ListEventsParams
	listCalled  bool
	listParams  ListEventsParams
}

func (f *serviceFakeEventStore) List(_ context.Context, params ListEventsParams) ([]Event, error) {
	f.listCalled = true
	f.listParams = params
	now := time.Now()
	appID := "22345678-1234-4234-9234-123456789abc"
	return []Event{{
		ID:                 "42345678-1234-4234-9234-123456789abc",
		IdentityType:       IdentityTypeUser,
		IdentityID:         &appID,
		Action:             "application_created",
		TargetType:         "application",
		TargetID:           &appID,
		ScopeApplicationID: &appID,
		Result:             ResultSuccess,
		Metadata:           []byte(`{}`),
		CreatedAt:          now,
	}}, nil
}

func (f *serviceFakeEventStore) Count(_ context.Context, params ListEventsParams) (int64, error) {
	f.countParams = params
	return 1, nil
}

// serviceFakeVisibility maps an Application ID to the grant role of the reader.
type serviceFakeVisibility map[string]string

func (f serviceFakeVisibility) ApplicationGrantRole(_ context.Context, applicationID, _ string) (string, error) {
	return f[applicationID], nil
}
