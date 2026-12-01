package applications

import (
	"context"
	"testing"
	"time"

	"github.com/torob/certhub/internal/users"
)

func TestListAndGetApplicationsAttachAttentionCertificateCounts(t *testing.T) {
	now := time.Now()
	app := Application{ID: "22345678-1234-4234-9234-123456789abc", Name: "api_app", DisplayName: "API App", Status: StatusActive, IssuerCount: 2, UserGrantCount: 3, CreatedAt: now, UpdatedAt: now}
	store := &serviceFakeStore{application: app, attentionCounts: map[string]int64{app.ID: 4}}
	service := NewService(ServiceConfig{Repository: store, AuditRepository: &serviceFakeAudit{}, KeySet: serviceTestKeySet(t), Config: serviceTokenConfig()})
	admin := Actor{ID: "12345678-1234-4234-9234-123456789abc", GlobalRole: users.GlobalRoleAdmin}

	list, err := service.ListApplications(context.Background(), admin, ListApplicationsParams{})
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Applications) != 1 || list.Applications[0].Application.AttentionCertificateCount != 4 || list.Applications[0].Application.IssuerCount != 2 {
		t.Fatalf("list = %#v", list.Applications)
	}
	if len(store.attentionIDs) != 1 || store.attentionIDs[0] != app.ID {
		t.Fatalf("attention count ids = %#v", store.attentionIDs)
	}

	got, err := service.GetApplication(context.Background(), admin, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Application.AttentionCertificateCount != 4 {
		t.Fatalf("get = %#v", got.Application)
	}

	store.attentionCounts = map[string]int64{}
	got, err = service.GetApplication(context.Background(), admin, app.ID)
	if err != nil || got.Application.AttentionCertificateCount != 0 {
		t.Fatalf("get without attention = %#v err=%v", got.Application, err)
	}
}
