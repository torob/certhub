package storage_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/certificates"
	"github.com/torob/certhub/internal/issuers"
	"github.com/torob/certhub/internal/migrations"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/users"
)

// TestCertificateAttentionSummaryAndLabelsWithPostgres checks the read models
// of the web console: certificate attention reasons, renewal_not_before, the
// new list filters and sort orders, the certificate summary, the new
// application and issuer counts, and the audit event labels.
func TestCertificateAttentionSummaryAndLabelsWithPostgres(t *testing.T) {
	url := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set; skipping certificate attention and summary integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())

	appRepo := applications.NewRepository(tx)
	appA, err := appRepo.Create(ctx, applications.CreateApplicationParams{Name: "attention_app_a", DisplayName: "Attention App A"})
	if err != nil {
		t.Fatal(err)
	}
	appB, err := appRepo.Create(ctx, applications.CreateApplicationParams{Name: "attention_app_b", DisplayName: "Attention App B"})
	if err != nil {
		t.Fatal(err)
	}
	issuerRepo := issuers.NewRepository(tx)
	activeIssuer, err := issuerRepo.Create(ctx, issuers.CreateIssuerParams{
		Name:         "attention_active",
		DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
		ContactEmail: "attention@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuerRepo.CreateACMEAccount(ctx, issuers.CreateACMEAccountParams{
		IssuerID:               activeIssuer.ID,
		Email:                  "attention@example.com",
		AccountURL:             "https://acme-staging-v02.api.letsencrypt.org/acct/attention",
		PrivateKeyPEMEncrypted: `{"version":"1"}`,
	}); err != nil {
		t.Fatal(err)
	}
	if activeIssuer, err = issuerRepo.Update(ctx, activeIssuer.ID, issuers.UpdateIssuerParams{Status: storage.SetString(string(issuers.StatusActive))}); err != nil {
		t.Fatal(err)
	}
	disabledIssuer, err := issuerRepo.Create(ctx, issuers.CreateIssuerParams{
		Name:         "attention_disabled",
		DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
		ContactEmail: "attention@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if disabledIssuer.Status != issuers.StatusDisabled || activeIssuer.RenewalWindowSeconds != 2592000 {
		t.Fatalf("issuer fixtures: active=%#v disabled=%#v", activeIssuer, disabledIssuer)
	}

	certRepo := certificates.NewRepository(tx)
	etagSeq := 0
	newCertificate := func(t *testing.T, appID, issuerID, san string) certificates.Certificate {
		t.Helper()
		cert, err := certRepo.CreateOrReuse(ctx, certificates.CreateOrReuseCertificateParams{ApplicationID: appID, IssuerID: issuerID, NormalizedSANs: []string{san}})
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	issueValid := func(t *testing.T, certificateID string, notAfter time.Time) certificates.CertificateVersion {
		t.Helper()
		version, err := certRepo.CreateIssuingVersion(ctx, certificates.CreateIssuingVersionParams{CertificateID: certificateID, Reason: certificates.IssuanceReasonInitialIssue})
		if err != nil {
			t.Fatal(err)
		}
		etagSeq++
		stored, err := certRepo.StoreMaterial(ctx, certificates.StoreMaterialParams{
			CertificateVersionID:   version.ID,
			CertPEM:                "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n",
			ChainPEM:               "-----BEGIN CERTIFICATE-----\nchain\n-----END CERTIFICATE-----\n",
			FullchainPEM:           "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nchain\n-----END CERTIFICATE-----\n",
			PrivateKeyPEMEncrypted: `{"version":"1","kind":"private-key"}`,
			NotBefore:              time.Now().Add(-time.Hour),
			NotAfter:               notAfter,
			SerialNumber:           fmt.Sprintf("%02x", etagSeq),
			FingerprintSHA256:      strings.Repeat("1", 64),
			KeyFingerprintSHA256:   strings.Repeat("2", 64),
			MaterialETag:           `"cth-mat-v1.` + fmt.Sprintf("%043d", 900+etagSeq) + `"`,
		})
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	exec := func(t *testing.T, statement string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	day := 24 * time.Hour

	okCert := newCertificate(t, appA.ID, activeIssuer.ID, "ok.attn.example.com")
	okVersion := issueValid(t, okCert.ID, time.Now().Add(80*day))
	overdueCert := newCertificate(t, appA.ID, activeIssuer.ID, "overdue.attn.example.com")
	overdueVersion := issueValid(t, overdueCert.ID, time.Now().Add(10*day))
	renewalFailedCert := newCertificate(t, appA.ID, activeIssuer.ID, "renewal-failed.attn.example.com")
	issueValid(t, renewalFailedCert.ID, time.Now().Add(60*day))
	failedRenewal, err := certRepo.CreateIssuingVersion(ctx, certificates.CreateIssuingVersionParams{CertificateID: renewalFailedCert.ID, Reason: certificates.IssuanceReasonRenewal})
	if err != nil {
		t.Fatal(err)
	}
	exec(t, `update certificate_versions set status = 'failed', failure_code = 'acme_order_failed', failure_message = 'fixture', completed_at = now(), updated_at = now() where id = $1`, failedRenewal.ID)
	failedCert := newCertificate(t, appA.ID, activeIssuer.ID, "failed.attn.example.com")
	exec(t, `update certificates set status = 'failed', failure_code = 'acme_order_failed', failure_message = 'fixture' where id = $1`, failedCert.ID)
	expiredCert := newCertificate(t, appA.ID, activeIssuer.ID, "expired.attn.example.com")
	exec(t, `update certificates set status = 'expired' where id = $1`, expiredCert.ID)
	expiredOffCert := newCertificate(t, appA.ID, activeIssuer.ID, "expired-off.attn.example.com")
	exec(t, `update certificates set status = 'expired', enabled = false where id = $1`, expiredOffCert.ID)
	revokeFailedCert := newCertificate(t, appA.ID, activeIssuer.ID, "revoke-failed.attn.example.com")
	revokedVersion := issueValid(t, revokeFailedCert.ID, time.Now().Add(70*day))
	exec(t, `update certificate_versions set status = 'revoked', revocation_reason = 'superseded', revoked_at = now(), issuer_revocation_status = 'failed', issuer_revocation_failure_code = 'acme_revoke_failed' where id = $1`, revokedVersion.ID)
	issuerOffCert := newCertificate(t, appA.ID, disabledIssuer.ID, "issuer-off.attn.example.com")
	pendingCert := newCertificate(t, appA.ID, activeIssuer.ID, "pending.attn.example.com")
	appBFailed := newCertificate(t, appB.ID, activeIssuer.ID, "failed.attn-b.example.com")
	exec(t, `update certificates set status = 'failed', failure_code = 'acme_order_failed' where id = $1`, appBFailed.ID)

	wantReasons := map[string][]string{
		okCert.ID:            {},
		overdueCert.ID:       {"renewal_overdue"},
		renewalFailedCert.ID: {"renewal_failed"},
		failedCert.ID:        {"issuance_failed"},
		expiredCert.ID:       {"expired"},
		expiredOffCert.ID:    {},
		revokeFailedCert.ID:  {"issuer_revocation_failed"},
		issuerOffCert.ID:     {"issuer_disabled"},
		pendingCert.ID:       {},
	}
	appAOnly := []string{appA.ID}
	list := func(t *testing.T, params certificates.ListCertificatesParams) []certificates.Certificate {
		t.Helper()
		params.ApplicationIDs = appAOnly
		certs, err := certRepo.List(ctx, params)
		if err != nil {
			t.Fatal(err)
		}
		total, err := certRepo.Count(ctx, params)
		if err != nil {
			t.Fatal(err)
		}
		if total != int64(len(certs)) {
			t.Fatalf("count = %d, list has %d rows for %#v", total, len(certs), params)
		}
		return certs
	}
	ids := func(certs []certificates.Certificate) []string {
		out := make([]string, 0, len(certs))
		for _, cert := range certs {
			out = append(out, cert.ID)
		}
		return out
	}

	t.Run("attention reasons and renewal_not_before", func(t *testing.T) {
		certs := list(t, certificates.ListCertificatesParams{})
		if len(certs) != len(wantReasons) {
			t.Fatalf("listed %d certificates, want %d", len(certs), len(wantReasons))
		}
		for _, cert := range certs {
			if !slices.Equal(cert.AttentionReasons, wantReasons[cert.ID]) {
				t.Fatalf("%v: attention reasons = %#v, want %#v", cert.NormalizedSANs, cert.AttentionReasons, wantReasons[cert.ID])
			}
		}
		got, err := certRepo.Get(ctx, okCert.ID)
		if err != nil {
			t.Fatal(err)
		}
		want := okVersion.NotAfter.Add(-30 * day)
		if got.RenewalNotBefore == nil || got.RenewalNotBefore.Sub(want).Abs() > time.Second {
			t.Fatalf("renewal_not_before = %v, want %v", got.RenewalNotBefore, want)
		}
		if failed, _ := certRepo.Get(ctx, failedCert.ID); failed.RenewalNotBefore != nil || len(failed.AttentionReasons) != 1 {
			t.Fatalf("failed certificate = %#v", failed)
		}
	})

	t.Run("needs_attention filter", func(t *testing.T) {
		yes, no := true, false
		attention := list(t, certificates.ListCertificatesParams{NeedsAttention: &yes})
		clear := list(t, certificates.ListCertificatesParams{NeedsAttention: &no})
		if len(attention) != 6 || len(clear) != 3 {
			t.Fatalf("needs_attention true=%d false=%d, want 6 and 3", len(attention), len(clear))
		}
		for _, cert := range attention {
			if len(cert.AttentionReasons) == 0 {
				t.Fatalf("needs_attention=true listed %v without reasons", cert.NormalizedSANs)
			}
		}
	})

	t.Run("several statuses", func(t *testing.T) {
		certs := list(t, certificates.ListCertificatesParams{Statuses: []certificates.Status{certificates.StatusFailed, certificates.StatusExpired}})
		got := ids(certs)
		slices.Sort(got)
		want := []string{failedCert.ID, expiredCert.ID, expiredOffCert.ID}
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("status filter = %v, want %v", got, want)
		}
	})

	t.Run("search ignores case and escapes wildcards", func(t *testing.T) {
		if certs := list(t, certificates.ListCertificatesParams{Search: "ATTN.EXAMPLE"}); len(certs) != len(wantReasons) {
			t.Fatalf("case-insensitive search found %d certificates", len(certs))
		}
		if certs := list(t, certificates.ListCertificatesParams{Search: "renewal-FAILED"}); len(certs) != 1 || certs[0].ID != renewalFailedCert.ID {
			t.Fatalf("substring search = %v", ids(certs))
		}
		for _, wildcard := range []string{"%", "_", "ok_attn"} {
			if certs := list(t, certificates.ListCertificatesParams{Search: wildcard}); len(certs) != 0 {
				t.Fatalf("search %q matched %v; LIKE wildcards must match only themselves", wildcard, ids(certs))
			}
		}
	})

	t.Run("expiry sort puts certificates without a valid version last", func(t *testing.T) {
		asc := ids(list(t, certificates.ListCertificatesParams{Sort: certificates.ListSortExpiresAsc}))
		if !slices.Equal(asc[:3], []string{overdueCert.ID, renewalFailedCert.ID, okCert.ID}) {
			t.Fatalf("expires_asc head = %v", asc[:3])
		}
		desc := ids(list(t, certificates.ListCertificatesParams{Sort: certificates.ListSortExpiresDesc}))
		if !slices.Equal(desc[:3], []string{okCert.ID, renewalFailedCert.ID, overdueCert.ID}) {
			t.Fatalf("expires_desc head = %v", desc[:3])
		}
		tail := desc[3:]
		sortedTail := slices.Clone(tail)
		slices.Sort(sortedTail)
		if !slices.Equal(tail, sortedTail) {
			t.Fatalf("certificates without a valid version are not ordered by id: %v", tail)
		}
	})

	t.Run("summary", func(t *testing.T) {
		summary, err := certRepo.Summary(ctx, certificates.ListCertificatesParams{ApplicationIDs: appAOnly})
		if err != nil {
			t.Fatal(err)
		}
		var byStatus int64
		for _, count := range summary.ByStatus {
			byStatus += count
		}
		if summary.Total != 9 || byStatus != 9 || len(summary.ByStatus) != 9 {
			t.Fatalf("total=%d by_status=%#v", summary.Total, summary.ByStatus)
		}
		if summary.ByStatus[certificates.StatusFailed] != 1 || summary.ByStatus[certificates.StatusExpired] != 2 {
			t.Fatalf("by_status = %#v", summary.ByStatus)
		}
		if summary.Disabled != 1 || summary.ExpiringWithin7Days != 0 || summary.ExpiringWithin30Days != 1 || summary.NeedsAttention != 6 {
			t.Fatalf("summary = %#v", summary)
		}
		weeks := make([]int64, len(summary.ExpiryWeeks))
		for i, week := range summary.ExpiryWeeks {
			weeks[i] = week.Count
		}
		// overdue: +10 days (week 1), renewal failed: +60 days (week 8), ok: +80 days (week 11).
		if !slices.Equal(weeks, []int64{0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1}) {
			t.Fatalf("expiry weeks = %v", weeks)
		}
		if summary.ExpiryWeeks[1].StartsAt.Sub(summary.ExpiryWeeks[0].StartsAt) != 7*day {
			t.Fatalf("week starts = %v %v", summary.ExpiryWeeks[0].StartsAt, summary.ExpiryWeeks[1].StartsAt)
		}
		both, err := certRepo.Summary(ctx, certificates.ListCertificatesParams{ApplicationIDs: []string{appA.ID, appB.ID}})
		if err != nil || both.Total != 10 || both.NeedsAttention != 7 {
			t.Fatalf("two applications summary = %#v err=%v", both, err)
		}
	})

	t.Run("application and issuer counts", func(t *testing.T) {
		counts, err := appRepo.CountAttentionCertificates(ctx, []string{appA.ID, appB.ID})
		if err != nil {
			t.Fatal(err)
		}
		if counts[appA.ID] != 6 || counts[appB.ID] != 1 {
			t.Fatalf("attention counts = %#v", counts)
		}
		before, err := appRepo.Get(ctx, appA.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := appRepo.AddApplicationIssuer(ctx, applications.AddApplicationIssuerParams{ApplicationID: appA.ID, IssuerID: disabledIssuer.ID}); err != nil {
			t.Fatal(err)
		}
		after, err := appRepo.Get(ctx, appA.ID)
		if err != nil {
			t.Fatal(err)
		}
		if after.IssuerCount != before.IssuerCount+1 || after.CertificateCount != 9 {
			t.Fatalf("application counts before=%#v after=%#v", before, after)
		}
		disabled, err := issuerRepo.Get(ctx, disabledIssuer.ID)
		if err != nil {
			t.Fatal(err)
		}
		if disabled.CertificateCount != 1 {
			t.Fatalf("disabled issuer certificate_count = %d, want 1", disabled.CertificateCount)
		}
	})

	t.Run("audit labels", func(t *testing.T) {
		user, err := users.NewRepository(tx).Create(ctx, users.CreateUserParams{Email: "labels.user@example.com", DisplayName: "Labels User", GlobalRole: users.GlobalRoleUser})
		if err != nil {
			t.Fatal(err)
		}
		auditRepo := audit.NewRepository(tx)
		grantID, _ := storage.NewUUID()
		goneAppID, _ := storage.NewUUID()
		metadata := func(value map[string]any) json.RawMessage {
			raw, _ := json.Marshal(value)
			return raw
		}
		appendEvent := func(params audit.AppendEventParams) {
			t.Helper()
			params.ScopeApplicationID = &appA.ID
			params.Result = audit.ResultSuccess
			if _, err := auditRepo.Append(ctx, params); err != nil {
				t.Fatal(err)
			}
		}
		appendEvent(audit.AppendEventParams{IdentityType: audit.IdentityTypeUser, IdentityID: &user.ID, Action: "certificate_revoked", TargetType: "certificate", TargetID: &okCert.ID, ScopeCertificateID: &okCert.ID})
		appendEvent(audit.AppendEventParams{IdentityType: audit.IdentityTypeApplication, IdentityID: &appA.ID, Action: "private_key_read", TargetType: "certificate_version", TargetID: &overdueVersion.ID})
		appendEvent(audit.AppendEventParams{IdentityType: audit.IdentityTypeSystem, Action: "application_access_granted", TargetType: "application_access", TargetID: &grantID, Metadata: metadata(map[string]any{"user_id": user.ID, "role": "viewer"})})
		appendEvent(audit.AppendEventParams{IdentityType: audit.IdentityTypeSystem, Action: "application_issuer_added", TargetType: "application_issuer", TargetID: &activeIssuer.ID})
		appendEvent(audit.AppendEventParams{IdentityType: audit.IdentityTypeSystem, Action: "application_deleted", TargetType: "application", TargetID: &goneAppID, Metadata: metadata(map[string]any{"name": "gone_app"})})

		labels := func(t *testing.T, includeUsers bool) map[string][2]*string {
			t.Helper()
			events, err := auditRepo.List(ctx, audit.ListEventsParams{ScopeApplicationID: &appA.ID, IncludeUserLabels: includeUsers})
			if err != nil {
				t.Fatal(err)
			}
			out := map[string][2]*string{}
			for _, event := range events {
				out[event.Action] = [2]*string{event.IdentityLabel, event.TargetLabel}
			}
			return out
		}
		value := func(s *string) string {
			if s == nil {
				return "<nil>"
			}
			return *s
		}
		admin := labels(t, true)
		for action, want := range map[string][2]string{
			"certificate_revoked":        {"labels.user@example.com", "ok.attn.example.com"},
			"private_key_read":           {"attention_app_a", "overdue.attn.example.com"},
			"application_access_granted": {"<nil>", "labels.user@example.com on attention_app_a"},
			"application_issuer_added":   {"<nil>", "attention_active on attention_app_a"},
			"application_deleted":        {"<nil>", "gone_app"},
		} {
			got := admin[action]
			if value(got[0]) != want[0] || value(got[1]) != want[1] {
				t.Fatalf("admin labels of %s = (%s, %s), want %v", action, value(got[0]), value(got[1]), want)
			}
		}
		nonAdmin := labels(t, false)
		if got := nonAdmin["certificate_revoked"]; got[0] != nil || value(got[1]) != "ok.attn.example.com" {
			t.Fatalf("non-admin labels of certificate_revoked = (%s, %s)", value(got[0]), value(got[1]))
		}
		if got := nonAdmin["application_access_granted"]; got[1] != nil {
			t.Fatalf("non-admin reader got a user email label: %s", value(got[1]))
		}
		if got := nonAdmin["private_key_read"]; value(got[0]) != "attention_app_a" {
			t.Fatalf("non-admin application identity label = %s", value(got[0]))
		}

		// An application identity records its token. The list returns the
		// token ID and name, and the token filter keeps only its events.
		token, err := appRepo.CreateToken(ctx, applications.CreateTokenParams{ApplicationID: appA.ID, Name: "labels-sync", TokenHash: strings.Repeat("T", 43)})
		if err != nil {
			t.Fatal(err)
		}
		appendEvent(audit.AppendEventParams{IdentityType: audit.IdentityTypeApplication, IdentityID: &appA.ID, Action: "certificate_created", TargetType: "certificate", TargetID: &okCert.ID, ScopeCertificateID: &okCert.ID,
			Metadata: metadata(map[string]any{"application_token_id": token.ID})})
		byToken, err := auditRepo.List(ctx, audit.ListEventsParams{ScopeApplicationID: &appA.ID, ApplicationTokenID: &token.ID})
		if err != nil {
			t.Fatal(err)
		}
		tokenTotal, err := auditRepo.Count(ctx, audit.ListEventsParams{ScopeApplicationID: &appA.ID, ApplicationTokenID: &token.ID})
		if err != nil || len(byToken) != 1 || tokenTotal != 1 || byToken[0].Action != "certificate_created" {
			t.Fatalf("token filter: events=%d total=%d err=%v", len(byToken), tokenTotal, err)
		}
		if value(byToken[0].ApplicationTokenID) != token.ID || value(byToken[0].ApplicationTokenName) != "labels-sync" {
			t.Fatalf("token fields = (%s, %s)", value(byToken[0].ApplicationTokenID), value(byToken[0].ApplicationTokenName))
		}
		for _, event := range labelsEvents(t, auditRepo, ctx, appA.ID) {
			if event.Action == "private_key_read" && (event.ApplicationTokenID != nil || event.ApplicationTokenName != nil) {
				t.Fatalf("an event without a token has token fields: %#v", event)
			}
			if event.IdentityType == audit.IdentityTypeUser && event.ApplicationTokenID != nil {
				t.Fatalf("a user event has a token: %#v", event)
			}
		}

		filtered, err := auditRepo.List(ctx, audit.ListEventsParams{ScopeApplicationID: &appA.ID, Actions: []string{"private_key_read", "application_deleted"}})
		if err != nil {
			t.Fatal(err)
		}
		total, err := auditRepo.Count(ctx, audit.ListEventsParams{ScopeApplicationID: &appA.ID, Actions: []string{"private_key_read", "application_deleted"}})
		if err != nil || len(filtered) != 2 || total != 2 {
			t.Fatalf("action filter: events=%d total=%d err=%v", len(filtered), total, err)
		}
	})
}

func labelsEvents(t *testing.T, repo audit.Repository, ctx context.Context, applicationID string) []audit.Event {
	t.Helper()
	events, err := repo.List(ctx, audit.ListEventsParams{ScopeApplicationID: &applicationID})
	if err != nil {
		t.Fatal(err)
	}
	return events
}
