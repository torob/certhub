package certificates

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/auth"
	"github.com/torob/certhub/internal/storage"
	userdomain "github.com/torob/certhub/internal/users"
)

// userWrites returns every certificate write that a user can start. Each call
// prepares certificates that the writes may change.
func (f *postgresFixture) userWrites(t *testing.T, service *Service, app appdomain.Application, actor Actor) map[string]func() error {
	t.Helper()
	valid := func(notAfter time.Duration) (Certificate, CertificateVersion) {
		cert := f.certificate(t, app)
		return cert, f.issue(t, cert, IssuanceReasonInitialIssue, time.Now().Add(notAfter))
	}
	lifecycle := func(cert Certificate, reason IssuanceReason) func() error {
		return func() error {
			_, err := service.StartLifecycle(f.ctx, actor, cert.ID, reason, AuditContext{})
			return err
		}
	}
	due, _ := valid(24 * time.Hour)
	rotated, _ := valid(80 * 24 * time.Hour)
	revoked, revokedVersion := valid(80 * 24 * time.Hour)
	deleted, _ := valid(80 * 24 * time.Hour)
	disabled, _ := valid(80 * 24 * time.Hour)
	name := f.nextName()
	return map[string]func() error{
		"create": func() error {
			_, err := service.EnsureForUser(f.ctx, actor, app.ID, Criteria{Domains: []string{name}, Issuer: f.issuer.Name}, AuditContext{})
			return err
		},
		"renew":      lifecycle(due, IssuanceReasonRenewal),
		"rotate key": lifecycle(rotated, IssuanceReasonKeyRotation),
		"reissue":    lifecycle(f.certificate(t, app), IssuanceReasonReissue),
		"disable": func() error {
			_, err := service.UpdateCertificateEnabled(f.ctx, actor, disabled.ID, false, AuditContext{})
			return err
		},
		"revoke": func() error {
			_, err := service.RevokeCertificateVersion(f.ctx, actor, revoked.ID, revokedVersion.ID, RevocationReasonKeyCompromise, AuditContext{})
			return err
		},
		"delete": func() error {
			return service.DeleteCertificate(f.ctx, actor, deleted.ID, true, nil)
		},
	}
}

// state is a digest of all rows that a certificate write changes.
func (f *postgresFixture) state(t *testing.T) string {
	t.Helper()
	var state string
	if err := f.pool.QueryRow(f.ctx, `
select concat_ws('/',
    (select md5(string_agg(c::text, ',' order by c.id)) from certificates c),
    (select md5(string_agg(v::text, ',' order by v.id)) from certificate_versions v),
    (select md5(string_agg(j::text, ',' order by j.id)) from certificate_issuance_jobs j),
    (select count(*) from audit_events))`).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func start(call func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- call() }()
	return done
}

func (f *postgresFixture) backendPID(t *testing.T, db storage.DBTX) int32 {
	t.Helper()
	var pid int32
	if err := db.QueryRow(f.ctx, `select pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid
}

// waitForBlocked returns when a call waits for a lock of the backend pid.
func (f *postgresFixture) waitForBlocked(t *testing.T, pid int32, done <-chan error) {
	t.Helper()
	for {
		if f.count(t, `select count(*) from pg_stat_activity where $1 = any(pg_blocking_pids(pid))`, pid) > 0 {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("the call did not wait for the open transaction, err = %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// pausingStorage stops every write transaction right before its commit.
type pausingStorage struct {
	storage.Beginner
	beforeCommit func(storage.Tx)
}

func (s pausingStorage) Begin(ctx context.Context) (storage.Tx, error) {
	tx, err := s.Beginner.Begin(ctx)
	return pausingTx{Tx: tx, beforeCommit: s.beforeCommit}, err
}

type pausingTx struct {
	storage.Tx
	beforeCommit func(storage.Tx)
}

func (tx pausingTx) Commit(ctx context.Context) error {
	tx.beforeCommit(tx.Tx)
	return tx.Tx.Commit(ctx)
}

// A removal or demotion of the grant that is first refuses the write. A later
// one waits until the write is committed. So no certificate change becomes
// visible after the removal returned.
func TestGrantRemovalAndCertificateWriteCannotOvertakeEachOtherWithPostgres(t *testing.T) {
	f := newPostgresFixture(t)
	app := f.application(t, "shop")
	manager := f.user(t, userdomain.GlobalRoleUser)
	changes := map[string]struct {
		run  func(appdomain.Repository) error
		want error
	}{
		"removal": {want: ErrNotFound, run: func(apps appdomain.Repository) error {
			_, err := apps.DeleteGrant(f.ctx, app.ID, manager.ID)
			return err
		}},
		"demotion": {want: ErrForbidden, run: func(apps appdomain.Repository) error {
			_, err := apps.UpsertGrant(f.ctx, appdomain.UpsertGrantParams{ApplicationID: app.ID, UserID: manager.ID, Role: appdomain.GrantRoleViewer})
			return err
		}},
	}
	for changeName, change := range changes {
		f.grant(t, app, manager, appdomain.GrantRoleManager)
		for name, write := range f.userWrites(t, f.service(f.pool, 0), app, manager) {
			t.Run(changeName+" before "+name, func(t *testing.T) {
				f.grant(t, app, manager, appdomain.GrantRoleManager)
				tx, err := f.pool.Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(context.Background())
				if err := change.run(appdomain.NewRepository(tx)); err != nil {
					t.Fatal(err)
				}
				before := f.state(t)
				done := start(write)
				f.waitForBlocked(t, f.backendPID(t, tx), done)
				if err := tx.Commit(f.ctx); err != nil {
					t.Fatal(err)
				}
				if err := <-done; !errors.Is(err, change.want) {
					t.Fatalf("write after the %s: err = %v, want %v", changeName, err, change.want)
				}
				if after := f.state(t); after != before {
					t.Fatalf("the refused write changed something:\n%s\n%s", before, after)
				}
			})
		}

		reached, paused := make(chan int32, 1), make(chan struct{})
		pausing := pausingStorage{Beginner: f.pool, beforeCommit: func(tx storage.Tx) {
			reached <- f.backendPID(t, tx)
			<-paused
		}}
		f.grant(t, app, manager, appdomain.GrantRoleManager)
		for name, write := range f.userWrites(t, f.service(pausing, 0), app, manager) {
			t.Run(changeName+" after "+name, func(t *testing.T) {
				f.grant(t, app, manager, appdomain.GrantRoleManager)
				resume := sync.OnceFunc(func() { paused <- struct{}{} })
				before := f.state(t)
				written := start(write)
				var pid int32
				select {
				case pid = <-reached:
				case err := <-written:
					t.Fatalf("write before the %s: %v", changeName, err)
				}
				defer resume()
				changed := start(func() error { return change.run(f.apps) })
				f.waitForBlocked(t, pid, changed)
				resume()
				if err := <-written; err != nil {
					t.Fatalf("write before the %s: %v", changeName, err)
				}
				if err := <-changed; err != nil {
					t.Fatalf("%s after the write: %v", changeName, err)
				}
				if f.state(t) == before {
					t.Fatal("the write before the change did nothing")
				}
			})
		}
	}
}

// An admin who lost the role, the account, or the session after the request was
// authenticated must not write any more.
func TestRevokedActorCannotWriteCertificatesWithPostgres(t *testing.T) {
	f := newPostgresFixture(t)
	app := f.application(t, "shop")
	userRepo := userdomain.NewRepository(f.pool)
	revocations := map[string]struct {
		run  func(Actor) error
		want error
	}{
		// The former admin is a user without a grant now.
		"demoted": {want: ErrNotFound, run: func(actor Actor) error {
			_, err := userRepo.Update(f.ctx, actor.ID, userdomain.UpdateUserParams{GlobalRole: storage.SetString(string(userdomain.GlobalRoleUser))})
			return err
		}},
		"disabled": {want: ErrForbidden, run: func(actor Actor) error {
			_, err := userRepo.Update(f.ctx, actor.ID, userdomain.UpdateUserParams{Status: storage.SetString(string(userdomain.StatusDisabled))})
			return err
		}},
		"logged out": {want: ErrForbidden, run: func(actor Actor) error {
			_, err := auth.NewRepository(f.pool).RevokeUserSessions(f.ctx, actor.ID, auth.SessionRevokedLogout)
			return err
		}},
	}
	for name, revocation := range revocations {
		actor := f.user(t, userdomain.GlobalRoleAdmin)
		service := f.service(f.pool, 0)
		for write, run := range f.userWrites(t, service, app, actor) {
			if err := run(); err != nil {
				t.Fatalf("%s by an active admin: %v", write, err)
			}
		}
		writes := f.userWrites(t, service, app, actor)
		if err := revocation.run(actor); err != nil {
			t.Fatal(err)
		}
		before := f.state(t)
		for write, run := range writes {
			if err := run(); !errors.Is(err, revocation.want) {
				t.Errorf("%s by a %s admin: err = %v, want %v", write, name, err, revocation.want)
			}
		}
		if f.state(t) != before {
			t.Errorf("a write of a %s admin changed something", name)
		}
	}
}

// The check of the request is not enough: an admin can revoke or rotate the
// token, and then rotate the certificate key, before the material is read.
func TestTokenIsCheckedInTheMaterialReadWithPostgres(t *testing.T) {
	f := newPostgresFixture(t)
	service := f.service(f.pool, 0)
	ends := map[string]func(app appdomain.Application, tokenID string) error{
		"revoked": func(app appdomain.Application, tokenID string) error {
			_, err := f.apps.RevokeToken(f.ctx, app.ID, tokenID)
			return err
		},
		"rotated": func(app appdomain.Application, tokenID string) error {
			_, err := f.apps.RotateToken(f.ctx, appdomain.RotateTokenParams{ApplicationID: app.ID, TokenID: tokenID, TokenHash: f.keys.HashToken("rotated")})
			return err
		},
		"expired": func(_ appdomain.Application, tokenID string) error {
			_, err := f.pool.Exec(f.ctx, `update application_tokens set created_at = now() - interval '2 hours', expires_at = now() - interval '1 second' where id = $1`, tokenID)
			return err
		},
		"application disabled": func(app appdomain.Application, _ string) error {
			_, err := f.apps.Update(f.ctx, app.ID, appdomain.UpdateApplicationParams{Status: storage.SetString(string(appdomain.StatusDisabled))})
			return err
		},
	}
	i := 0
	for name, end := range ends {
		i++
		app := f.application(t, fmt.Sprintf("app_%d", i))
		cert := f.certificate(t, app)
		first := f.issue(t, cert, IssuanceReasonInitialIssue, time.Now().Add(80*24*time.Hour))
		hash := f.keys.HashToken(app.ID)
		token, err := f.apps.CreateToken(f.ctx, appdomain.CreateTokenParams{ApplicationID: app.ID, Name: "sync", TokenHash: hash})
		if err != nil {
			t.Fatal(err)
		}
		actor := ApplicationActor{ApplicationID: app.ID, TokenID: token.ID, TokenHash: hash}
		criteria := Criteria{Domains: cert.NormalizedSANs, Issuer: f.issuer.Name}
		material, err := service.MaterialForCriteria(f.ctx, actor, criteria, AuditContext{})
		if err != nil || material.Material.PrivateKeyPEM != "key of version "+first.ID {
			t.Fatalf("material with an active token = %q, %v", material.Material.PrivateKeyPEM, err)
		}
		// The token of another application must not read this certificate.
		if _, err := f.repo.GetLatestValidMaterialForToken(f.ctx, cert.ID, ApplicationActor{ApplicationID: f.application(t, fmt.Sprintf("other_%d", i)).ID, TokenID: token.ID, TokenHash: hash}); !errors.Is(err, storage.ErrNoRows) {
			t.Fatalf("material for another application: err = %v, want no rows", err)
		}

		if err := end(app, token.ID); err != nil {
			t.Fatal(err)
		}
		f.issue(t, cert, IssuanceReasonKeyRotation, time.Now().Add(80*24*time.Hour))
		if _, err := service.MaterialForCriteria(f.ctx, actor, criteria, AuditContext{}); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: material err = %v, want ErrInvalidToken", name, err)
		}
		if _, err := service.MaterialMetadataForCriteria(f.ctx, actor, criteria); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: metadata err = %v, want ErrInvalidToken", name, err)
		}
		before := f.state(t)
		if _, err := service.EnsureForApplicationToken(f.ctx, actor, Criteria{Domains: []string{f.nextName()}, Issuer: f.issuer.Name}, AuditContext{}); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: create err = %v, want ErrInvalidToken", name, err)
		}
		if f.state(t) != before {
			t.Errorf("%s: the refused creation changed something", name)
		}
	}
}

// An admin who disables an application stops new certificates and keys. The
// users must still be able to take the existing ones out of use, and the
// automatic renewal must go on.
func TestDisabledApplicationWithPostgres(t *testing.T) {
	f := newPostgresFixture(t)
	app := f.application(t, "shop")
	manager := f.user(t, userdomain.GlobalRoleUser)
	f.grant(t, app, manager, appdomain.GrantRoleManager)
	writes := f.userWrites(t, f.service(f.pool, 0), app, manager)
	if _, err := f.apps.Update(f.ctx, app.ID, appdomain.UpdateApplicationParams{Status: storage.SetString(string(appdomain.StatusDisabled))}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]error{
		"create":     ErrNotFound,
		"renew":      ErrApplicationDisabled,
		"rotate key": ErrApplicationDisabled,
		"reissue":    ErrApplicationDisabled,
		"disable":    nil,
		"revoke":     nil,
		"delete":     nil,
	} {
		if err := writes[name](); !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", name, err, want)
		}
	}
	candidates, err := f.repo.ListRenewalCandidates(f.ctx, 100)
	if err != nil || len(candidates) != 1 {
		t.Fatalf("renewal candidates of the disabled application = %d, %v, want the due certificate", len(candidates), err)
	}
}

// Parallel requests must not pass the limit together. The limit is only for the
// new certificates of one application.
func TestNewCertificateLimitWithPostgres(t *testing.T) {
	f := newPostgresFixture(t)
	const limit = 5
	app, other := f.application(t, "shop"), f.application(t, "other")
	manager := f.user(t, userdomain.GlobalRoleUser)
	f.grant(t, app, manager, appdomain.GrantRoleManager)
	service := f.service(f.pool, limit)
	renewed := f.certificate(t, app)
	f.issue(t, renewed, IssuanceReasonInitialIssue, time.Now().Add(24*time.Hour))
	// Certificates that are a day old do not count.
	f.exec(t, `
insert into audit_events (id, identity_type, action, target_type, scope_application_id, result, metadata, created_at)
select gen_random_uuid(), 'system', 'certificate_created', 'certificate', $1, 'success', '{}', now() - interval '24 hours'
from generate_series(1, 10)`, app.ID)
	create := func(app appdomain.Application, name string) error {
		_, err := service.EnsureForApplicationToken(f.ctx, ApplicationActor{ApplicationID: app.ID}, Criteria{Domains: []string{name}, Issuer: f.issuer.Name}, AuditContext{})
		return err
	}

	var mu sync.Mutex
	var accepted []string
	var wg sync.WaitGroup
	for i := range 24 {
		name := f.nextName()
		wg.Go(func() {
			var err error
			if i%2 == 0 {
				err = create(app, name)
			} else {
				_, err = service.EnsureForUser(f.ctx, manager, app.ID, Criteria{Domains: []string{name}, Issuer: f.issuer.Name}, AuditContext{})
			}
			switch {
			case err == nil:
				mu.Lock()
				accepted = append(accepted, name)
				mu.Unlock()
			case !errors.Is(err, ErrTooManyNewCertificates):
				t.Errorf("create %s: %v", name, err)
			}
		})
	}
	wg.Wait()
	if len(accepted) != limit {
		t.Fatalf("accepted %d parallel creations, want %d", len(accepted), limit)
	}
	if created, err := f.repo.CountNewCertificates(f.ctx, app.ID, 100); err != nil || created != limit {
		t.Fatalf("new certificates = %d, %v, want %d", created, err, limit)
	}

	if err := create(app, accepted[0]); err != nil {
		t.Errorf("certificate that already waits: %v", err)
	}
	if err := create(app, renewed.NormalizedSANs[0]); err != nil {
		t.Errorf("certificate that was issued: %v", err)
	}
	if _, err := service.StartLifecycle(f.ctx, manager, renewed.ID, IssuanceReasonRenewal, AuditContext{}); err != nil {
		t.Errorf("renewal: %v", err)
	}

	// Issued and deleted certificates still count.
	f.exec(t, `update certificates set status = 'ready' where normalized_sans = array[$1]`, accepted[1])
	f.exec(t, `delete from certificates where normalized_sans = array[$1]`, accepted[2])
	if err := create(app, f.nextName()); !errors.Is(err, ErrTooManyNewCertificates) {
		t.Errorf("creation after a deletion: err = %v, want ErrTooManyNewCertificates", err)
	}
	if err := create(other, f.nextName()); err != nil {
		t.Errorf("other application: %v", err)
	}
}

// The creations of one application wait for each other. The waiting ones must
// leave the database connections to the requests of all others.
func TestWaitingCreationsHoldOneConnectionWithPostgres(t *testing.T) {
	f := newPostgresFixture(t)
	app, other := f.application(t, "shop"), f.application(t, "other")
	service := f.service(f.pool, 100)
	create := func(ctx context.Context, app appdomain.Application) error {
		_, err := service.EnsureForApplicationToken(ctx, ApplicationActor{ApplicationID: app.ID}, Criteria{Domains: []string{"api.example.com"}, Issuer: f.issuer.Name}, AuditContext{})
		return err
	}
	blocker, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(context.Background())
	if err := NewRepository(blocker).LockApplication(f.ctx, app.ID); err != nil {
		t.Fatal(err)
	}

	// Without the gate, the requests take all connections until this time.
	waiting, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	// More requests than the pool has connections.
	const requests = 40
	results := make(chan error, requests)
	for range requests {
		go func() { results <- create(waiting, app) }()
	}
	pid := f.backendPID(t, blocker)
	f.waitForBlocked(t, pid, results)
	ctx, stop := context.WithTimeout(f.ctx, 5*time.Second)
	defer stop()
	if err := create(ctx, other); err != nil {
		t.Fatalf("creation of another application: %v", err)
	}
	if waiting := f.count(t, `select count(*) from pg_stat_activity where $1 = any(pg_blocking_pids(pid))`, pid); waiting != 1 {
		t.Errorf("%d connections wait for the application, want 1", waiting)
	}

	// A client that goes away gives up its place.
	cancel()
	for range requests {
		if err := <-results; err == nil {
			t.Error("a creation passed the lock")
		}
	}
	if err := blocker.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := create(f.ctx, app); err != nil {
		t.Errorf("creation after the lock ended: %v", err)
	}
	if queues := len(service.creations.queues); queues != 0 {
		t.Errorf("the gate still remembers %d callers", queues)
	}
}

// A retry can need a new ACME order, because the stored one belongs to another
// version. The next retry must then load the new order. The private key must
// stay the one that was stored first.
func TestPrepareIssuingVersionKeepsTheLatestOrderWithPostgres(t *testing.T) {
	f := newPostgresFixture(t)
	version, err := f.repo.CreateIssuingVersion(f.ctx, CreateIssuingVersionParams{CertificateID: f.certificate(t, f.application(t, "shop")).ID, Reason: IssuanceReasonInitialIssue})
	if err != nil {
		t.Fatal(err)
	}
	const firstOrder, secondOrder = "https://ca.example.com/order/1", "https://ca.example.com/order/2"
	for i, step := range []struct{ orderURL, want string }{
		{orderURL: "", want: ""},
		{orderURL: firstOrder, want: firstOrder},
		{orderURL: secondOrder, want: secondOrder},
		// An issuer without orders does not remove the URL.
		{orderURL: "", want: secondOrder},
	} {
		if _, err := f.repo.PrepareIssuingVersion(f.ctx, PrepareIssuingVersionParams{
			CertificateVersionID:   version.ID,
			PrivateKeyPEMEncrypted: fmt.Sprintf(`{"key":%d}`, i),
			KeyFingerprintSHA256:   strings.Repeat(fmt.Sprint(i), 64),
			ACMEOrderURL:           step.orderURL,
		}); err != nil {
			t.Fatal(err)
		}
		stored, err := f.repo.GetVersion(f.ctx, version.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got := deref(stored.ACMEOrderURL); got != step.want {
			t.Fatalf("step %d: order URL = %q, want %q", i, got, step.want)
		}
		if deref(stored.PrivateKeyPEMEncrypted) != `{"key":0}` || deref(stored.KeyFingerprintSHA256) != strings.Repeat("0", 64) {
			t.Fatalf("step %d: the stored private key was replaced", i)
		}
	}
}

func TestRenewalCandidatePagesWithPostgres(t *testing.T) {
	f := newPostgresFixture(t)
	app := f.application(t, "shop")
	day := time.Now().Add(24 * time.Hour).Truncate(time.Microsecond)
	for i := range 7 {
		// Pairs with the same expiry: the ID must break the tie.
		f.issue(t, f.certificate(t, app), IssuanceReasonInitialIssue, day.Add(time.Duration(i/2)*time.Hour))
	}
	all, err := f.repo.ListRenewalCandidates(f.ctx, 100)
	if err != nil || len(all) != 7 {
		t.Fatalf("candidates = %d, %v", len(all), err)
	}
	var want, got []string
	for _, candidate := range all {
		want = append(want, candidate.CertificateID)
	}
	var after RenewalCursor
	for {
		page, err := f.repo.ListRenewalCandidatesAfter(f.ctx, after, 3, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		for _, candidate := range page {
			got = append(got, candidate.CertificateID)
			after = candidate.Cursor()
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("pages = %v, want %v", got, want)
	}
}

func TestFiltersOfAUserWithPostgres(t *testing.T) {
	f := newPostgresFixture(t)
	visible, hidden := f.application(t, "shop"), f.application(t, "payments")
	f.certificate(t, visible)
	f.certificate(t, hidden)
	viewer := f.user(t, userdomain.GlobalRoleUser)
	f.grant(t, visible, viewer, appdomain.GrantRoleViewer)
	service := f.service(f.pool, 0)
	for _, tc := range []struct {
		application, issuer string
		want                int64
	}{
		{want: 1},
		{application: "shop", want: 1},
		{application: visible.ID, want: 1},
		{application: "sho"},
		{application: "payments"},
		{application: hidden.ID},
		{application: "billing"},
		{application: "payments", issuer: f.issuer.Name},
		{issuer: f.issuer.Name, want: 1},
		{issuer: "vault_guess"},
	} {
		list, err := service.ListCertificates(f.ctx, viewer, ListParams{Application: tc.application, Issuer: tc.issuer})
		if err != nil || list.Total != tc.want || int64(len(list.Certificates)) != tc.want {
			t.Errorf("list with application %q and issuer %q = %d of %d, %v, want %d", tc.application, tc.issuer, len(list.Certificates), list.Total, err, tc.want)
		}
		if tc.issuer != "" {
			continue
		}
		summary, err := service.CertificateSummary(f.ctx, viewer, SummaryParams{Application: tc.application})
		if err != nil || summary.Total != tc.want {
			t.Errorf("summary with application %q = %d, %v, want %d", tc.application, summary.Total, err, tc.want)
		}
	}
}
