package certificates

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/storage"
)

// job queues one job on a new certificate of the application.
func (f *postgresFixture) job(t *testing.T, app appdomain.Application, reason JobReason) IssuanceJob {
	t.Helper()
	job, err := f.repo.EnsureIssuanceJob(f.ctx, EnsureIssuanceJobParams{CertificateID: f.certificate(t, app).ID, Reason: reason, NextRunAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	return job
}

func (f *postgresFixture) claim(t *testing.T, repo Repository, worker string) IssuanceJob {
	t.Helper()
	job, err := repo.ClaimNextIssuanceJob(f.ctx, ClaimIssuanceJobParams{WorkerID: worker, LockedUntil: time.Now().Add(time.Hour)})
	if errors.Is(err, storage.ErrNoRows) {
		return IssuanceJob{}
	}
	if err != nil {
		t.Fatal(err)
	}
	return job
}

func (f *postgresFixture) succeed(t *testing.T, job IssuanceJob) {
	t.Helper()
	if _, err := f.repo.SucceedIssuanceJob(f.ctx, SucceedIssuanceJobParams{JobID: job.ID, WorkerID: *job.LockedBy}); err != nil {
		t.Fatal(err)
	}
}

// retry ends the attempt of a claimed job. The next attempt is due in an hour.
func (f *postgresFixture) retry(t *testing.T, job IssuanceJob) IssuanceJob {
	t.Helper()
	message := "timeout"
	job, err := f.repo.FailIssuanceJob(f.ctx, FailIssuanceJobParams{JobID: job.ID, WorkerID: *job.LockedBy, FailureCode: "acme_order_create_failed", FailureMessage: &message, Retryable: true, MaxAttempts: 5, RetryAfter: time.Hour})
	if err != nil || job.Status != JobStatusPending {
		t.Fatalf("failed job = %#v, %v", job, err)
	}
	return job
}

func (f *postgresFixture) emptyQueue(t *testing.T) {
	t.Helper()
	f.exec(t, `update certificate_issuance_jobs set status = 'canceled', completed_at = now(), locked_by = null, locked_until = null where status in ('pending', 'running')`)
}

func TestClaimIsFairWithPostgres(t *testing.T) {
	f := newPostgresFixture(t)
	busy, quiet := f.application(t, "busy"), f.application(t, "quiet")
	requireClaims := func(t *testing.T, want ...IssuanceJob) []IssuanceJob {
		t.Helper()
		var claimed []IssuanceJob
		for i, job := range want {
			got := f.claim(t, f.repo, "worker")
			if got.ID != job.ID {
				t.Fatalf("claim %d = %s %s, want %s %s", i+1, got.Reason, got.ID, job.Reason, job.ID)
			}
			claimed = append(claimed, got)
		}
		return claimed
	}
	// The two applications draw lots, so either job can be the first one.
	requireBoth := func(t *testing.T, one, other IssuanceJob) {
		t.Helper()
		first, second := f.claim(t, f.repo, "worker"), f.claim(t, f.repo, "worker")
		if first.ID == other.ID {
			first, second = second, first
		}
		if first.ID != one.ID || second.ID != other.ID {
			t.Fatalf("claims = %s and %s, want %s and %s", first.ID, second.ID, one.ID, other.ID)
		}
	}

	t.Run("applications take turns", func(t *testing.T) {
		defer f.emptyQueue(t)
		var first [5]IssuanceJob
		for i := range first {
			first[i] = f.job(t, busy, JobReasonInitialIssue)
		}
		later, last := f.job(t, quiet, JobReasonInitialIssue), f.job(t, quiet, JobReasonInitialIssue)
		requireBoth(t, first[0], later)
		requireBoth(t, first[1], last)
		requireClaims(t, first[2])
		// The quiet application has no running job any more, so its next job
		// goes before the older jobs of the busy one.
		f.exec(t, `update certificate_issuance_jobs set status = 'succeeded', completed_at = now(), locked_by = null, locked_until = null where id in ($1, $2)`, later.ID, last.ID)
		requireClaims(t, f.job(t, quiet, JobReasonInitialIssue), first[3], first[4])
		if got := f.claim(t, f.repo, "worker"); got.ID != "" {
			t.Fatalf("claim from an empty queue = %#v", got)
		}
	})

	t.Run("priority inside one application", func(t *testing.T) {
		defer f.emptyQueue(t)
		jobs := map[JobReason]IssuanceJob{}
		for _, reason := range []JobReason{JobReasonInitialIssue, JobReasonReissue, JobReasonKeyRotation, JobReasonDNSCleanup, JobReasonRenewal, JobReasonRevocationRetry} {
			jobs[reason] = f.job(t, busy, reason)
		}
		requireClaims(t, jobs[JobReasonDNSCleanup], jobs[JobReasonRenewal], jobs[JobReasonRevocationRetry], jobs[JobReasonReissue], jobs[JobReasonKeyRotation], jobs[JobReasonInitialIssue])
	})

	// The chance that a job loses 40 fair draws in a row is 1 to 2^40.
	requireSoon := func(t *testing.T, waiting IssuanceJob) {
		t.Helper()
		for range 40 {
			job := f.claim(t, f.repo, "worker")
			if job.ID == waiting.ID {
				return
			}
			f.succeed(t, job)
		}
		t.Fatalf("the job for %s got no turn in 40 claims", waiting.Reason)
	}

	// With one worker, no application has a running job when the worker claims.
	// The busy application must not win each time, also not with renewals.
	for _, reason := range []JobReason{JobReasonInitialIssue, JobReasonRenewal} {
		t.Run("one worker and many jobs for "+string(reason), func(t *testing.T) {
			defer f.emptyQueue(t)
			for range 45 {
				f.job(t, busy, reason)
			}
			requireSoon(t, f.job(t, quiet, JobReasonInitialIssue))
		})
	}

	// Renewals that fail again and again are due again and again, and new
	// certificates can come all the time. One of them must not hold back the
	// other in the same application.
	retried := func(t *testing.T) IssuanceJob {
		job := f.job(t, busy, JobReasonRenewal)
		f.exec(t, `update certificate_issuance_jobs set attempt = 2 where id = $1`, job.ID)
		return job
	}
	t.Run("new certificate and later retries of renewals", func(t *testing.T) {
		defer f.emptyQueue(t)
		waiting := f.job(t, busy, JobReasonInitialIssue)
		for range 45 {
			retried(t)
		}
		requireSoon(t, waiting)
	})
	t.Run("retry of a renewal and earlier new certificates", func(t *testing.T) {
		defer f.emptyQueue(t)
		for range 45 {
			f.job(t, busy, JobReasonInitialIssue)
		}
		requireSoon(t, retried(t))
	})

	t.Run("first attempts of renewals go first", func(t *testing.T) {
		defer f.emptyQueue(t)
		created, retried := f.job(t, busy, JobReasonInitialIssue), f.job(t, busy, JobReasonReissue)
		f.exec(t, `update certificate_issuance_jobs set attempt = 2 where id = $1`, retried.ID)
		requireClaims(t, f.job(t, busy, JobReasonRenewal), created, retried)
	})

	t.Run("expired lease and retry", func(t *testing.T) {
		defer f.emptyQueue(t)
		job := f.job(t, busy, JobReasonInitialIssue)
		requireClaims(t, job)
		renewed, err := f.repo.RenewIssuanceJobLease(f.ctx, RenewIssuanceJobLeaseParams{JobID: job.ID, WorkerID: "worker", LockedUntil: time.Now().Add(2 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		// next_run_at is only the time from which the job may run.
		if !renewed.NextRunAt.Equal(job.NextRunAt) {
			t.Fatalf("next_run_at of a running job = %s, want %s", renewed.NextRunAt, job.NextRunAt)
		}
		if got := f.claim(t, f.repo, "other"); got.ID != "" {
			t.Fatalf("another worker claimed a job with a live lease: %#v", got)
		}
		// The worker crashed and its lease ran out.
		newer := f.job(t, busy, JobReasonInitialIssue)
		f.exec(t, `update certificate_issuance_jobs set locked_until = now() - interval '1 second' where id = $1`, job.ID)
		taken := f.claim(t, f.repo, "other")
		if taken.ID != job.ID || taken.Attempt != 2 || taken.LockedBy == nil || *taken.LockedBy != "other" {
			t.Fatalf("claim after the lease expired = %#v", taken)
		}
		requireClaims(t, newer)
		f.retry(t, taken)
		if got := f.claim(t, f.repo, "worker"); got.ID != "" {
			t.Fatalf("claimed a job before its retry time: %#v", got)
		}
		f.exec(t, `update certificate_issuance_jobs set next_run_at = now() where id = $1`, job.ID)
		if got := f.claim(t, f.repo, "worker"); got.ID != job.ID || got.Attempt != 3 {
			t.Fatalf("claim at the retry time = %#v", got)
		}
	})
}

// Workers poll at the same time. Each of them must take another job, and one
// application must not get all of them while another one waits.
func TestParallelClaimsWithPostgres(t *testing.T) {
	f := newPostgresFixture(t)
	busy, quiet := f.application(t, "busy"), f.application(t, "quiet")
	oldest := f.job(t, busy, JobReasonInitialIssue)
	for range 59 {
		f.job(t, busy, JobReasonInitialIssue)
	}
	waiting := f.job(t, quiet, JobReasonInitialIssue)

	open, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Rollback(context.Background())
	first := f.claim(t, NewRepository(open), "first")
	// This claim cannot see the first one, which is not committed.
	second := f.claim(t, f.repo, "second")
	if first.ID == waiting.ID {
		first, second = second, first
	}
	if first.ID != oldest.ID || second.ID != waiting.ID {
		t.Fatalf("parallel claims = %s and %s, want the oldest job of each application", first.ID, second.ID)
	}
	if err := open.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	claimed := map[string]int{}
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			// A claim can find every candidate locked, so a worker tries again
			// like the poll loop does.
			for misses := 0; misses < 20; {
				job, err := f.repo.ClaimNextIssuanceJob(f.ctx, ClaimIssuanceJobParams{WorkerID: fmt.Sprintf("worker-%d", worker), LockedUntil: time.Now().Add(time.Hour)})
				switch {
				case errors.Is(err, storage.ErrNoRows):
					misses++
					time.Sleep(time.Millisecond)
				case err != nil:
					t.Error(err)
					return
				default:
					misses = 0
					mu.Lock()
					claimed[job.ID]++
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	if len(claimed) != 59 {
		t.Errorf("claimed %d jobs, want 59", len(claimed))
	}
	for id, times := range claimed {
		if times != 1 {
			t.Errorf("job %s was claimed %d times", id, times)
		}
	}
}

// A claim sorts all waiting jobs. The limit of new certificates keeps the queue
// short, but a claim must also end soon when an admin turned it off.
func TestClaimWithALongQueueWithPostgres(t *testing.T) {
	f := newPostgresFixture(t)
	busy, quiet := f.application(t, "busy"), f.application(t, "quiet")
	// Failed versions are the cheapest rows that a job can belong to.
	cert := f.certificate(t, busy)
	f.exec(t, `
insert into certificate_versions (id, certificate_id, version, status, reason, started_at, completed_at, failure_code)
select gen_random_uuid(), $1, n, 'failed', 'initial_issue', now(), now(), 'test'
from generate_series(1, 30000) n`, cert.ID)
	f.exec(t, `
insert into certificate_issuance_jobs (id, certificate_id, certificate_version_id, reason)
select gen_random_uuid(), certificate_id, id, 'initial_issue'
from certificate_versions
where certificate_id = $1`, cert.ID)
	f.exec(t, `analyze`)
	var waiting [3]IssuanceJob
	for i := range waiting {
		waiting[i] = f.job(t, quiet, JobReasonInitialIssue)
	}
	fastest := time.Hour
	for i := range waiting {
		start := time.Now()
		first, second := f.claim(t, f.repo, "worker"), f.claim(t, f.repo, "worker")
		fastest = min(fastest, time.Since(start)/2)
		if first.ID == waiting[i].ID {
			first, second = second, first
		}
		if first.CertificateID != cert.ID || second.ID != waiting[i].ID {
			t.Fatalf("claims = %s and %s, want one job of each application", first.CertificateID, second.CertificateID)
		}
	}
	t.Logf("fastest claim: %s", fastest)
	if fastest > time.Second {
		t.Errorf("a claim with 30000 waiting jobs took %s", fastest)
	}
}
