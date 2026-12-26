package workers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	acmedomain "github.com/torob/certhub/internal/acme"
	"github.com/torob/certhub/internal/certificates"
	dnsdomain "github.com/torob/certhub/internal/dnsproviders"
	"github.com/torob/certhub/internal/vaultpki"
	"github.com/torob/certhub/pkg/netretry"
)

// newBusyUpstream starts an upstream that refuses every request for some time.
// For the ACME client it also has a directory and nonces.
func newBusyUpstream(t *testing.T, status int, retryAfter string) (*httptest.Server, *int) {
	t.Helper()
	refused := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Replay-Nonce", "nonce")
		switch r.URL.Path {
		case "/directory":
			_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": base + "/new-nonce", "newAccount": base + "/new-account", "newOrder": base + "/new-order"})
		case "/new-nonce":
		default:
			refused++
			w.Header().Set("Retry-After", retryAfter)
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:rateLimited","detail":"too many requests"}`)
		}
	}))
	t.Cleanup(server.Close)
	return server, &refused
}

// The clients are the ones that the server uses, with the same wrapper.
var busyUpstreamClients = map[string]struct {
	code      string
	configure func(*testing.T, *issuanceWorkerFixture, *httptest.Server)
}{
	"acme": {code: "acme_order_create_failed", configure: func(t *testing.T, fixture *issuanceWorkerFixture, server *httptest.Server) {
		configureSuccessfulIssuance(t, fixture)
		_, accountKeyPEM, err := generatePrivateKey(certificates.KeyTypeECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		issuers := fixture.service.Issuers.(fakeIssuerStore)
		issuers.issuer.DirectoryURL = server.URL + "/directory"
		issuers.account.AccountURL = server.URL + "/account/1"
		if issuers.account.PrivateKeyPEMEncrypted, err = fixture.service.KeySet.SealDatabaseValue([]byte(accountKeyPEM), acmeAccountPrivateKeyAAD(issuers.account.ID)); err != nil {
			t.Fatal(err)
		}
		fixture.service.Issuers = issuers
		client := acmedomain.NewOrderClient(server.Client())
		client.HTTPClient = RecordRetryAfter(client.HTTPClient)
		fixture.service.OrderManager = client
	}},
	"cloudflare": {code: "dns_challenge_present_failed", configure: func(t *testing.T, fixture *issuanceWorkerFixture, server *httptest.Server) {
		configureSuccessfulIssuance(t, fixture)
		client := dnsdomain.NewCloudflareClient(RecordRetryAfter(server.Client()))
		client.BaseURL = server.URL
		fixture.service.Cloudflare = client
	}},
	"arvancloud": {code: "dns_challenge_present_failed", configure: func(t *testing.T, fixture *issuanceWorkerFixture, server *httptest.Server) {
		configureSuccessfulIssuance(t, fixture)
		fixture.apps.scopes = []string{"*.arvan.example.net"}
		fixture.store.cert.NormalizedSANs = []string{"api.arvan.example.net"}
		authz := fixture.order.authz["authz-cf"]
		authz.Identifier = "api.arvan.example.net"
		fixture.order.authz["authz-cf"] = authz
		client := dnsdomain.NewArvanCloudClient(RecordRetryAfter(server.Client()))
		client.BaseURL = server.URL
		fixture.service.ArvanCloud = client
	}},
	"vault": {code: "vault_login_failed", configure: func(t *testing.T, fixture *issuanceWorkerFixture, server *httptest.Server) {
		configureVaultIssuance(t, fixture, "app.example.com")
		fixture.service.Issuers.(fakeIssuerStore).issuer.Vault.Address = server.URL
		client := vaultpki.NewClient(server.Client())
		client.HTTP = RecordRetryAfter(client.HTTP)
		fixture.service.Vault = client
	}},
}

// An upstream can limit the requests for longer than the five attempts of a job
// last with the normal delay.
func TestJobWaitsForRetryAfterOfUpstream(t *testing.T) {
	for upstream, tt := range busyUpstreamClients {
		for name, limits := range map[string]struct {
			status     int
			retryAfter string
			attempt    int
			want       time.Duration
		}{
			"requested time":           {status: http.StatusTooManyRequests, retryAfter: "1800", attempt: 1, want: 30 * time.Minute},
			"service unavailable":      {status: http.StatusServiceUnavailable, retryAfter: "900", attempt: 1, want: 15 * time.Minute},
			"at most one hour":         {status: http.StatusTooManyRequests, retryAfter: "604800", attempt: 1, want: time.Hour},
			"not below normal backoff": {status: http.StatusTooManyRequests, retryAfter: "61", attempt: 4, want: 4 * time.Minute},
		} {
			t.Run(upstream+"/"+name, func(t *testing.T) {
				server, refused := newBusyUpstream(t, limits.status, limits.retryAfter)
				fixture := newIssuanceWorkerFixture(t)
				tt.configure(t, &fixture, server)
				fixture.store.claimJob.Attempt = limits.attempt

				started := time.Now()
				job, _, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
				if err == nil || job.Status != certificates.JobStatusPending || job.Attempt != limits.attempt+1 {
					t.Fatalf("job = %s, attempt = %d, err = %v; want a retry", job.Status, job.Attempt, err)
				}
				call := fixture.store.failJobCalls[0]
				if call.FailureCode != tt.code || call.MaxAttempts != defaultIssuanceMaxAttempts {
					t.Fatalf("failure = %s, max attempts = %d", call.FailureCode, call.MaxAttempts)
				}
				elapsed := time.Since(started)
				if call.RetryAfter > limits.want || call.RetryAfter < limits.want-elapsed-time.Second {
					t.Fatalf("next attempt after %s, want %s", call.RetryAfter, limits.want)
				}
				if elapsed > 20*time.Second || *refused == 0 {
					t.Fatalf("the worker waited %s, refused requests = %d", elapsed, *refused)
				}
			})
		}
	}
}

func TestJobKeepsNormalDelayWithoutRetryAfter(t *testing.T) {
	for attempt, want := range map[int]time.Duration{1: 30 * time.Second, 2: time.Minute, 3: 2 * time.Minute, 4: 4 * time.Minute} {
		fixture := newIssuanceWorkerFixture(t)
		configureSuccessfulIssuance(t, &fixture)
		fixture.store.claimJob.Attempt = attempt
		fixture.order.waitOrderErr = errors.New("order poll failed")
		_, _, _ = fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
		if got := fixture.store.failJobCalls[0].RetryAfter; got != want {
			t.Errorf("attempt %d: next attempt after %s, want %s", attempt, got, want)
		}
	}
}

// A request that succeeded after its Retry-After must not delay the job when
// something else fails later.
func TestUpstreamDelayEndsWithTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		delay := &upstreamDelay{}
		if delay.remaining() > 0 {
			t.Fatalf("delay without an upstream = %s", delay.remaining())
		}
		delay.add(50 * time.Second)
		delay.add(20 * time.Second)
		if delay.remaining() != 50*time.Second {
			t.Fatalf("delay = %s, want the longest one", delay.remaining())
		}
		time.Sleep(time.Minute)
		if delay.remaining() > 0 {
			t.Fatalf("delay after its end = %s", delay.remaining())
		}
	})
}

// A CA also sends Retry-After with a good answer, to slow down the polling of an
// order.
func TestRecordRetryAfterIgnoresGoodAnswers(t *testing.T) {
	delay := &upstreamDelay{}
	for _, tt := range []struct {
		status int
		waits  bool
	}{{http.StatusOK, false}, {http.StatusTooManyRequests, true}} {
		client := RecordRetryAfter(&http.Client{Transport: vaultRoundTrip(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tt.status, Header: http.Header{"Retry-After": {"600"}}, Body: http.NoBody, Request: req}, nil
		})})
		req, err := http.NewRequestWithContext(context.WithValue(context.Background(), upstreamDelayKey{}, delay), http.MethodGet, "https://acme.test/order/1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Do(req); err != nil {
			t.Fatal(err)
		}
		if waits := delay.remaining() > 0; waits != tt.waits {
			t.Fatalf("status %d: the job waits = %v", tt.status, waits)
		}
	}
}

// Present and CleanUp repeat single requests and the whole operation. A provider
// that always answers with a short Retry-After can use both budgets, which is
// about 24 minutes for one call.
func TestDNSOperationTimeoutCoversAllRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fixture := newIssuanceWorkerFixture(t)
		configureSuccessfulIssuance(t, &fixture)
		fixture.service.Cloudflare = dnsdomain.NewCloudflareClient(RecordRetryAfter(&http.Client{Transport: vaultRoundTrip(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/zones") {
				zones := io.NopCloser(strings.NewReader(`{"success":true,"result":[{"id":"zone-id","name":"cf.example.com","status":"active"}]}`))
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: zones, Request: req}, nil
			}
			return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {"60"}}, Body: http.NoBody, Request: req}, nil
		})}), netretry.DefaultPolicy())

		started := time.Now()
		job, _, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
		if err == nil || job.Status != certificates.JobStatusPending || fixture.store.failJobCalls[0].FailureCode != "dns_challenge_present_failed" {
			t.Fatalf("job = %s, err = %v, failures = %#v", job.Status, err, fixture.store.failJobCalls)
		}
		// One Present and one CleanUp call, and both reach the limit.
		if elapsed := time.Since(started); elapsed != 2*dnsOperationTimeout {
			t.Fatalf("the attempt took %s, want %s", elapsed, 2*dnsOperationTimeout)
		}
	})
}
