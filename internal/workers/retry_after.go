package workers

import (
	"net/http"
	"sync"
	"time"

	"github.com/torob/certhub/internal/config"
	"github.com/torob/certhub/pkg/netretry"
)

// maxUpstreamDelay limits how long an upstream can delay the next attempt of a
// job.
const maxUpstreamDelay = time.Hour

// upstreamDelay is the time that the upstream servers of one job attempt ask
// the worker to wait. The context of the attempt has it under upstreamDelayKey.
type upstreamDelay struct {
	mu    sync.Mutex
	until time.Time
}

type upstreamDelayKey struct{}

func (d *upstreamDelay) add(delay time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if until := time.Now().Add(delay); until.After(d.until) {
		d.until = until
	}
}

// remaining is negative when no upstream asked for a delay, or when the time
// is over already.
func (d *upstreamDelay) remaining() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return min(time.Until(d.until), maxUpstreamDelay)
}

// RecordRetryAfter returns a copy of an ACME, DNS provider, or Vault HTTP
// client for the issuance workers. When the upstream refuses a request with a
// Retry-After header, the next attempt of the job waits that long. The clients
// turn the response into an error without this time.
//
// Wrap the finished client, not the client that its constructor gets: a
// constructor that refuses local destinations must find the transport of
// config.NewOutboundHTTPClient.
func RecordRetryAfter(client *http.Client) *http.Client {
	return config.WrapOutboundTransport(client, func(base http.RoundTripper) http.RoundTripper {
		return retryAfterTransport{base: base}
	})
}

type retryAfterTransport struct {
	base http.RoundTripper
}

func (t retryAfterTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if resp == nil || resp.StatusCode < http.StatusBadRequest {
		return resp, err
	}
	if delay, ok := req.Context().Value(upstreamDelayKey{}).(*upstreamDelay); ok {
		delay.add(netretry.ParseRetryAfter(resp.Header.Get("Retry-After"), time.Now().UTC()))
	}
	return resp, err
}
