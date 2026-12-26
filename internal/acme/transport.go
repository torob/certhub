package acme

import (
	"crypto"
	"net/http"
	"time"

	"github.com/torob/certhub/internal/config"
	"github.com/torob/certhub/pkg/netretry"
	xacme "golang.org/x/crypto/acme"
)

// maxResponseBytes limits one ACME response body after decompression. Real
// replies, certificate chains included, have a few KiB.
const maxResponseBytes = 4 << 20

// newACMEClient returns a client of the ACME library with the response limit of
// Certhub and its retry policy.
func newACMEClient(httpClient *http.Client, policy netretry.Policy, directoryURL string, key crypto.Signer) *xacme.Client {
	return &xacme.Client{
		Key: key,
		HTTPClient: config.WrapOutboundTransport(httpClient, func(base http.RoundTripper) http.RoundTripper {
			return guardedTransport{base: base}
		}),
		DirectoryURL: directoryURL,
		UserAgent:    "certhub",
		RetryBackoff: func(n int, _ *http.Request, resp *http.Response) time.Duration {
			retryAfter := time.Duration(0)
			if resp != nil {
				retryAfter = netretry.ParseRetryAfter(resp.Header.Get("Retry-After"), time.Now().UTC())
			}
			return netretry.Backoff(policy, n, retryAfter)
		},
	}
}

// guardedTransport does a check that golang.org/x/crypto/acme leaves out: the
// library reads JSON and error replies without a size limit.
type guardedTransport struct {
	base http.RoundTripper
}

func (t guardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		resp.Body = http.MaxBytesReader(nil, resp.Body, maxResponseBytes)
	}
	return resp, err
}
