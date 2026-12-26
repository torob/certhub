package acme

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/torob/certhub/pkg/netretry"
)

// newACMEServer starts a CA that answers the directory and nonce requests. The
// directory entries point to the server itself, except for the entries in
// directory. Every other request goes to handler.
func newACMEServer(t *testing.T, directory map[string]string, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		// The directory reply has no nonce, so the client must use newNonce.
		if r.URL.Path != "/directory" {
			w.Header().Set("Replay-Nonce", "nonce")
		}
		switch r.URL.Path {
		case "/directory":
			entries := map[string]string{
				"newNonce":   base + "/new-nonce",
				"newAccount": base + "/new-account",
				"newOrder":   base + "/new-order",
				"revokeCert": base + "/revoke-cert",
			}
			for name, value := range directory {
				entries[name] = value
			}
			_ = json.NewEncoder(w).Encode(entries)
		case "/new-nonce":
		default:
			handler(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func testOrderParams(t *testing.T, server *httptest.Server) OrderClientParams {
	t.Helper()
	_, keyPEM, err := newECDSAPrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	return OrderClientParams{DirectoryURL: server.URL + "/directory", AccountURL: server.URL + "/acct/1", AccountPrivateKeyPEM: keyPEM}
}

func TestClientsLimitDecompressedResponseBody(t *testing.T) {
	padding := strings.Repeat("a", 64<<10)
	// The body is a valid order, so only its size can make the call fail.
	serve := func(size int) *httptest.Server {
		return newACMEServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Accept-Encoding") != "gzip" {
				t.Errorf("Accept-Encoding = %q", r.Header.Get("Accept-Encoding"))
			}
			w.Header().Set("Content-Encoding", "gzip")
			body := gzip.NewWriter(w)
			defer body.Close()
			_, _ = io.WriteString(body, `{"status":"ready","padding":"`)
			for written := 0; written < size; written += len(padding) {
				_, _ = io.WriteString(body, padding)
			}
			_, _ = io.WriteString(body, `"}`)
		})
	}
	fetch := func(server *httptest.Server) error {
		_, err := NewOrderClient(server.Client()).FetchOrder(context.Background(), FetchOrderParams{OrderClientParams: testOrderParams(t, server), OrderURL: server.URL + "/order/1"})
		return err
	}
	if err := fetch(serve(maxResponseBytes / 2)); err != nil {
		t.Fatalf("reply below the limit: %v", err)
	}
	if err := fetch(serve(maxResponseBytes)); !errors.Is(err, ErrOrderOperation) {
		t.Fatalf("reply above the limit: error = %v; want ErrOrderOperation", err)
	}
}

func TestClientsStopRetriesOnLongRetryAfter(t *testing.T) {
	var requests atomic.Int32
	server := newACMEServer(t, nil, func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Retry-After", "31536000")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	// The context ends the test when the client waits for the CA.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := NewOrderClient(server.Client())
	params := testOrderParams(t, server)
	for name, call := range map[string]func() error{
		"order": func() error {
			_, err := client.CreateOrder(ctx, CreateOrderParams{OrderClientParams: params, Identifiers: []string{"example.com"}})
			return err
		},
		"authorization": func() error {
			_, err := client.FetchAuthorization(ctx, FetchAuthorizationParams{OrderClientParams: params, AuthorizationURL: server.URL + "/authz/1"})
			return err
		},
		"challenge": func() error {
			return client.AcceptChallenge(ctx, AcceptChallengeParams{OrderClientParams: params, ChallengeURL: server.URL + "/challenge/1", Token: "token"})
		},
		"account": func() error {
			_, err := NewAccountClient(server.Client(), netretry.DefaultPolicy()).RegisterOrReuseAccount(ctx, AccountRegistrationParams{DirectoryURL: params.DirectoryURL, Email: "platform@example.com"})
			return err
		},
	} {
		requests.Store(0)
		if err := call(); err == nil || ctx.Err() != nil {
			t.Fatalf("%s: error = %v; context = %v", name, err, ctx.Err())
		}
		if got := requests.Load(); got != 1 {
			t.Fatalf("%s: requests = %d; want 1", name, got)
		}
	}
}
