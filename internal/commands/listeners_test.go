package commands

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/config"
	"github.com/torob/certhub/internal/httpapi"
	"github.com/torob/certhub/pkg/certhubclient"
	"github.com/torob/certhub/pkg/netretry"
)

func TestListenersLimitEachPhaseOfAConnection(t *testing.T) {
	cfg := &config.Config{HTTP: config.HTTPConfig{BindAddr: ":8443", MetricsBindAddr: "127.0.0.1:9090"}}
	for name, server := range map[string]*http.Server{
		"public":  newPublicServer(cfg, http.NotFoundHandler(), nil),
		"metrics": newMetricsServer(cfg, http.NotFoundHandler()),
	} {
		for limit, value := range map[string]time.Duration{
			"ReadHeaderTimeout": server.ReadHeaderTimeout,
			"ReadTimeout":       server.ReadTimeout,
			"WriteTimeout":      server.WriteTimeout,
			"IdleTimeout":       server.IdleTimeout,
		} {
			if value <= 0 {
				t.Errorf("%s listener has no %s", name, limit)
			}
		}
		if server.MaxHeaderBytes <= 0 || server.MaxHeaderBytes >= http.DefaultMaxHeaderBytes {
			t.Errorf("%s listener MaxHeaderBytes = %d", name, server.MaxHeaderBytes)
		}
	}
}

func TestNewMetricsServer(t *testing.T) {
	handler := http.NotFoundHandler()
	if server := newMetricsServer(&config.Config{}, handler); server != nil {
		t.Fatalf("metrics server without http.metrics_bind_addr = %#v, want nil", server)
	}
	cfg := &config.Config{HTTP: config.HTTPConfig{BindAddr: ":8443", MetricsBindAddr: "127.0.0.1:9090"}}
	server := newMetricsServer(cfg, handler)
	if server == nil || server.Addr != "127.0.0.1:9090" || server.TLSConfig != nil {
		t.Fatalf("metrics server = %#v", server)
	}
}

// A handler that waits for an upstream until its last retry must still be able
// to send its answer.
func TestWriteTimeoutCoversTheSlowestUpstreamCall(t *testing.T) {
	client, err := config.NewOutboundHTTPClient(config.OutboundHTTPConfig{}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := netretry.DefaultPolicy()
	slowest := client.Timeout * time.Duration(policy.MaxAttempts)
	backoff := policy.InitialBackoff
	for range policy.MaxAttempts - 1 {
		slowest += min(backoff, policy.MaxBackoff)
		backoff *= 2
	}
	if client.Timeout <= 0 || httpWriteTimeout < slowest+time.Minute {
		t.Fatalf("httpWriteTimeout = %s, one upstream call takes up to %s", httpWriteTimeout, slowest)
	}
}

func TestPublicServerAcceptsLongHeaders(t *testing.T) {
	// Every character needs three bytes in the URL.
	code, state := strings.Repeat("+", 4096), strings.Repeat("=", 4096)
	query := url.Values{"code": {code}, "state": {state}}.Encode()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("code") != code || r.URL.Query().Get("state") != state {
			t.Errorf("the handler got a different query")
		}
	})
	server := httptest.NewUnstartedServer(nil)
	server.Config = newPublicServer(&config.Config{}, handler, nil)
	server.Start()
	defer server.Close()

	get := func(headers map[string]string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, server.URL+"/v1/auth/oidc/callback?"+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range headers {
			req.Header.Set(name, value)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if status := get(map[string]string{
		"Referer":         "https://idp.example.com/login?" + query,
		"Authorization":   "Bearer " + strings.Repeat("A", 4096),
		"X-Forwarded-For": strings.Repeat("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff, ", 20) + "192.0.2.1",
	}); status != http.StatusOK {
		t.Fatalf("long callback status = %d", status)
	}
	if status := get(map[string]string{"X-Padding": strings.Repeat("a", 2*httpMaxHeaderBytes)}); status != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("status of a request with too long headers = %d", status)
	}
}

// closeRecorder is a connection that only records its end.
type closeRecorder struct {
	net.Conn
	closed bool
}

func (c *closeRecorder) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)} }

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

func TestListenersLimitTheirConnections(t *testing.T) {
	cfg := &config.Config{HTTP: config.HTTPConfig{BindAddr: ":8443", MetricsBindAddr: "127.0.0.1:9090"}}
	for name, tc := range map[string]struct {
		server *http.Server
		max    int
	}{
		"public":  {newPublicServer(cfg, http.NotFoundHandler(), nil), 2048},
		"metrics": {newMetricsServer(cfg, http.NotFoundHandler()), 256},
	} {
		first := &closeRecorder{}
		tc.server.ConnContext(context.Background(), first)
		for range tc.max - 1 {
			tc.server.ConnContext(context.Background(), &closeRecorder{})
		}
		if first.closed {
			t.Errorf("%s listener closed a connection at %d connections", name, tc.max)
		}
		last := &closeRecorder{}
		tc.server.ConnContext(context.Background(), last)
		if !first.closed || last.closed {
			t.Errorf("%s listener above %d connections: closed the first = %t, the last = %t", name, tc.max, first.closed, last.closed)
		}
	}
}

func TestPublicTLSListener(t *testing.T) {
	output := filepath.Join(newCommandTempDir(t), "self-certificate")
	cfg := &config.Config{
		Server:          config.ServerConfig{PublicHostname: "certhub.example.com"},
		SelfCertificate: config.SelfCertificateConfig{SyncEnabled: true, OutputDir: output},
		TLS:             config.TLSConfig{CertFile: filepath.Join(output, "current", "fullchain.pem"), KeyFile: filepath.Join(output, "current", "privkey.pem")},
	}
	loader, err := config.NewTLSCertificateLoader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := newPublicServer(cfg, httpapi.New(cfg).Handler(), loader)
	server.ErrorLog = log.New(io.Discard, "", 0)
	go func() { _ = server.ServeTLS(listener, "", "") }()
	defer server.Close()

	// publish works like the sync of the server: a new release directory, and
	// then a new current link.
	roots := x509.NewCertPool()
	publish := func(release string) *rsa.PrivateKey {
		t.Helper()
		dir := filepath.Join(output, "releases", release)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		key := newRSAKey(t)
		writeCertificatePEM(t, filepath.Join(dir, "fullchain.pem"), key)
		writePrivateKeyPEM(t, filepath.Join(dir, "privkey.pem"), key)
		pem, err := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			t.Fatalf("read the certificate: %v", err)
		}
		if err := os.Symlink(filepath.Join("releases", release), filepath.Join(output, "next")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(output, "next"), filepath.Join(output, "current")); err != nil {
			t.Fatal(err)
		}
		return key
	}
	dial := func(protocols ...string) (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", listener.Addr().String(), &tls.Config{
			RootCAs: roots, ServerName: "certhub.example.com", NextProtos: protocols,
		})
	}

	if _, err := dial("http/1.1"); err == nil {
		t.Fatal("a handshake worked before the first certificate")
	}
	first := publish("1")
	conn, err := dial("h2", "http/1.1")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if state.NegotiatedProtocol != "http/1.1" || !first.PublicKey.Equal(state.PeerCertificates[0].PublicKey) {
		t.Fatalf("protocol = %q, certificate = %v", state.NegotiatedProtocol, state.PeerCertificates[0].Subject)
	}
	if _, err := dial("h2"); err == nil {
		t.Fatal("the listener accepted a client that speaks only HTTP/2")
	}

	// The CLI and the operator use this transport. It prefers HTTP/2.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if !transport.ForceAttemptHTTP2 {
		t.Fatal("the default transport does not try HTTP/2")
	}
	transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Get("https://certhub.example.com/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Proto != "HTTP/1.1" {
		t.Fatalf("%s %s", resp.Proto, resp.Status)
	}
	api, err := certhubclient.New("https://certhub.example.com", "cth_app_v1_"+strings.Repeat("A", 43), certhubclient.WithHTTPClient(client), certhubclient.WithRetryPolicy(netretry.Policy{}))
	if err != nil {
		t.Fatal(err)
	}
	// This API has no services, so 503 is its answer.
	_, meta, err := api.EnsureCertificate(context.Background(), certhubclient.CertificateCriteria{Domains: []string{"api.example.com"}}, certhubclient.RequestOptions{})
	if err == nil || meta.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("sync request: status = %d err = %v", meta.StatusCode, err)
	}

	// A new certificate is for new connections. Open ones continue.
	second := publish("2")
	renewed, err := dial("http/1.1")
	if err != nil {
		t.Fatal(err)
	}
	defer renewed.Close()
	if !second.PublicKey.Equal(renewed.ConnectionState().PeerCertificates[0].PublicKey) {
		t.Fatal("a new connection got the old certificate")
	}
	if _, err := io.WriteString(conn, "GET /healthz HTTP/1.1\r\nHost: certhub.example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	old, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || old.StatusCode != http.StatusOK {
		t.Fatalf("the open connection failed after the renewal: %v %v", old, err)
	}
}

func freeListenAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

func TestRunLimitsBothListenersWithPostgres(t *testing.T) {
	dbURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set")
	}
	publicAddr, metricsAddr := freeListenAddr(t), freeListenAddr(t)
	configPath := writeCommandConfigInDir(t, newCommandTempDir(t), commandTestDatabaseURL(t, dbURL), "")
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`bind_addr: "127.0.0.1:0"`), []byte(`bind_addr: "`+publicAddr+`"`+"\n  metrics_bind_addr: \""+metricsAddr+`"`), 1)
	if err := os.WriteFile(configPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	var stderr bytes.Buffer
	exit := make(chan int, 1)
	go func() {
		exit <- (ServerRunner{Stdout: io.Discard, Stderr: &stderr}).Execute(ctx, []string{"run", "--migrate", "--config", configPath})
	}()
	// A pooled client can leave a connection that never sent a request, and the
	// server waits for it until its shutdown time is over.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for _, target := range []string{"http://" + publicAddr + "/readyz", "http://" + metricsAddr + "/metrics"} {
		for {
			resp, err := client.Get(target)
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					break
				}
			}
			select {
			case code := <-exit:
				t.Fatalf("run ended with code %d: %s", code, stderr.String())
			case <-time.After(50 * time.Millisecond):
			}
		}
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Padding", strings.Repeat("a", 2*httpMaxHeaderBytes))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
			t.Errorf("%s with too long headers = %d", target, resp.StatusCode)
		}
	}
	stop()
	if code := <-exit; code != 0 {
		t.Fatalf("run ended with code %d: %s", code, stderr.String())
	}
}
