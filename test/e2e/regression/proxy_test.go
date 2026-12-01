package regression

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// routingProxy is the only outbound proxy in the Certhub server config. It
// accepts CONNECT for the upstream hosts that the harness mocks, and tunnels
// each one to a local TLS front server. It refuses and records every other
// request, so the test can prove that Certhub made no real egress.
type routingProxy struct {
	listener net.Listener
	server   *http.Server

	mu      sync.Mutex
	routes  map[string]string
	denied  []string
	used    map[string]int
	blocked map[string]bool
	// tunnels holds the open client connections of each tunnel, so block
	// can close them. HTTP clients keep tunnels open and reuse them.
	tunnels map[net.Conn]string
}

// block makes CONNECT to hostPort fail, like an upstream outage. Blocked
// requests are not counted as unmocked egress.
func (p *routingProxy) block(hostPort string, blocked bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blocked == nil {
		p.blocked = map[string]bool{}
	}
	hostPort = strings.ToLower(hostPort)
	p.blocked[hostPort] = blocked
	if blocked {
		for conn, host := range p.tunnels {
			if host == hostPort {
				_ = conn.Close()
				delete(p.tunnels, conn)
			}
		}
	}
}

func newRoutingProxy(t *testing.T) *routingProxy {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &routingProxy{listener: listener, routes: map[string]string{}, used: map[string]int{}, tunnels: map[net.Conn]string{}}
	p.server = &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = p.server.Serve(listener) }()
	t.Cleanup(func() { _ = p.server.Close() })
	return p
}

func (p *routingProxy) URL() string {
	return "http://" + p.listener.Addr().String()
}

func (p *routingProxy) route(hostPort, target string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.routes[strings.ToLower(hostPort)] = target
}

func (p *routingProxy) deniedRequests() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := append([]string(nil), p.denied...)
	sort.Strings(out)
	return out
}

func (p *routingProxy) useCount(hostPort string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.used[strings.ToLower(hostPort)]
}

func (p *routingProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		p.deny(r.Method + " " + r.URL.String())
		http.Error(w, "only CONNECT is allowed", http.StatusMethodNotAllowed)
		return
	}
	hostPort := strings.ToLower(r.Host)
	p.mu.Lock()
	if p.blocked[hostPort] {
		p.mu.Unlock()
		http.Error(w, "upstream is blocked by the test", http.StatusBadGateway)
		return
	}
	target, ok := p.routes[hostPort]
	if ok {
		p.used[hostPort]++
	}
	p.mu.Unlock()
	if !ok {
		p.deny("CONNECT " + hostPort)
		http.Error(w, "upstream is not mocked", http.StatusForbidden)
		return
	}
	upstream, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		http.Error(w, "mock upstream is unavailable", http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "hijack is not supported", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = client.Close()
		_ = upstream.Close()
		return
	}
	p.mu.Lock()
	p.tunnels[client] = hostPort
	p.mu.Unlock()
	go func() {
		if buffered.Reader.Buffered() > 0 {
			pending, _ := buffered.Reader.Peek(buffered.Reader.Buffered())
			_, _ = upstream.Write(pending)
		}
		_, _ = io.Copy(upstream, client)
		_ = upstream.Close()
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
		p.mu.Lock()
		delete(p.tunnels, client)
		p.mu.Unlock()
	}()
}

func (p *routingProxy) deny(what string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.denied = append(p.denied, what)
}

// startFront starts a TLS server for host with a certificate from the test CA,
// and routes host:443 to it through the proxy.
func (h *harness) startFront(t *testing.T, host string, handler http.Handler) *httptest.Server {
	t.Helper()
	pair, _, _ := h.ca.issue(t, []string{host}, nil)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	srv.Config.ErrorLog = discardLogger()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	h.proxy.route(host+":443", srv.Listener.Addr().String())
	return srv
}
