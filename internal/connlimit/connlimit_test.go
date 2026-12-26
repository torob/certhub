package connlimit

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fakeConn is a connection that only knows whether it was closed.
type fakeConn struct {
	net.Conn
	closed  bool
	onClose func()
}

func (c *fakeConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1} }

func (c *fakeConn) Close() error {
	c.closed = true
	if c.onClose != nil {
		c.onClose()
	}
	return nil
}

// fakeServer calls the hooks of a server in the same order as net/http.
type fakeServer struct {
	*http.Server
	t     *testing.T
	limit *limiter
	conns map[string]*fakeConn
}

func newFakeServer(t *testing.T, server *http.Server, max int) *fakeServer {
	return &fakeServer{Server: server, t: t, limit: apply(server, max), conns: map[string]*fakeConn{}}
}

func (s *fakeServer) open(name string) context.Context {
	s.t.Helper()
	conn := &fakeConn{}
	s.conns[name] = conn
	ctx := s.ConnContext(context.Background(), conn)
	s.set(name, http.StateNew)
	return ctx
}

func (s *fakeServer) set(name string, states ...http.ConnState) {
	s.t.Helper()
	for _, state := range states {
		s.ConnState(s.conns[name], state)
		if err := s.limit.check(); err != nil {
			s.t.Errorf("after %s of %s: %v", state, name, err)
		}
	}
}

func (s *fakeServer) closed() string {
	var names []string
	for name, conn := range s.conns {
		if conn.closed {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return strings.Join(names, " ")
}

func (l *limiter) counts() (waiting, active int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.all.waiting.Len(), l.all.active.Len()
}

func (l *limiter) check() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	own := 0
	for _, source := range l.sources {
		own += source.len()
	}
	if len(l.conns) > l.max || l.all.len() != len(l.conns) || own != len(l.conns) {
		return fmt.Errorf("%d connections, %d in the common group, %d in the groups of the sources, the maximum is %d", len(l.conns), l.all.len(), own, l.max)
	}
	return nil
}

func TestNewConnectionClosesTheOldestOne(t *testing.T) {
	for _, tc := range []struct {
		name string
		max  int
		run  func(*fakeServer)
		want string
	}{
		{"at the limit", 4, func(s *fakeServer) {
			for _, name := range []string{"a", "b", "c", "d"} {
				s.open(name)
			}
		}, ""},
		{"longest without a request", 4, func(s *fakeServer) {
			for _, name := range []string{"a", "b", "c", "d"} {
				s.open(name)
			}
			s.set("a", http.StateActive, http.StateIdle) // waits since now
			s.open("e")
			s.open("f")
		}, "b c"},
		{"a request does not count as waiting", 4, func(s *fakeServer) {
			for _, name := range []string{"a", "b", "c", "d"} {
				s.open(name)
			}
			s.set("a", http.StateActive)
			s.open("e")
		}, "b"},
		{"oldest request", 4, func(s *fakeServer) {
			for _, name := range []string{"a", "b", "c", "d"} {
				s.open(name)
				s.set(name, http.StateActive)
			}
			s.set("a", http.StateIdle, http.StateActive) // a newer request
			s.open("e")
		}, "b"},
		{"new clients can send their request", 8, func(s *fakeServer) {
			for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
				s.open(name)
				s.set(name, http.StateActive)
			}
			for _, name := range []string{"new1", "new2", "new3"} {
				s.open(name)
			}
			s.set("new1", http.StateActive)
		}, "a b c"},
		{"many clients without a request", 8, func(s *fakeServer) {
			for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
				s.open(name)
				s.set(name, http.StateActive)
			}
			for _, name := range []string{"new1", "new2", "new3", "new4", "new5"} {
				s.open(name)
			}
		}, "a b c new1 new2"},
		{"closed and hijacked connections do not count", 4, func(s *fakeServer) {
			for _, name := range []string{"a", "b", "c", "d"} {
				s.open(name)
			}
			s.set("b", http.StateClosed)
			s.set("c", http.StateActive, http.StateHijacked)
			s.open("e")
			s.open("f")
		}, ""},
		{"a closed connection still changes its state", 2, func(s *fakeServer) {
			for _, name := range []string{"a", "b", "c"} {
				s.open(name)
			}
			s.set("a", http.StateActive, http.StateIdle, http.StateClosed)
			s.open("d")
		}, "a b"},
		{"a connection ends while it is closed", 2, func(s *fakeServer) {
			s.open("a")
			s.open("b")
			s.conns["a"].onClose = func() { s.set("a", http.StateClosed) }
			s.open("c")
		}, "a"},
		{"one connection", 1, func(s *fakeServer) {
			s.open("a")
			s.set("a", http.StateActive)
			s.open("b")
		}, "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFakeServer(t, &http.Server{}, tc.max)
			tc.run(s)
			if got := s.closed(); got != tc.want {
				t.Errorf("closed %q, want %q", got, tc.want)
			}
			for name := range s.conns {
				s.set(name, http.StateClosed)
			}
			if left := len(s.limit.conns); left != 0 {
				t.Errorf("%d connections stay after all are closed", left)
			}
		})
	}
}

func TestClosedConnectionEndsItsContext(t *testing.T) {
	s := newFakeServer(t, &http.Server{}, 2)
	first, second := s.open("a"), s.open("b")
	if first.Err() != nil {
		t.Fatal(first.Err())
	}
	s.open("c")
	if !errors.Is(first.Err(), context.Canceled) || second.Err() != nil {
		t.Fatalf("contexts = %v, %v", first.Err(), second.Err())
	}
}

func TestApplyKeepsTheHooksOfTheServer(t *testing.T) {
	type key struct{}
	var states []http.ConnState
	s := newFakeServer(t, &http.Server{
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context { return context.WithValue(ctx, key{}, "kept") },
		ConnState:   func(_ net.Conn, state http.ConnState) { states = append(states, state) },
	}, 1)
	if got := s.open("a").Value(key{}); got != "kept" {
		t.Errorf("context value = %v", got)
	}
	s.set("a", http.StateActive, http.StateClosed)
	if !slices.Equal(states, []http.ConnState{http.StateNew, http.StateActive, http.StateClosed}) {
		t.Errorf("states = %v", states)
	}
}

// Close of a TLS connection first sends an alert. That waits for seconds when
// the client does not read, and the accept loop would wait too.
func TestNewConnectionDoesNotWaitForAnOldTLSClient(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	server.StartTLS()
	defer server.Close()
	client, conn := net.Pipe()
	defer client.Close()
	secure := tls.Server(conn, server.TLS)
	handshake := make(chan error, 1)
	go func() {
		handshake <- tls.Client(client, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}).Handshake()
	}()
	if err := errors.Join(secure.Handshake(), <-handshake); err != nil {
		t.Fatal(err)
	}

	s := newFakeServer(t, &http.Server{}, 1)
	s.ConnContext(context.Background(), secure)
	start := time.Now()
	s.open("new")
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the new connection waited %s", took)
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("the old connection is still open")
	}
}

// startServer serves some long and short answers over TLS.
func startServer(t *testing.T, max int) (*httptest.Server, *limiter) {
	t.Helper()
	long := make([]byte, 32<<20) // more than the socket buffers
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	mux.HandleFunc("/long", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(long) })
	mux.HandleFunc("/body", func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) })
	server := httptest.NewUnstartedServer(mux)
	server.Config.ErrorLog = log.New(io.Discard, "", 0) // each closed handshake gives a line
	l := apply(server.Config, max)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, l
}

func dial(t testing.TB, server *httptest.Server) net.Conn {
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	return conn
}

func secure(conn net.Conn) *tls.Conn {
	return tls.Client(conn, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
}

func get(conn net.Conn, path string) error {
	if _, err := io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return nil
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for start := time.Now(); !done(); time.Sleep(time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatalf("timeout: %s", what)
		}
	}
}

// send writes a request, or the start of one, without a look at the answer.
func send(text string) func(net.Conn) error {
	return func(conn net.Conn) error {
		_, err := io.WriteString(secure(conn), text)
		return err
	}
}

func TestFullServerAnswersNewClients(t *testing.T) {
	const max = 32
	for name, tc := range map[string]struct {
		fill   func(net.Conn) error
		active bool
	}{
		"idle connections":          {fill: func(conn net.Conn) error { return get(secure(conn), "/healthz") }},
		"unfinished TLS handshakes": {fill: func(conn net.Conn) error { _, err := conn.Write([]byte{22, 3, 1, 2, 0}); return err }},
		"slow headers":              {fill: send("GET /healthz HTTP/1.1\r\nHost: example.com\r\n")},
		"slow bodies":               {fill: send("POST /body HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\n"), active: true},
		"unread responses":          {fill: send("GET /long HTTP/1.1\r\nHost: example.com\r\n\r\n"), active: true},
	} {
		t.Run(name, func(t *testing.T) {
			server, l := startServer(t, max)
			for range max + 8 {
				// A connection above the limit can end during the write.
				if err := tc.fill(dial(t, server)); err != nil && !tc.active {
					t.Fatal(err)
				}
			}
			waitFor(t, "the server is not full", func() bool {
				waiting, active := l.counts()
				return tc.active && active == max || !tc.active && waiting == max
			})
			for range 10 {
				start := time.Now()
				conn := secure(dial(t, server))
				if err := get(conn, "/healthz"); err != nil {
					t.Fatalf("a new client got no answer: %v", err)
				}
				// The connection of a client that uses it stays open.
				if err := get(conn, "/healthz"); err != nil {
					t.Fatalf("the second request of a new client: %v", err)
				}
				if took := time.Since(start); took > 2*time.Second {
					t.Fatalf("a new client waited %s", took)
				}
			}
			if err := l.check(); err != nil {
				t.Error(err)
			}
		})
	}
}

// A handler that waits before it reads the body does not see that its
// connection was closed. Without the context it would stay in memory.
func TestClosedConnectionEndsAWaitingHandler(t *testing.T) {
	ended := make(chan error, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			return
		}
		select {
		case <-r.Context().Done():
			ended <- nil
		case <-time.After(5 * time.Second):
			ended <- errors.New("the handler still waits")
		}
	}))
	l := apply(server.Config, 1)
	server.StartTLS()
	defer server.Close()
	if err := send("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\n")(dial(t, server)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the request did not arrive", func() bool {
		_, active := l.counts()
		return active == 1
	})
	if err := get(secure(dial(t, server)), "/"); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
}

// The kernel keeps the unsent part of a response after a normal close, and a
// client that does not read could fill the memory of the host with it.
func TestClosedConnectionLeavesNoData(t *testing.T) {
	server, l := startServer(t, 1)
	old := dial(t, server)
	if err := send("GET /long HTTP/1.1\r\nHost: example.com\r\n\r\n")(old); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the request did not arrive", func() bool {
		_, active := l.counts()
		return active == 1
	})
	if err := get(secure(dial(t, server)), "/healthz"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, old); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("the old client got all data that was left: %v", err)
	}
}

func TestConnectionsWithinTheLimitStayOpen(t *testing.T) {
	const max = 16
	server, l := startServer(t, max)
	var wg sync.WaitGroup
	for range max {
		conn := secure(dial(t, server))
		wg.Go(func() {
			for range 50 {
				if err := get(conn, "/healthz"); err != nil {
					t.Errorf("a connection within the limit failed: %v", err)
					return
				}
				time.Sleep(rand.N(2 * time.Millisecond))
			}
		})
	}
	wg.Wait()
	if waiting, active := l.counts(); waiting+active != max {
		t.Fatalf("%d of %d connections are open", waiting+active, max)
	}
}

func TestParallelClientsKeepTheLimit(t *testing.T) {
	const max = 8
	server, l := startServer(t, max)
	stop := time.Now().Add(500 * time.Millisecond)
	var wg sync.WaitGroup
	for range 4 * max {
		wg.Go(func() {
			for time.Now().Before(stop) {
				conn, err := net.Dial("tcp", server.Listener.Addr().String())
				if errors.Is(err, syscall.ECONNRESET) {
					continue // closed for a newer one
				}
				if err != nil {
					t.Error(err)
					return
				}
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				// The server can close each of them at any moment.
				switch rand.N(5) {
				case 0:
				case 1:
					_ = send("GET /healthz HTTP/1.1\r\n")(conn)
				case 2:
					_ = send("GET /long HTTP/1.1\r\nHost: example.com\r\n\r\n")(conn)
				default:
					client := secure(conn)
					for get(client, "/healthz") == nil && rand.N(4) > 0 {
						time.Sleep(rand.N(time.Millisecond))
					}
				}
				_ = conn.Close()
			}
		})
	}
	wg.Go(func() {
		for time.Now().Before(stop) {
			if err := l.check(); err != nil {
				t.Error(err)
				return
			}
			time.Sleep(100 * time.Microsecond)
		}
	})
	wg.Wait()
	waitFor(t, "closed connections stay in the limiter", func() bool {
		waiting, active := l.counts()
		return waiting+active == 0
	})
	if err := get(secure(dial(t, server)), "/healthz"); err != nil {
		t.Fatal(err)
	}
}

type addrConn struct {
	fakeConn
	ip string
}

func (c *addrConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP(c.ip), Port: 1} }

func TestOneSourceClosesOnlyItsOwnConnections(t *testing.T) {
	server := &http.Server{}
	l := apply(server, 64)
	open := func(ip string, state http.ConnState) *addrConn {
		conn := &addrConn{ip: ip}
		server.ConnContext(context.Background(), conn)
		server.ConnState(conn, state)
		return conn
	}
	others := []*addrConn{open("198.51.100.1", http.StateActive), open("198.51.100.2", http.StateNew), open("2001:db8::1", http.StateActive)}
	for i := range 1000 {
		open("192.0.2.1", []http.ConnState{http.StateNew, http.StateActive, http.StateIdle}[i%3])
		if err := l.check(); err != nil {
			t.Fatal(err)
		}
	}
	for _, conn := range others {
		if conn.closed {
			t.Errorf("the connection of %s was closed", conn.ip)
		}
	}
}

// A source that had the most connections before can have few now.
func TestTheSourceWithTheMostConnectionsNow(t *testing.T) {
	server := &http.Server{}
	apply(server, 64)
	open := func(ip string, count int) []*addrConn {
		conns := make([]*addrConn, count)
		for i := range conns {
			conns[i] = &addrConn{ip: ip}
			server.ConnContext(context.Background(), conns[i])
		}
		return conns
	}
	first, second := open("192.0.2.1", 33), open("192.0.2.2", 31)
	for _, conn := range first[1:] {
		server.ConnState(conn, http.StateClosed)
	}
	for i := range 40 {
		open(fmt.Sprintf("198.51.100.%d", i), 1)
	}
	if first[0].closed || !second[0].closed {
		t.Errorf("closed the oldest connection of the small source: %t, of the large one: %t", first[0].closed, second[0].closed)
	}
}
