// Package connlimit limits the open connections of an HTTP server.
package connlimit

import (
	"container/list"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"sync"
)

// Apply lets server have at most max open connections. New clients do not
// wait: above the limit, a new connection closes an old one, first one of a
// client address that has many connections.
//
// Call Apply before the server starts. It uses the ConnContext and ConnState
// hooks and keeps hooks that are already set. The limit also bounds the
// requests of a server that serves only HTTP/1.1, because such a connection has
// one request at a time.
func Apply(server *http.Server, max int) {
	apply(server, max)
}

type limiter struct {
	max int

	mu      sync.Mutex
	conns   map[net.Conn]*entry
	all     group
	sources map[netip.Prefix]*group // by client address
}

type group struct {
	waiting list.List // new and idle connections, the longest wait first
	active  list.List // connections with a request, the oldest request first
}

type entry struct {
	conn  net.Conn
	end   context.CancelFunc // ends the context of the requests
	from  netip.Prefix
	leave func() // removes the entry from its places in both groups
}

func apply(server *http.Server, max int) *limiter {
	l := &limiter{max: max, conns: map[net.Conn]*entry{}, sources: map[netip.Prefix]*group{}}
	connContext, connState := server.ConnContext, server.ConnState
	server.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		if connContext != nil {
			ctx = connContext(ctx, conn)
		}
		return l.opened(ctx, conn)
	}
	server.ConnState = func(conn net.Conn, state http.ConnState) {
		l.changed(conn, state)
		if connState != nil {
			connState(conn, state)
		}
	}
	return l
}

// opened adds a new connection. The server calls it in the accept loop, so it
// must not block.
func (l *limiter) opened(ctx context.Context, conn net.Conn) context.Context {
	// A handler can wait without using its connection. The context shows it
	// that the connection was closed.
	ctx, end := context.WithCancel(ctx)
	e := &entry{conn: conn, end: end, from: sourceOf(conn)}
	var old *entry
	l.mu.Lock()
	l.conns[conn] = e
	if l.sources[e.from] == nil {
		l.sources[e.from] = &group{}
	}
	l.move(e, false)
	if len(l.conns) > l.max {
		old = l.oldest()
		l.remove(old)
	}
	l.mu.Unlock()
	if old != nil {
		old.close()
	}
	return ctx
}

// changed follows the state of a connection. A connection that opened removed
// can still change its state until its goroutine ends.
func (l *limiter) changed(conn net.Conn, state http.ConnState) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.conns[conn]
	if !ok {
		return
	}
	switch state {
	case http.StateActive:
		l.move(e, true)
	case http.StateIdle:
		l.move(e, false)
	case http.StateHijacked:
		l.remove(e)
	case http.StateClosed:
		l.remove(e)
		e.end()
	}
}

// oldest returns the connection to close for a new one. When one source has
// many connections, it is one of the source with the most, so that a client
// cannot close the connections of others.
func (l *limiter) oldest() *entry {
	most := &group{}
	for _, source := range l.sources {
		if source.len() > most.len() {
			most = source
		}
	}
	if most.len() > 1+l.max/8 {
		return most.oldest()
	}
	return l.all.oldest()
}

// oldest returns the connection that waits longest without a request. When few
// connections wait, it is the one with the oldest request. A new client needs
// some time to send its request, and otherwise the next new connections would
// close it before that.
func (g *group) oldest() *entry {
	list := &g.waiting
	if g.waiting.Len() <= 1+g.len()/4 && g.active.Len() > 0 {
		list = &g.active
	}
	return list.Front().Value.(*entry)
}

func (g *group) len() int {
	return g.waiting.Len() + g.active.Len()
}

func (l *limiter) remove(e *entry) {
	e.leave()
	delete(l.conns, e.conn)
	if l.sources[e.from].len() == 0 {
		delete(l.sources, e.from)
	}
}

func (l *limiter) move(e *entry, active bool) {
	if e.leave != nil {
		e.leave()
	}
	all, own := &l.all.waiting, &l.sources[e.from].waiting
	if active {
		all, own = &l.all.active, &l.sources[e.from].active
	}
	inAll, inOwn := all.PushBack(e), own.PushBack(e)
	e.leave = func() {
		all.Remove(inAll)
		own.Remove(inOwn)
	}
}

// sourceOf returns the address of the client. An IPv6 client can use all
// addresses of its /64 network.
func sourceOf(conn net.Conn) netip.Prefix {
	remote, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
	addr := remote.Addr().Unmap()
	bits := 64
	if addr.Is4() {
		bits = 32
	}
	source, _ := addr.Prefix(bits)
	return source
}

func (e *entry) close() {
	e.end()
	conn := e.conn
	if secure, ok := conn.(*tls.Conn); ok {
		// Close of a TLS connection can wait seconds for a client that does not
		// read.
		conn = secure.NetConn()
	}
	// Without this the kernel keeps the data that the client did not read, for
	// minutes after Close.
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = conn.Close()
}
