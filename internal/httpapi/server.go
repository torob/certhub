package httpapi

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
	auditdomain "github.com/torob/certhub/internal/audit"
	"github.com/torob/certhub/internal/auth"
	certdomain "github.com/torob/certhub/internal/certificates"
	"github.com/torob/certhub/internal/config"
	security "github.com/torob/certhub/internal/crypto"
	dnsdomain "github.com/torob/certhub/internal/dnsproviders"
	issuerdomain "github.com/torob/certhub/internal/issuers"
	userdomain "github.com/torob/certhub/internal/users"
	"github.com/torob/certhub/internal/webui"
)

type ReadinessChecker interface {
	CheckReadiness() []ReadinessCheck
}

type ReadinessCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type Server struct {
	cfg     *config.Config
	checker ReadinessChecker
	metrics *metrics
	logger  *jsonLogger
	static  fs.FS
	auth    *auth.Service
	users   *userdomain.Service
	apps    *appdomain.Service
	audit   *auditdomain.Service
	issuers *issuerdomain.Service
	dns     *dnsdomain.Service
	certs   *certdomain.Service

	staticFiles sync.Map // file name to content, see staticFile

	largeBodies chan struct{} // one entry for each request with a large body

	readinessMu sync.Mutex
	readiness   *readinessResult // the latest run, finished or not

	forwardedWarnedAt atomic.Pointer[time.Time]
}

type Option func(*Server)

func WithReadinessChecker(checker ReadinessChecker) Option {
	return func(s *Server) {
		s.checker = checker
	}
}

func WithIdentityServices(authService *auth.Service, usersService *userdomain.Service) Option {
	return func(s *Server) {
		s.auth = authService
		s.users = usersService
	}
}

func WithApplicationAccessServices(applicationsService *appdomain.Service, auditService *auditdomain.Service) Option {
	return func(s *Server) {
		s.apps = applicationsService
		s.audit = auditService
	}
}

func WithIssuerService(service *issuerdomain.Service) Option {
	return func(s *Server) {
		s.issuers = service
	}
}

func WithDNSProviderService(service *dnsdomain.Service) Option {
	return func(s *Server) {
		s.dns = service
	}
}

func WithCertificateService(service *certdomain.Service) Option {
	return func(s *Server) {
		s.certs = service
	}
}

func WithStaticFS(static fs.FS) Option {
	return func(s *Server) {
		if static != nil {
			s.static = static
		}
	}
}

func New(cfg *config.Config, opts ...Option) *Server {
	s := &Server{cfg: cfg, checker: platformReadiness{}, metrics: newMetrics(), static: webui.FS(), largeBodies: make(chan struct{}, maxLargeRequestBodies)}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	requestID := requestID(r.Header.Get("X-Request-ID"))
	w.Header().Set("X-Request-ID", requestID)
	reqctx := s.deriveRequestContext(r, requestID)
	r = r.WithContext(context.WithValue(r.Context(), requestContextKey{}, reqctx))
	w = &requestResponseWriter{ResponseWriter: w, ctx: r.Context()}

	method := methodLabel(r.Method)
	route := routeTemplate(r.URL.Path)
	status := http.StatusOK
	errorCode := ""
	defer func() {
		s.metrics.observe(method, route, status, errorCode)
		s.logRequest(method, reqctx, route, status, errorCode, time.Since(start))
	}()

	if !reqctx.TrustedProxyPeer && hasForwardedHeader(r.Header) {
		s.logIgnoredForwardedHeaders(reqctx)
	}
	if reqctx.ForwardedMalformed && !isOperationalEndpoint(r.URL.Path) {
		s.logForwardedHeaderSecurity(method, reqctx, route)
		status, errorCode = writeError(w, http.StatusBadRequest, Error{
			Code: "invalid_request", Message: "Forwarded headers are malformed or conflicting.", Retryable: false, Details: map[string]any{},
		})
		return
	}
	if !isOperationalEndpoint(r.URL.Path) && !s.acceptHost(reqctx) {
		status, errorCode = writeError(w, http.StatusForbidden, Error{
			Code: "invalid_request", Message: "Host is not allowed.", Retryable: false, Details: map[string]any{},
		})
		return
	}
	if s.cfg.HTTP.RequireHTTPS && !isOperationalEndpoint(r.URL.Path) && reqctx.EffectiveScheme != "https" {
		status, errorCode = writeError(w, http.StatusForbidden, Error{
			Code: "invalid_request", Message: "HTTPS is required for this endpoint.", Retryable: false, Details: map[string]any{},
		})
		return
	}
	endBody := s.readRequestBody(r, start)
	defer endBody()

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/healthz":
		noStoreHeaders(w.Header())
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	case r.Method == http.MethodGet && r.URL.Path == "/readyz":
		status, errorCode = s.serveReadyz(w)
	case r.URL.Path == "/v1/readiness":
		status, errorCode = s.serveReadiness(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/certhub-runtime-config.js":
		status = s.serveRuntimeConfig(w)
	case isIdentityEndpoint(r.URL.Path):
		status, errorCode = s.serveIdentity(w, r, reqctx)
	case isCertificateEndpoint(r.URL.Path):
		status, errorCode = s.serveCertificates(w, r, reqctx)
	case isApplicationEndpoint(r.URL.Path):
		status, errorCode = s.serveApplications(w, r, reqctx)
	case isIssuerEndpoint(r.URL.Path):
		status, errorCode = s.serveIssuers(w, r, reqctx)
	case isDNSProviderEndpoint(r.URL.Path):
		status, errorCode = s.serveDNSProviders(w, r, reqctx)
	case r.URL.Path == "/v1/audit-events":
		status, errorCode = s.serveAuditEvents(w, r, reqctx)
	case isReservedBackendPath(r.URL.Path):
		status, errorCode = writeUnknownRoute(w)
	default:
		status = s.serveStatic(w, r)
	}
}

const (
	// maxRequestBodyBytes is the part of a request body that the API reads. A
	// longer body is cut there, so its JSON is incomplete and the decoder
	// rejects it.
	maxRequestBodyBytes = 1 << 20

	// smallRequestBodyBytes is the size up to which a body never waits. Normal
	// bodies have less than 5 kilobytes. Only a request with very many or very
	// long names is larger.
	smallRequestBodyBytes = 16 << 10

	// maxLargeRequestBodies is the number of requests that can have a larger
	// body in memory at the same time. A client needs no login to send a body,
	// so parallel large bodies could use up the memory of the process.
	maxLargeRequestBodies = 16
)

// readRequestBody reads the complete request body and replaces r.Body with the
// copy. A handler authenticates the request before it decodes the body. It must
// not wait for the client between these two steps, because the access of the
// client can end in the meantime.
//
// The caller calls the returned function when the request ends. It makes room
// for the next large body.
func (s *Server) readRequestBody(r *http.Request, start time.Time) (end func()) {
	end = func() {}
	// Only the API handlers use the body. The other responses can be long, and
	// a client that does not read them would keep its body in memory.
	if r.Body == nil || r.Body == http.NoBody || !strings.HasPrefix(r.URL.Path, "/v1/") {
		return end
	}
	first, err := io.ReadAll(io.LimitReader(r.Body, smallRequestBodyBytes+1))
	var rest []byte
	if len(first) > smallRequestBodyBytes && err == nil {
		if err = s.waitForLargeBody(r.Context(), start); err == nil {
			end = func() { <-s.largeBodies }
			rest, err = io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes-int64(len(first))))
		}
	}
	r.Body = &requestBodyCopy{Closer: r.Body, data: io.MultiReader(bytes.NewReader(first), bytes.NewReader(rest)), err: err}
	return end
}

// waitForLargeBody waits until the request can have a large body in memory. The
// wait ends with the read timeout of the listener, like the wait for the body.
func (s *Server) waitForLargeBody(ctx context.Context, start time.Time) error {
	if server, ok := ctx.Value(http.ServerContextKey).(*http.Server); ok && server.ReadTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, start.Add(server.ReadTimeout))
		defer cancel()
	}
	select {
	case s.largeBodies <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// requestBodyCopy is a request body in memory. It ends with err when the
// client did not send the complete body, so that the decoder rejects it.
type requestBodyCopy struct {
	io.Closer
	data io.Reader
	err  error
}

func (b *requestBodyCopy) Read(p []byte) (int, error) {
	n, err := b.data.Read(p)
	if err == io.EOF && b.err != nil {
		err = b.err
	}
	return n, err
}

// serveReadyz answers the unauthenticated readiness probe. It returns only
// {"ready": true} with 200 or {"ready": false} with 503. The check names are
// not public: GET /v1/readiness returns them to a logged-in User.
func (s *Server) serveReadyz(w http.ResponseWriter) (int, string) {
	_, ready := s.readinessSnapshot()
	noStoreHeaders(w.Header())
	if !ready {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ready": false})
		return http.StatusServiceUnavailable, "service_unavailable"
	}
	writeJSON(w, http.StatusOK, map[string]any{"ready": true})
	return http.StatusOK, ""
}

// serveReadiness returns the readiness checks to a logged-in User. It returns
// 200 also when a check failed, so the web UI can show the failed check.
func (s *Server) serveReadiness(w http.ResponseWriter, r *http.Request) (int, string) {
	if r.Method != http.MethodGet {
		return s.authenticatedUnknownRoute(w, r)
	}
	if _, status, code, ok := s.authenticateUser(w, r); !ok {
		return status, code
	}
	checks, ready := s.readinessSnapshot()
	noStoreHeaders(w.Header())
	writeJSON(w, http.StatusOK, map[string]any{"ready": ready, "checks": checks})
	return http.StatusOK, ""
}

// MetricsHandler returns the handler of the separate metrics listener
// (http.metrics_bind_addr). It serves only GET /metrics. It does no Host or
// HTTPS check and writes no request log, so scrapes do not fill the logs. It
// shows the request counters of the public listener.
func (s *Server) MetricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_, ready := s.readinessSnapshot()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		noStoreHeaders(w.Header())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(s.metrics.render(ready)))
	})
}

type RequestContext struct {
	RequestID          string
	SourceIP           netip.Addr
	EffectiveScheme    string
	EffectiveHost      string
	EffectivePort      string // port sent with EffectiveHost, or ""; used only for links, not Host checks
	TrustedProxyPeer   bool
	ForwardedMalformed bool
}

type requestContextKey struct{}

func RequestContextFrom(ctx context.Context) (RequestContext, bool) {
	value, ok := ctx.Value(requestContextKey{}).(RequestContext)
	return value, ok
}

func (s *Server) acceptHost(ctx RequestContext) bool {
	if s.cfg.Server.PublicHostname == "" {
		return true
	}
	if ctx.EffectiveHost == "" {
		return false
	}
	return ctx.EffectiveHost == s.cfg.Server.PublicHostname
}

func (s *Server) deriveRequestContext(r *http.Request, requestID string) RequestContext {
	peer, peerOK := parseRemoteAddr(r.RemoteAddr)
	trusted := peerOK && s.peerTrustedAddr(peer)
	sourceIP := peer
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host, port, hostOK := normalizeHost(r.Host)
	if !hostOK {
		host, port = "", ""
	}

	malformed := false
	if trusted {
		var forwarded forwardedValues
		forwardedHeaders := r.Header.Values("Forwarded")
		hasForwarded := len(forwardedHeaders) > 0
		if hasForwarded {
			var ok bool
			forwarded, ok = parseForwardedHeader(forwardedHeaders)
			if !ok {
				malformed = true
			}
		}

		var xForwardedFor []netip.Addr
		xForwardedForHeaders := r.Header.Values("X-Forwarded-For")
		if len(xForwardedForHeaders) > 0 {
			chain, ok := parseXForwardedFor(xForwardedForHeaders)
			if !ok {
				malformed = true
			} else {
				xForwardedFor = chain
			}
		}

		xForwardedProto := ""
		xForwardedProtoHeaders := r.Header.Values("X-Forwarded-Proto")
		if len(xForwardedProtoHeaders) > 0 {
			proto, ok := parseForwardedProto(xForwardedProtoHeaders)
			if !ok {
				malformed = true
			} else {
				xForwardedProto = proto
			}
		}

		xForwardedHost := ""
		xForwardedPort := ""
		xForwardedHostHeaders := r.Header.Values("X-Forwarded-Host")
		if len(xForwardedHostHeaders) > 0 {
			forwardedHost, forwardedPort, ok := parseForwardedHost(xForwardedHostHeaders)
			if !ok {
				malformed = true
			} else {
				xForwardedHost = forwardedHost
				xForwardedPort = forwardedPort
			}
		}

		if len(forwarded.For) > 0 {
			sourceIP = nearestUntrusted(forwarded.For, peer, s.peerTrustedAddr)
		}
		if len(xForwardedFor) > 0 {
			xSourceIP := nearestUntrusted(xForwardedFor, peer, s.peerTrustedAddr)
			if sourceIP != peer && sourceIP != xSourceIP {
				malformed = true
			} else if sourceIP == peer {
				sourceIP = xSourceIP
			}
		}

		if forwarded.Proto != "" && xForwardedProto != "" && forwarded.Proto != xForwardedProto {
			malformed = true
		}
		if forwarded.Proto != "" {
			scheme = forwarded.Proto
		} else if xForwardedProto != "" {
			scheme = xForwardedProto
		}

		if forwarded.Host != "" && xForwardedHost != "" && forwarded.Host != xForwardedHost {
			malformed = true
		}
		// The port always comes from the same header value as the host, so a
		// proxied host never takes the port of the internal Host header.
		if forwarded.Host != "" {
			host = forwarded.Host
			port = forwarded.Port
		} else if xForwardedHost != "" {
			host = xForwardedHost
			port = xForwardedPort
		}
	}

	return RequestContext{
		RequestID:          requestID,
		SourceIP:           sourceIP,
		EffectiveScheme:    scheme,
		EffectiveHost:      host,
		EffectivePort:      port,
		TrustedProxyPeer:   trusted,
		ForwardedMalformed: malformed,
	}
}

func (s *Server) peerTrustedAddr(addr netip.Addr) bool {
	for _, prefix := range s.cfg.HTTP.TrustedProxyCIDRs {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

type forwardedValues struct {
	For   []netip.Addr
	Proto string
	Host  string
	Port  string
}

// hasForwardedHeader reports a header that only a trusted proxy may set.
func hasForwardedHeader(h http.Header) bool {
	for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host"} {
		if len(h.Values(name)) > 0 {
			return true
		}
	}
	return false
}

// parseIP parses an IP address without a port. A dual-stack proxy can write an
// IPv4 address as ::ffff:192.0.2.1, which no IPv4 CIDR contains, so the result
// always has the IPv4 form.
func parseIP(value string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(value)
	return addr.Unmap(), err == nil
}

func parseRemoteAddr(remoteAddr string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return parseIP(strings.Trim(host, "[]"))
}

func parseForwardedHeader(values []string) (forwardedValues, bool) {
	var out forwardedValues
	seenElement := false
	lastProto := ""
	lastHost := ""
	lastPort := ""
	for _, header := range values {
		for _, rawElement := range strings.Split(header, ",") {
			element := strings.TrimSpace(rawElement)
			if element == "" {
				return forwardedValues{}, false
			}
			params := strings.Split(element, ";")
			seenParams := map[string]bool{}
			elementProto := ""
			elementHost := ""
			elementPort := ""
			for _, param := range params {
				key, raw, ok := strings.Cut(strings.TrimSpace(param), "=")
				if !ok {
					return forwardedValues{}, false
				}
				key = strings.ToLower(strings.TrimSpace(key))
				if key == "" {
					return forwardedValues{}, false
				}
				value, ok := unquoteForwardedValue(strings.TrimSpace(raw))
				if !ok {
					return forwardedValues{}, false
				}
				switch key {
				case "for":
					if seenParams[key] {
						return forwardedValues{}, false
					}
					seenParams[key] = true
					addr, ok := parseForwardedForValue(value)
					if !ok {
						return forwardedValues{}, false
					}
					out.For = append(out.For, addr)
				case "proto":
					if seenParams[key] {
						return forwardedValues{}, false
					}
					seenParams[key] = true
					proto, ok := normalizeForwardedProto(value)
					if !ok {
						return forwardedValues{}, false
					}
					elementProto = proto
				case "host":
					if seenParams[key] {
						return forwardedValues{}, false
					}
					seenParams[key] = true
					host, port, ok := normalizeHost(value)
					if !ok {
						return forwardedValues{}, false
					}
					elementHost = host
					elementPort = port
				}
			}
			seenElement = true
			lastProto = elementProto
			lastHost = elementHost
			lastPort = elementPort
		}
	}
	if !seenElement {
		return forwardedValues{}, false
	}
	out.Proto = lastProto
	out.Host = lastHost
	out.Port = lastPort
	return out, true
}

func unquoteForwardedValue(value string) (string, bool) {
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		unquoted := strings.Builder{}
		escaped := false
		for _, r := range value[1 : len(value)-1] {
			if escaped {
				unquoted.WriteRune(r)
				escaped = false
				continue
			}
			if r == '\\' {
				escaped = true
				continue
			}
			unquoted.WriteRune(r)
		}
		if escaped {
			return "", false
		}
		return unquoted.String(), true
	}
	if strings.ContainsAny(value, `" `) {
		return "", false
	}
	return value, value != ""
}

func parseForwardedForValue(value string) (netip.Addr, bool) {
	if strings.EqualFold(value, "unknown") || strings.HasPrefix(value, "_") {
		return netip.Addr{}, false
	}
	if strings.HasPrefix(value, "[") {
		host, _, err := net.SplitHostPort(value)
		if err != nil {
			host = strings.Trim(value, "[]")
		}
		return parseIP(host)
	}
	host, _, err := net.SplitHostPort(value)
	if err == nil {
		value = host
	}
	return parseIP(value)
}

func parseXForwardedFor(values []string) ([]netip.Addr, bool) {
	var out []netip.Addr
	for _, header := range values {
		for _, part := range strings.Split(header, ",") {
			addr, ok := parseIP(strings.TrimSpace(part))
			if !ok {
				return nil, false
			}
			out = append(out, addr)
		}
	}
	return out, true
}

func parseForwardedProto(values []string) (string, bool) {
	out := ""
	for _, header := range values {
		for _, part := range strings.Split(header, ",") {
			proto, ok := normalizeForwardedProto(strings.TrimSpace(part))
			if !ok {
				return "", false
			}
			out = proto
		}
	}
	return out, true
}

func normalizeForwardedProto(value string) (string, bool) {
	switch strings.ToLower(value) {
	case "http":
		return "http", true
	case "https":
		return "https", true
	default:
		return "", false
	}
}

func parseForwardedHost(values []string) (string, string, bool) {
	outHost, outPort := "", ""
	for _, header := range values {
		for _, part := range strings.Split(header, ",") {
			host, port, ok := normalizeHost(strings.TrimSpace(part))
			if !ok {
				return "", "", false
			}
			outHost, outPort = host, port
		}
	}
	return outHost, outPort, true
}

// normalizeHost parses a hostname[:port] value. It returns the normalized
// hostname and the port in canonical decimal form. The port is empty when the
// value has no port or the port is not a valid TCP port; an invalid port does
// not reject the hostname, so Host checks compare only the hostname.
func normalizeHost(value string) (string, string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(value, "://") || strings.ContainsAny(value, "/?#") {
		return "", "", false
	}
	host := value
	rawPort := ""
	if strings.HasPrefix(value, "[") {
		parsedHost, _, err := net.SplitHostPort(value)
		if err != nil {
			return "", "", false
		}
		host = parsedHost
	} else if strings.Contains(value, ":") {
		parsedHost, port, err := net.SplitHostPort(value)
		if err != nil || port == "" {
			return "", "", false
		}
		host = parsedHost
		rawPort = port
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || strings.HasPrefix(host, "*.") {
		return "", "", false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", "", false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return "", "", false
		}
	}
	return host, normalizePort(rawPort), true
}

// normalizePort returns a TCP port in canonical decimal form, or "" when the
// value is empty or not a port in the range 1-65535.
func normalizePort(value string) string {
	n, err := strconv.ParseUint(value, 10, 16)
	if err != nil || n == 0 {
		return ""
	}
	return strconv.FormatUint(n, 10)
}

func nearestUntrusted(chain []netip.Addr, peer netip.Addr, trusted func(netip.Addr) bool) netip.Addr {
	full := append(append([]netip.Addr{}, chain...), peer)
	for i := len(full) - 1; i >= 0; i-- {
		if !trusted(full[i]) {
			return full[i]
		}
	}
	if len(chain) > 0 {
		return chain[0]
	}
	return peer
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) int {
	if badStaticPath(r.URL.EscapedPath()) {
		securityHeaders(w.Header())
		noStoreHeaders(w.Header())
		http.NotFound(w, r)
		return http.StatusNotFound
	}
	clean := path.Clean("/" + r.URL.Path)
	switch clean {
	case "/", "/index.html":
		return s.writeStaticFile(w, "index.html", true)
	default:
		if strings.Contains(path.Base(clean), ".") {
			return s.writeStaticFile(w, strings.TrimPrefix(clean, "/"), false)
		}
		return s.writeStaticFile(w, "index.html", true)
	}
}

// staticFile returns a file of the web UI. All requests share one copy, because
// each response keeps its data in memory until the client has read it. The
// embedded files do not change.
func (s *Server) staticFile(name string) ([]byte, error) {
	shared, ok := s.staticFiles.Load(name)
	if !ok {
		data, err := fs.ReadFile(s.static, name)
		if err != nil {
			return nil, err
		}
		shared, _ = s.staticFiles.LoadOrStore(name, data)
	}
	return shared.([]byte), nil
}

func (s *Server) writeStaticFile(w http.ResponseWriter, name string, index bool) int {
	data, err := s.staticFile(name)
	if err != nil {
		securityHeaders(w.Header())
		noStoreHeaders(w.Header())
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("404 page not found\n"))
		return http.StatusNotFound
	}
	securityHeaders(w.Header())
	if index {
		indexCacheHeaders(w.Header())
	} else {
		if isHashedStaticAsset(name) {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			noStoreHeaders(w.Header())
		}
	}
	if ctype := mime.TypeByExtension(path.Ext(name)); ctype != "" {
		w.Header().Set("Content-Type", ctype)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	return http.StatusOK
}

func (s *Server) serveRuntimeConfig(w http.ResponseWriter) int {
	authFields := "oidcEnabled:false"
	if s.cfg != nil && s.cfg.Auth.OIDC.Enabled {
		// The JSON form of a string is also a safe JavaScript literal.
		returnURL, _ := json.Marshal(consoleReturnURL(s.cfg.Auth.OIDC))
		authFields = "oidcEnabled:true,oidcReturnURL:" + string(returnURL)
	}
	securityHeaders(w.Header())
	noStoreHeaders(w.Header())
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("window.__CERTHUB_CONFIG__={auth:{" + authFields + "}};\n"))
	return http.StatusOK
}

func isHashedStaticAsset(name string) bool {
	base := path.Base(name)
	ext := path.Ext(base)
	if ext == "" || !strings.HasPrefix(name, "assets/") {
		return false
	}
	stem := strings.TrimSuffix(base, ext)
	if len(stem) < 10 || stem[len(stem)-9] != '-' {
		return false
	}
	hash := stem[len(stem)-8:]
	for _, r := range hash {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

type platformReadiness struct{}

func (platformReadiness) CheckReadiness() []ReadinessCheck {
	return []ReadinessCheck{
		{Name: "postgresql", Status: "failed"},
		{Name: "migrations", Status: "failed"},
		{Name: "encryption_key", Status: "ok"},
		{Name: "process_configuration", Status: "ok"},
	}
}

type Error struct {
	Code              string
	Message           string
	Retryable         bool
	RetryAfterSeconds int
	Details           map[string]any
}

func writeError(w http.ResponseWriter, status int, err Error) (int, string) {
	if err.Details == nil {
		err.Details = map[string]any{}
	}
	err.Message = security.RedactString(err.Message)
	err.Details = sanitizeMap(err.Details)
	if err.RetryAfterSeconds > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(err.RetryAfterSeconds))
	}
	noStoreHeaders(w.Header())
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":                err.Code,
			"message":             err.Message,
			"retryable":           err.Retryable,
			"retry_after_seconds": nullableRetry(err.RetryAfterSeconds),
			"details":             err.Details,
		},
	})
	return status, err.Code
}

// writeUnknownRoute writes the error for a backend path, or a method on a
// backend path, that no API route serves. It must not use
// certificate_not_found: Application clients treat that code as a missing
// certificate and then call POST /v1/sync/certificates.
func writeUnknownRoute(w http.ResponseWriter) (int, string) {
	return writeError(w, http.StatusNotFound, Error{
		Code: "invalid_request", Message: "Unknown API route.", Retryable: false, Details: map[string]any{},
	})
}

// authenticatedUnknownRoute writes the unknown route error after User
// authentication, so an unauthenticated request still gets 401 first.
func (s *Server) authenticatedUnknownRoute(w http.ResponseWriter, r *http.Request) (int, string) {
	if _, status, code, ok := s.authenticateUser(w, r); !ok {
		return status, code
	}
	return writeUnknownRoute(w)
}

// statusClientClosedRequest is the nginx "client closed request" status. Logs
// and metrics record it when the client closed the request before the
// response.
const statusClientClosedRequest = 499

// requestResponseWriter is the http.ResponseWriter that serve gives to the
// handlers. It keeps the request context for writeClientClosedRequest.
type requestResponseWriter struct {
	http.ResponseWriter
	ctx context.Context
}

func (w *requestResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// writeClientClosedRequest handles err when the client closed the request.
// This is true only when err is context.Canceled and the request context is
// canceled too. A canceled server-side context, or a deadline, stays a server
// error. The client is gone, so it writes the status with no body and returns
// no error code. Every write*Error mapper calls it first.
func writeClientClosedRequest(w http.ResponseWriter, err error) (int, string, bool) {
	rw, ok := w.(*requestResponseWriter)
	if !ok || !errors.Is(err, context.Canceled) || !errors.Is(rw.ctx.Err(), context.Canceled) {
		return 0, "", false
	}
	noStoreHeaders(w.Header())
	w.WriteHeader(statusClientClosedRequest)
	return statusClientClosedRequest, "", true
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func nullableRetry(seconds int) any {
	if seconds <= 0 {
		return nil
	}
	return seconds
}

func noStoreHeaders(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
}

func securityHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	// A page of another site that opened the web UI must keep no handle on its
	// window, so that it cannot navigate the tab during an SSO login.
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
}

func indexCacheHeaders(h http.Header) {
	h.Set("Cache-Control", "no-store")
}

func isOperationalEndpoint(p string) bool {
	return p == "/healthz" || p == "/readyz"
}

// isReservedBackendPath reports a backend path that must never fall back to
// index.html. /metrics stays reserved: the public listener does not serve it
// (only the http.metrics_bind_addr listener does), so it returns the JSON 404.
func isReservedBackendPath(p string) bool {
	return p == "/healthz" || p == "/readyz" || p == "/metrics" ||
		strings.HasPrefix(p, "/healthz/") || strings.HasPrefix(p, "/readyz/") || strings.HasPrefix(p, "/metrics/") ||
		p == "/v1" || strings.HasPrefix(p, "/v1/")
}

func routeTemplate(p string) string {
	switch {
	case p == "/healthz":
		return "/healthz"
	case p == "/readyz":
		return "/readyz"
	case p == "/v1" || strings.HasPrefix(p, "/v1/"):
		return "/v1/*"
	default:
		return "/{frontend}"
	}
}

// methodLabel returns the request method for metrics and logs. A client can
// send any token as the method, and each new metric label stays in memory until
// the process ends, so an unknown method becomes "OTHER".
func methodLabel(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}

var requestIDRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func requestID(value string) string {
	if requestIDRE.MatchString(value) {
		return value
	}
	var b [16]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func sanitizedReadinessChecks(checks []ReadinessCheck) []ReadinessCheck {
	out := make([]ReadinessCheck, 0, len(checks))
	for _, check := range checks {
		out = append(out, ReadinessCheck{
			Name:   security.RedactString(check.Name),
			Status: security.RedactString(check.Status),
		})
	}
	return out
}

// readinessMaxAge is how long one readiness result answers all callers. The
// checks query PostgreSQL and /readyz needs no login, so a flood of requests
// must not start more of them. The age counts from the start of the checks,
// which end after two seconds, so no answer is older than two seconds.
const readinessMaxAge = time.Second

// readinessResult is one run of the readiness checks. The other fields are
// valid after done is closed.
type readinessResult struct {
	started time.Time
	done    chan struct{}
	checks  []ReadinessCheck
	ready   bool
}

// reusable reports that a new caller can use this run: it is still running, or
// it is recent.
func (r *readinessResult) reusable() bool {
	select {
	case <-r.done:
		return time.Since(r.started) < readinessMaxAge
	default:
		return true
	}
}

// readinessSnapshot returns the readiness checks and the ready flag. Parallel
// callers share one run of the checks. The caller must not change the slice.
func (s *Server) readinessSnapshot() ([]ReadinessCheck, bool) {
	s.readinessMu.Lock()
	result := s.readiness
	if result != nil && result.reusable() {
		s.readinessMu.Unlock()
		<-result.done
		return result.checks, result.ready
	}
	result = &readinessResult{started: time.Now(), done: make(chan struct{})}
	s.readiness = result
	s.readinessMu.Unlock()
	defer close(result.done)

	checks := sanitizedReadinessChecks(s.checker.CheckReadiness())
	ready := true
	for _, check := range checks {
		if check.Status != "ok" {
			ready = false
			break
		}
	}
	result.checks, result.ready = checks, ready
	return checks, ready
}

func sanitizeMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[security.RedactString(k)] = sanitizeAny(v)
	}
	return out
}

func sanitizeAny(value any) any {
	switch v := value.(type) {
	case string:
		return security.RedactString(v)
	case []ReadinessCheck:
		return sanitizedReadinessChecks(v)
	case []any:
		out := make([]any, 0, len(v))
		for _, item := range v {
			out = append(out, sanitizeAny(item))
		}
		return out
	case map[string]any:
		return sanitizeMap(v)
	default:
		return value
	}
}

func badStaticPath(escaped string) bool {
	if escaped == "" {
		return false
	}
	if strings.Contains(escaped, "\\") || strings.Contains(escaped, "//") {
		return true
	}
	current := escaped
	for range 3 {
		unescaped, err := pathUnescape(current)
		if err != nil {
			return true
		}
		if strings.Contains(unescaped, "\\") || strings.Contains(unescaped, "//") {
			return true
		}
		parts := strings.Split(unescaped, "/")
		for _, part := range parts {
			if part == ".." {
				return true
			}
		}
		if unescaped == current {
			break
		}
		current = unescaped
	}
	return false
}

func pathUnescape(value string) (string, error) {
	out := strings.Builder{}
	for i := 0; i < len(value); i++ {
		if value[i] != '%' {
			out.WriteByte(value[i])
			continue
		}
		if i+2 >= len(value) {
			return "", fmt.Errorf("bad escape")
		}
		v, err := strconv.ParseUint(value[i+1:i+3], 16, 8)
		if err != nil {
			return "", err
		}
		out.WriteByte(byte(v))
		i += 2
	}
	return out.String(), nil
}

type metrics struct {
	mu       sync.Mutex
	requests map[string]int
}

func newMetrics() *metrics {
	return &metrics{requests: map[string]int{}}
}

func (m *metrics) observe(method, route string, status int, errorCode string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := method + "\xff" + route + "\xff" + strconv.Itoa(status) + "\xff" + errorCode
	m.requests[key]++
}

func (m *metrics) render(ready bool) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var b strings.Builder
	b.WriteString("# HELP certhub_http_requests_total HTTP requests handled by the Certhub platform router.\n")
	b.WriteString("# TYPE certhub_http_requests_total counter\n")
	for key, count := range m.requests {
		parts := strings.Split(key, "\xff")
		fmt.Fprintf(&b, "certhub_http_requests_total{method=%q,path=%q,status=%q,error_code=%q} %d\n", parts[0], parts[1], parts[2], parts[3], count)
	}
	b.WriteString("# HELP certhub_platform_ready Readiness status of the platform scaffold.\n")
	b.WriteString("# TYPE certhub_platform_ready gauge\n")
	if ready {
		b.WriteString("certhub_platform_ready 1\n")
	} else {
		b.WriteString("certhub_platform_ready 0\n")
	}
	return b.String()
}
