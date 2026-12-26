package commands

import (
	"net/http"
	"time"

	"github.com/torob/certhub/internal/config"
	"github.com/torob/certhub/internal/connlimit"
)

// Limits of the public listener and of the metrics listener. Both accept
// connections before any login, so each phase of a connection needs an end, and
// the number of connections needs a limit.
const (
	httpReadHeaderTimeout = 10 * time.Second

	// httpReadTimeout covers the headers and the body. The largest valid
	// bodies have some ten kilobytes, so also a slow client has enough time.
	httpReadTimeout = 30 * time.Second

	// httpWriteTimeout covers the handler and the response. The slowest
	// handlers wait for a CA, Vault, or a DNS provider. With the default
	// outbound_http.retry one call there takes up to 165 seconds: 5 attempts of
	// 30 seconds and 15 seconds of backoff. A slow client also needs time to
	// download the web UI script of about 500 kilobytes.
	httpWriteTimeout = 5 * time.Minute

	// httpIdleTimeout is longer than the 60 to 90 seconds after which common
	// proxies and Go clients close an idle connection. The client then closes
	// first, and no request meets a connection that the server closes.
	httpIdleTimeout = 2 * time.Minute

	// httpMaxHeaderBytes includes the request line. The longest one is an OIDC
	// callback: code and state have up to 4096 characters each, and URL encoding
	// can make them three times longer. The other 40 kilobytes are for cookies,
	// the bearer token, and the headers of proxies.
	httpMaxHeaderBytes = 64 << 10

	// httpMaxConnections and metricsMaxConnections limit the memory that clients
	// can use. Normal use needs some hundred connections on the public listener
	// and some on the metrics listener. Above the limit a new connection closes
	// an old one.
	httpMaxConnections    = 2048
	metricsMaxConnections = 256
)

func newHTTPServer(addr string, handler http.Handler, maxConnections int) *http.Server {
	// HTTP/1.1 has one request at a time on a connection. The limit for the
	// connections then also limits the requests, and with them the bodies and
	// the responses that a client does not read.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	server := &http.Server{
		Addr:              addr,
		Handler:           handler,
		Protocols:         protocols,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
		MaxHeaderBytes:    httpMaxHeaderBytes,
	}
	connlimit.Apply(server, maxConnections)
	return server
}

// newPublicServer returns the server of the public listener. It uses TLS when
// tlsLoader is not nil.
func newPublicServer(cfg *config.Config, handler http.Handler, tlsLoader *config.TLSCertificateLoader) *http.Server {
	server := newHTTPServer(cfg.HTTP.BindAddr, handler, httpMaxConnections)
	if tlsLoader != nil {
		server.TLSConfig = tlsLoader.TLSConfig()
	}
	return server
}

// newMetricsServer returns the plain-HTTP server of the separate metrics
// listener, or nil when http.metrics_bind_addr is not set. It never uses TLS:
// bind it to an internal address only.
func newMetricsServer(cfg *config.Config, handler http.Handler) *http.Server {
	if cfg.HTTP.MetricsBindAddr == "" {
		return nil
	}
	return newHTTPServer(cfg.HTTP.MetricsBindAddr, handler, metricsMaxConnections)
}
