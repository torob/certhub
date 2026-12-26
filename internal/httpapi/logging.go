package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	security "github.com/torob/certhub/internal/crypto"
)

type jsonLogger struct {
	mu  sync.Mutex
	out io.Writer
}

func WithLogWriter(out io.Writer) Option {
	return func(s *Server) {
		if out == nil {
			s.logger = nil
			return
		}
		s.logger = &jsonLogger{out: out}
	}
}

func (s *Server) logRequest(method string, ctx RequestContext, route string, status int, errorCode string, latency time.Duration) {
	if s.logger == nil {
		return
	}
	s.logger.write(map[string]any{
		"timestamp":      time.Now().UTC().Format(time.RFC3339Nano),
		"level":          requestLogLevel(status),
		"event":          "http_request",
		"method":         method,
		"path_template":  route,
		"status":         status,
		"latency_ms":     float64(latency.Microseconds()) / 1000,
		"request_id":     ctx.RequestID,
		"correlation_id": ctx.RequestID,
		"source_ip":      sourceIPString(ctx),
		"identity_type":  "",
		"identity_id":    "",
		"error_code":     errorCode,
	})
}

func (s *Server) logForwardedHeaderSecurity(method string, ctx RequestContext, route string) {
	if s.logger == nil {
		return
	}
	s.logger.write(map[string]any{
		"timestamp":          time.Now().UTC().Format(time.RFC3339Nano),
		"level":              "warn",
		"event":              "security.forwarded_headers_rejected",
		"method":             method,
		"path_template":      route,
		"request_id":         ctx.RequestID,
		"correlation_id":     ctx.RequestID,
		"source_ip":          sourceIPString(ctx),
		"trusted_proxy_peer": ctx.TrustedProxyPeer,
		"reason":             "malformed_or_conflicting_forwarded_headers",
	})
}

// forwardedWarningInterval limits the warning about ignored forwarded headers,
// because every client can send them.
const forwardedWarningInterval = 10 * time.Minute

// logIgnoredForwardedHeaders warns that a peer outside
// http.trusted_proxy_cidrs sent forwarded headers. Behind a proxy that is not
// in the list, all clients share the source IP of the proxy and one login rate
// limit, and nothing else shows that to the operator.
func (s *Server) logIgnoredForwardedHeaders(ctx RequestContext) {
	if s.logger == nil {
		return
	}
	now := time.Now()
	last := s.forwardedWarnedAt.Load()
	if last != nil && now.Sub(*last) < forwardedWarningInterval || !s.forwardedWarnedAt.CompareAndSwap(last, &now) {
		return
	}
	s.logger.write(map[string]any{
		"timestamp":      now.UTC().Format(time.RFC3339Nano),
		"level":          "warn",
		"event":          "security.forwarded_headers_ignored",
		"request_id":     ctx.RequestID,
		"correlation_id": ctx.RequestID,
		"peer_ip":        sourceIPString(ctx),
		"config_key":     "http.trusted_proxy_cidrs",
		"reason":         "peer_is_not_a_trusted_proxy",
		"message":        "If the peer is your reverse proxy, add it to http.trusted_proxy_cidrs. Until then all clients behind it share one source IP and one login rate limit.",
	})
}

func sourceIPString(ctx RequestContext) string {
	if !ctx.SourceIP.IsValid() {
		return ""
	}
	return ctx.SourceIP.String()
}

func requestLogLevel(status int) string {
	switch {
	case status >= 500:
		return "error"
	case status >= 400:
		return "warn"
	default:
		return "info"
	}
}

func (l *jsonLogger) write(fields map[string]any) {
	if l == nil || l.out == nil {
		return
	}
	// Every request logs, so the lock covers only the write.
	var line bytes.Buffer
	if err := json.NewEncoder(&line).Encode(sanitizeLogMap(fields)); err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.out.Write(line.Bytes())
}

func sanitizeLogMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[security.RedactString(k)] = sanitizeLogValue(v)
	}
	return out
}

// maxLogValueBytes limits one text value of a log line, because the redaction
// of a long one is slow. A client can choose some values, for example the zone
// of an IPv6 address in a forwarded header.
const maxLogValueBytes = 1024

// sanitizeLogText redacts a text value. It leaves a too long value out
// completely, because the redaction can miss a secret that was cut.
func sanitizeLogText(value string) string {
	if len(value) > maxLogValueBytes {
		return fmt.Sprintf("[%d bytes omitted]", len(value))
	}
	return security.RedactString(value)
}

func sanitizeLogValue(value any) any {
	switch v := value.(type) {
	case string:
		return sanitizeLogText(v)
	case []string:
		out := make([]string, 0, len(v))
		for _, item := range v {
			out = append(out, sanitizeLogText(item))
		}
		return out
	case []any:
		out := make([]any, 0, len(v))
		for _, item := range v {
			out = append(out, sanitizeLogValue(item))
		}
		return out
	case map[string]any:
		return sanitizeLogMap(v)
	default:
		return value
	}
}
