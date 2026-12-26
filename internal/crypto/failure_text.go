package crypto

import (
	"regexp"
	"strings"
)

// networkReasons gives the public text for the lowercase text of a network
// error. The first match wins.
var networkReasons = []struct{ part, reason string }{
	{"proxyconnect", "proxy connection failed"},
	{"no such host", "DNS name not found"},
	{"lookup ", "DNS lookup failed"},
	{"x509:", "TLS verification failed"},
	{"tls:", "TLS handshake failed"},
	{"timeout", "timeout"},
	{"timed out", "timeout"},
	{"deadline exceeded", "timeout"},
	{"connection refused", "connection refused"},
	{"unreachable", "network unreachable"},
	{"no route to host", "network unreachable"},
	{"eof", "connection closed"},
	{"reset by peer", "connection closed"},
	{"broken pipe", "connection closed"},
	{"closed network connection", "connection closed"},
}

var (
	// networkErrorText matches a network error up to the end of its failure. A
	// stored failure message has "; " between its failures. The PostgreSQL
	// driver uses the same separator between the addresses that it tried.
	networkErrorText = regexp.MustCompile(`(?s)\bfailed to connect to .*` +
		`|(?:\b(?:Get|Head|Post|Put|Patch|Delete|Options) "?https?://|\b(?:dial|read(?:from)?|write(?:v|to)?|set|close|proxyconnect|(?:remote|local) error) (?:tcp|udp)` +
		`|\blookup (?:\S+ on |\S*\.\S*: |\S+: no such host)|\btls: ` +
		`|\bx509: (?:certificate is (?:not )?valid for|cannot validate certificate for) ).*?(?:; |\n|$)`)
	// vaultServerError matches the answer of a Vault server that failed. It can
	// hold a storage error in any form. Only a revocation message has more than
	// one failure, and each one starts with its version.
	vaultServerError = regexp.MustCompile(`(?s)(\bvault [a-z_]+ failed: status 5[0-9]{2}): .*?(; version [0-9]+: |$)`)
)

// PublicFailureText hides internal host names, addresses, and ports in a
// failure text for a User or an Application token. Each network error becomes a
// fixed reason, and a Vault server error keeps only its status. Another text
// does not change.
func PublicFailureText(text string) string {
	text = vaultServerError.ReplaceAllString(text, "${1}${2}")
	return networkErrorText.ReplaceAllStringFunc(text, func(match string) string {
		reason := NetworkErrorReason(match)
		if reason == "" {
			reason = "connection failed"
		}
		for _, end := range []string{"; ", "\n"} {
			if strings.HasSuffix(match, end) {
				return reason + end
			}
		}
		return reason
	})
}

// NetworkErrorReason returns the public reason for the text of a network error.
// It is empty when the reason is not known.
func NetworkErrorReason(text string) string {
	text = strings.ToLower(text)
	for _, known := range networkReasons {
		if strings.Contains(text, known.part) {
			return known.reason
		}
	}
	return ""
}
