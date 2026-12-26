package crypto

import "testing"

func TestPublicFailureTextHidesInternalAddresses(t *testing.T) {
	for text, want := range map[string]string{
		"vault login failed: dial tcp 10.20.30.40:8200: connect: connection refused":                                                                              "vault login failed: connection refused",
		"vault login failed: dial tcp [fd00::1]:8200: connect: no route to host":                                                                                  "vault login failed: network unreachable",
		"vault login failed: dial tcp: lookup vault.internal on 10.20.30.53:53: no such host":                                                                     "vault login failed: DNS name not found",
		"vault login failed: tls: failed to verify certificate: x509: certificate is valid for a.internal, b.internal, not vault.internal":                        "vault login failed: TLS verification failed",
		"vault login failed: x509: cannot validate certificate for 10.20.30.40 because it doesn't contain any IP SANs":                                            "vault login failed: TLS verification failed",
		"vault login failed: proxyconnect tcp: dial tcp 10.20.30.1:3128: i/o timeout":                                                                             "vault login failed: proxy connection failed",
		`vault login failed: status 500: 1 error occurred: * Get "http://10.20.30.40:8500/v1/kv": EOF; leader 10.20.30.41:8201 is gone`:                           "vault login failed: status 500",
		"version 1: vault revoke failed: status 503: node 10.20.30.40; sealed; version 2: vault revoke failed: read tcp 10.0.0.1:41000->10.20.30.40:8200: EOF":    "version 1: vault revoke failed: status 503; version 2: vault revoke failed: connection closed",
		"record did not propagate: last lookup error: lookup _acme-challenge.api.example.com on 10.20.30.53:53: no such host":                                     "record did not propagate: last lookup error: DNS name not found",
		"record did not propagate: last lookup error: lookup _acme-challenge.api.example.com: Temporary failure in name resolution":                               "record did not propagate: last lookup error: DNS lookup failed",
		"udp lookup failed: read udp 10.0.0.1:41000->10.20.30.53:53: i/o timeout; tcp fallback failed: dial tcp 10.20.30.53:53: connect: connection refused":      "udp lookup failed: timeout; tcp fallback failed: connection refused",
		`last lookup error: Post "https://dns.internal/dns-query": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`:                    "last lookup error: timeout",
		"proxy CONNECT: write tcp 10.0.0.1:41000->10.20.30.1:3128: write: broken pipe":                                                                            "proxy CONNECT: connection closed",
		"get certificate: failed to connect to `user=certhub database=certhub`:; 10.0.0.5:5432 (db.internal): dial error: timeout; 10.0.0.6:5432 (db2.internal):": "get certificate: timeout",
		"write tcp 10.0.0.1:41000->10.20.30.40:8200: strange state":                                                                                               "connection failed",
		"writev tcp 10.0.0.1:41000->10.20.30.40:8200: connection reset by peer":                                                                                   "connection closed",
		"set tcp 10.0.0.1:41000: use of closed network connection":                                                                                                "connection closed",
		"remote error: tls: handshake failure": "remote error: TLS handshake failed",
	} {
		if got := PublicFailureText(text); got != want {
			t.Errorf("PublicFailureText(%q)\n got %q\nwant %q", text, got, want)
		}
		if again := PublicFailureText(want); again != want {
			t.Errorf("the public text %q changes to %q", want, again)
		}
	}
}

func TestPublicFailureTextKeepsOtherText(t *testing.T) {
	for _, text := range []string{
		"",
		"vault login failed: status 500",
		"vault login failed: context deadline exceeded",
		"version 1: vault revoke failed: status 503; version 2: vault revoke failed: status 403: permission denied",
		"vault sign failed: status 400: common name api.example.com not allowed by this role",
		"leaf does not verify against the issuing CA: x509: certificate has expired or is not yet valid",
		"dns challenge TXT record did not propagate before timeout: last lookup error: doh server returned HTTP 503",
		"dns challenge TXT record did not propagate before timeout: last lookup error: timeout; connection refused",
		"the domain scopes of the application do not cover lookup.example.com, www.example.com",
		"acme order operation failed",
		"https://acme.example.com/order/1",
	} {
		if got := PublicFailureText(text); got != text {
			t.Errorf("PublicFailureText(%q) = %q", text, got)
		}
	}
}
