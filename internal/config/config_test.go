package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validKey() string {
	return base64.StdEncoding.EncodeToString(make([]byte, 32))
}

func validYAML() string {
	return `
database:
  url_env: "CERTHUB_DATABASE_URL"
encryption:
  key_env: "CERTHUB_ENCRYPTION_KEY"
http:
  require_https: false
`
}

func env(values map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		value, ok := values[name]
		return value, ok
	}
}

func TestLoadAppliesDefaultsAndEnvSecrets(t *testing.T) {
	cfg, err := Load([]byte(validYAML()), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
		"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
		"CERTHUB_ENCRYPTION_KEY": validKey(),
	})})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.HTTP.BindAddr != ":8080" {
		t.Fatalf("BindAddr = %q", cfg.HTTP.BindAddr)
	}
	if cfg.HTTP.MetricsBindAddr != "" {
		t.Fatalf("MetricsBindAddr = %q, want empty (no metrics listener)", cfg.HTTP.MetricsBindAddr)
	}
	if cfg.HTTP.RequireHTTPS {
		t.Fatalf("RequireHTTPS default override was not applied")
	}
	if cfg.Auth.Password.Enabled != true || cfg.Auth.Password.TwoFARequired != true {
		t.Fatalf("password auth defaults not applied: %+v", cfg.Auth.Password)
	}
	if cfg.SelfCertificate.KeyType != "ecdsa-p384" {
		t.Fatalf("self certificate key type default = %q", cfg.SelfCertificate.KeyType)
	}
}

func TestLoadNormalizesTrustedProxyCIDRs(t *testing.T) {
	load := func(cidr string) (*Config, error) {
		return Load([]byte(validYAML()+"  trusted_proxy_cidrs: [\""+cidr+"\"]\n"), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
			"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
			"CERTHUB_ENCRYPTION_KEY": validKey(),
		})})
	}
	for cidr, want := range map[string]string{
		"10.1.2.3/8":               "10.0.0.0/8",
		"2001:db8::1/32":           "2001:db8::/32",
		"::/0":                     "::/0",
		"::ffff:10.1.2.3/104":      "10.0.0.0/8",
		"::ffff:192.0.2.1/128":     "192.0.2.1/32",
		"::ffff:0.0.0.0/96":        "0.0.0.0/0",
		"::ffff:255.255.0.0/90":    "::ffc0:0:0/90",
		"0:0:0:0:0:ffff:a00:0/104": "10.0.0.0/8",
	} {
		cfg, err := load(cidr)
		if err != nil {
			t.Fatalf("%s: %v", cidr, err)
		}
		if len(cfg.HTTP.TrustedProxyCIDRs) != 1 || cfg.HTTP.TrustedProxyCIDRs[0].String() != want {
			t.Errorf("%s = %v, want %s", cidr, cfg.HTTP.TrustedProxyCIDRs, want)
		}
	}
	if _, err := load("10.0.0.1"); err == nil {
		t.Error("an address without a prefix length was accepted")
	}
}

func TestLoadRejectsUnknownAndDuplicateKeys(t *testing.T) {
	tests := map[string]string{
		"unknown": validYAML() + "unexpected: true\n",
		"duplicate": `
database:
  url_env: "CERTHUB_DATABASE_URL"
database:
  url_env: "CERTHUB_DATABASE_URL"
encryption:
  key_env: "CERTHUB_ENCRYPTION_KEY"
`,
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Load([]byte(input), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
				"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
				"CERTHUB_ENCRYPTION_KEY": validKey(),
			})})
			if err == nil {
				t.Fatalf("Load() succeeded")
			}
		})
	}
}

func TestLoadRejectsImplicitStringCoercion(t *testing.T) {
	input := `
database:
  url_env: "CERTHUB_DATABASE_URL"
encryption:
  key_env: "CERTHUB_ENCRYPTION_KEY"
http:
  bind_addr: 1234
`
	_, err := Load([]byte(input), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
		"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
		"CERTHUB_ENCRYPTION_KEY": validKey(),
	})})
	if err == nil || !strings.Contains(err.Error(), "http.bind_addr") {
		t.Fatalf("Load() error = %v", err)
	}
}

func TestLoadMetricsBindAddr(t *testing.T) {
	load := func(httpBlock string) (*Config, error) {
		input := `
database:
  url_env: "CERTHUB_DATABASE_URL"
encryption:
  key_env: "CERTHUB_ENCRYPTION_KEY"
http:
  require_https: false
` + httpBlock
		return Load([]byte(input), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
			"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
			"CERTHUB_ENCRYPTION_KEY": validKey(),
		})})
	}
	for _, value := range []string{"127.0.0.1:9090", ":9090", "[::1]:9090", "10.0.0.5:0"} {
		cfg, err := load("  metrics_bind_addr: \"" + value + "\"\n")
		if err != nil {
			t.Fatalf("%s: Load() error = %v", value, err)
		}
		if cfg.HTTP.MetricsBindAddr != value {
			t.Fatalf("MetricsBindAddr = %q, want %q", cfg.HTTP.MetricsBindAddr, value)
		}
	}
	for name, block := range map[string]string{
		"no port":      "  metrics_bind_addr: \"127.0.0.1\"\n",
		"named port":   "  metrics_bind_addr: \"127.0.0.1:http\"\n",
		"large port":   "  metrics_bind_addr: \"127.0.0.1:70000\"\n",
		"yaml number":  "  metrics_bind_addr: 9090\n",
		"default bind": "  metrics_bind_addr: \":8080\"\n",
		"same as bind": "  bind_addr: \"127.0.0.1:8443\"\n  metrics_bind_addr: \"127.0.0.1:8443\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := load(block)
			if err == nil || !strings.Contains(err.Error(), "http.metrics_bind_addr") {
				t.Fatalf("Load() error = %v", err)
			}
		})
	}
}

func TestLoadRejectsSecretEnvReferenceErrors(t *testing.T) {
	tests := map[string]string{
		"both": `
database:
  url: "postgres://certhub:secret@db.example/certhub"
  url_env: "CERTHUB_DATABASE_URL"
encryption:
  key_env: "CERTHUB_ENCRYPTION_KEY"
`,
		"neither": `
database: {}
encryption:
  key_env: "CERTHUB_ENCRYPTION_KEY"
`,
		"bad_env_name": `
database:
  url_env: "certhub_database_url"
encryption:
  key_env: "CERTHUB_ENCRYPTION_KEY"
`,
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Load([]byte(input), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
				"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
				"CERTHUB_ENCRYPTION_KEY": validKey(),
			})})
			if err == nil {
				t.Fatalf("Load() succeeded")
			}
		})
	}
}

func TestLoadRedactsSecretValuesInErrors(t *testing.T) {
	const canary = "SECRET-CANARY-VALUE"
	input := `
database:
  url_env: "CERTHUB_DATABASE_URL"
encryption:
  key: "SECRET-CANARY-VALUE"
`
	_, err := Load([]byte(input), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
		"CERTHUB_DATABASE_URL": "postgres://certhub:secret@db.example/certhub",
	})})
	if err == nil {
		t.Fatalf("Load() succeeded")
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("error leaked secret: %v", err)
	}
}

func TestLoadRedactsConfiguredSecretCanariesInErrors(t *testing.T) {
	const dbCanary = "DB-CANARY-PASSWORD"
	const proxyCanary = "PROXY-CANARY-PASSWORD"
	const tokenCanary = "cth_app_v1_SECRET_CANARY_TOKEN"
	input := `
database:
  url: "postgres://certhub:DB-CANARY-PASSWORD@db.example/certhub"
encryption:
  key_env: "CERTHUB_ENCRYPTION_KEY"
outbound_http:
  proxies:
    corp_proxy:
      url: "http://user:PROXY-CANARY-PASSWORD@proxy.example:8080"
    bad-name:
      url: "http://` + tokenCanary + `@proxy.example:8080"
`
	_, err := Load([]byte(input), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
		"CERTHUB_ENCRYPTION_KEY": validKey(),
	})})
	if err == nil {
		t.Fatalf("Load() succeeded")
	}
	for _, canary := range []string{dbCanary, proxyCanary, tokenCanary} {
		if strings.Contains(err.Error(), canary) {
			t.Fatalf("error leaked %s: %v", canary, err)
		}
	}
}

func TestLoadRejectsMachineNameHyphen(t *testing.T) {
	input := validYAML() + `
self_certificate:
  sync_enabled: true
  output_dir: "/var/lib/certhub/self"
  issuer: "lets-encrypt"
server:
  public_hostname: "certhub.example.com"
`
	_, err := Load([]byte(input), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
		"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
		"CERTHUB_ENCRYPTION_KEY": validKey(),
	})})
	if err == nil || !strings.Contains(err.Error(), "self_certificate.issuer") {
		t.Fatalf("Load() error = %v", err)
	}
}

func TestLoadValidatesRelativeValues(t *testing.T) {
	input := validYAML() + `
dns:
  propagation_timeout_seconds: 5
  propagation_poll_seconds: 5
`
	_, err := Load([]byte(input), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
		"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
		"CERTHUB_ENCRYPTION_KEY": validKey(),
	})})
	if err == nil || !strings.Contains(err.Error(), "dns.propagation_poll_seconds") {
		t.Fatalf("Load() error = %v", err)
	}
}

func TestLoadNewCertificateLimit(t *testing.T) {
	load := func(workers string) (*Config, error) {
		return Load([]byte(validYAML()+workers), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
			"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
			"CERTHUB_ENCRYPTION_KEY": validKey(),
		})})
	}
	for workers, want := range map[string]int{
		"":                               1000,
		"\nworkers:\n  concurrency: 2\n": 1000,
		"\nworkers:\n  max_new_certificates_per_application_per_day: 0\n":  0,
		"\nworkers:\n  max_new_certificates_per_application_per_day: 20\n": 20,
	} {
		cfg, err := load(workers)
		if err != nil {
			t.Fatalf("%q: Load() error = %v", workers, err)
		}
		if got := cfg.Workers.MaxNewCertificatesPerApplicationPerDay; got != want {
			t.Fatalf("%q: limit = %d, want %d", workers, got, want)
		}
	}
	for _, value := range []string{"-1", `"20"`, "many"} {
		if _, err := load("\nworkers:\n  max_new_certificates_per_application_per_day: " + value + "\n"); err == nil {
			t.Fatalf("limit %s was accepted", value)
		}
	}
}

func TestLoadDNSPropagationResolverDefaults(t *testing.T) {
	cfg, err := Load([]byte(validYAML()), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
		"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
		"CERTHUB_ENCRYPTION_KEY": validKey(),
	})})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	for _, providerType := range []string{"cloudflare", "arvancloud"} {
		if cfg.DNS.PropagationResolvers[providerType].Type != "system" {
			t.Fatalf("%s resolver = %+v", providerType, cfg.DNS.PropagationResolvers[providerType])
		}
	}
}

func TestLoadDNSPropagationResolverExamples(t *testing.T) {
	input := validYAML() + `
outbound_http:
  proxies:
    corp_proxy:
      url: "http://proxy.example.com:8080"
dns:
  propagation_resolvers:
    cloudflare:
      type: doh
      endpoint: "https://cloudflare-dns.com/dns-query"
      proxy: "corp_proxy"
    arvancloud:
      type: dot
      endpoint: "1.1.1.1:853"
      tls_server_name: "cloudflare-dns.com"
      proxy: "corp_proxy"
`
	cfg, err := Load([]byte(input), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
		"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
		"CERTHUB_ENCRYPTION_KEY": validKey(),
	})})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got := cfg.DNS.PropagationResolvers["cloudflare"]; got.Type != "doh" || got.Endpoint != "https://cloudflare-dns.com/dns-query" || got.Proxy != "corp_proxy" {
		t.Fatalf("cloudflare resolver = %+v", got)
	}
	if got := cfg.DNS.PropagationResolvers["arvancloud"]; got.Type != "dot" || got.Endpoint != "1.1.1.1:853" || got.TLSServerName != "cloudflare-dns.com" || got.Proxy != "corp_proxy" {
		t.Fatalf("arvancloud resolver = %+v", got)
	}

	regularDNS := validYAML() + `
dns:
  propagation_resolvers:
    cloudflare:
      type: dns
      endpoint: "1.1.1.1:53"
`
	cfg, err = Load([]byte(regularDNS), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
		"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
		"CERTHUB_ENCRYPTION_KEY": validKey(),
	})})
	if err != nil {
		t.Fatalf("Load(regular dns) error = %v", err)
	}
	if got := cfg.DNS.PropagationResolvers["cloudflare"]; got.Type != "dns" || got.Endpoint != "1.1.1.1:53" {
		t.Fatalf("regular dns resolver = %+v", got)
	}
}

func TestLoadRejectsInvalidDNSPropagationResolvers(t *testing.T) {
	tests := map[string]string{
		"unknown_type": `
dns:
  propagation_resolvers:
    cloudflare:
      type: bogus
`,
		"unknown_provider": `
dns:
  propagation_resolvers:
    route53:
      type: system
`,
		"missing_endpoint": `
dns:
  propagation_resolvers:
    cloudflare:
      type: doh
`,
		"dns_proxy": `
dns:
  propagation_resolvers:
    cloudflare:
      type: dns
      endpoint: "1.1.1.1:53"
      proxy: "corp_proxy"
`,
		"unknown_proxy": `
dns:
  propagation_resolvers:
    cloudflare:
      type: doh
      endpoint: "https://cloudflare-dns.com/dns-query"
      proxy: "corp_proxy"
`,
		"doh_query": `
dns:
  propagation_resolvers:
    cloudflare:
      type: doh
      endpoint: "https://cloudflare-dns.com/dns-query?name=example.com"
`,
		"bad_port": `
dns:
  propagation_resolvers:
    cloudflare:
      type: dot
      endpoint: "1.1.1.1:0"
`,
	}
	for name, extra := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Load([]byte(validYAML()+extra), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
				"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
				"CERTHUB_ENCRYPTION_KEY": validKey(),
			})})
			if err == nil || !strings.Contains(err.Error(), "dns.propagation_resolvers") {
				t.Fatalf("Load() error = %v", err)
			}
		})
	}
}

func TestLoadValidatesHTTPSURLs(t *testing.T) {
	tests := map[string]string{
		"credentials": `
auth:
  oidc:
    enabled: true
    issuer_url: "https://user:password@issuer.example.com"
    client_id: "certhub"
    redirect_url: "https://certhub.example.com/v1/auth/oidc/callback"
`,
		"fragment": `
auth:
  oidc:
    enabled: true
    issuer_url: "https://issuer.example.com/realms/main#fragment"
    client_id: "certhub"
    redirect_url: "https://certhub.example.com/v1/auth/oidc/callback"
`,
		"invalid_host": `
auth:
  oidc:
    enabled: true
    issuer_url: "https://bad_host.example.com"
    client_id: "certhub"
    redirect_url: "https://certhub.example.com/v1/auth/oidc/callback"
`,
	}
	for name, extra := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Load([]byte(validYAML()+extra), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
				"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
				"CERTHUB_ENCRYPTION_KEY": validKey(),
			})})
			if err == nil || !strings.Contains(err.Error(), "auth.oidc.issuer_url") {
				t.Fatalf("Load() error = %v", err)
			}
		})
	}
}

func TestLoadValidatesOutboundProxyURLs(t *testing.T) {
	valid := validYAML() + `
outbound_http:
  proxies:
    corp_proxy:
      url: "https://user:password@proxy.example.com:8443/"
  acme:
    proxy: "corp_proxy"
`
	cfg, err := Load([]byte(valid), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
		"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
		"CERTHUB_ENCRYPTION_KEY": validKey(),
	})})
	if err != nil {
		t.Fatalf("Load(valid proxy credentials) error = %v", err)
	}
	if _, ok := cfg.OutboundHTTP.Proxies["corp_proxy"]; !ok {
		t.Fatalf("proxy was not loaded")
	}

	tests := map[string]string{
		"path":       "http://proxy.example.com:8080/path",
		"query":      "http://proxy.example.com:8080?debug=true",
		"fragment":   "http://proxy.example.com:8080/#frag",
		"empty_port": "http://proxy.example.com:",
	}
	for name, proxyURL := range tests {
		t.Run(name, func(t *testing.T) {
			input := validYAML() + `
outbound_http:
  proxies:
    corp_proxy:
      url: "` + proxyURL + `"
`
			_, err := Load([]byte(input), "/safe/server.yaml", LoadOptions{Env: env(map[string]string{
				"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
				"CERTHUB_ENCRYPTION_KEY": validKey(),
			})})
			if err == nil || !strings.Contains(err.Error(), "outbound_http.proxies.corp_proxy.url") {
				t.Fatalf("Load() error = %v", err)
			}
		})
	}
}

func TestLoadVaultProxyReference(t *testing.T) {
	loadEnv := LoadOptions{Env: env(map[string]string{
		"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
		"CERTHUB_ENCRYPTION_KEY": validKey(),
	})}
	cfg, err := Load([]byte(validYAML()), "/safe/server.yaml", loadEnv)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OutboundHTTP.VaultProxy != "" {
		t.Fatalf("default vault proxy = %q, want direct", cfg.OutboundHTTP.VaultProxy)
	}
	valid := validYAML() + `
outbound_http:
  proxies:
    corp_proxy:
      url: "http://proxy.example.com:8080"
  vault:
    proxy: "corp_proxy"
`
	cfg, err = Load([]byte(valid), "/safe/server.yaml", loadEnv)
	if err != nil {
		t.Fatalf("Load(vault proxy) error = %v", err)
	}
	if cfg.OutboundHTTP.VaultProxy != "corp_proxy" {
		t.Fatalf("vault proxy = %q", cfg.OutboundHTTP.VaultProxy)
	}
	unknown := validYAML() + `
outbound_http:
  vault:
    proxy: "missing_proxy"
`
	if _, err := Load([]byte(unknown), "/safe/server.yaml", loadEnv); err == nil || !strings.Contains(err.Error(), "outbound_http.vault.proxy") {
		t.Fatalf("Load(unknown vault proxy) error = %v", err)
	}
	notString := validYAML() + `
outbound_http:
  vault:
    proxy: 12
`
	if _, err := Load([]byte(notString), "/safe/server.yaml", loadEnv); err == nil {
		t.Fatal("Load(non-string vault proxy) must fail")
	}
}

func TestLoadFileSafety(t *testing.T) {
	dir := t.TempDir()
	// The system temp parent is commonly world-writable, so place a private
	// directory under the repository working directory for this safety check.
	privateRoot, err := os.MkdirTemp(".", "config-safety-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(privateRoot)
	if err := os.Chmod(privateRoot, 0o700); err != nil {
		t.Fatal(err)
	}

	validPath := filepath.Join(privateRoot, "server.yaml")
	if err := os.WriteFile(validPath, []byte(validYAML()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(validPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(validPath, LoadOptions{Env: env(map[string]string{
		"CERTHUB_DATABASE_URL":   "postgres://certhub:secret@db.example/certhub",
		"CERTHUB_ENCRYPTION_KEY": validKey(),
	})}); err != nil {
		t.Fatalf("LoadFile(valid) error = %v", err)
	}

	groupWritable := filepath.Join(privateRoot, "group-writable.yaml")
	if err := os.WriteFile(groupWritable, []byte(validYAML()), 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(groupWritable, 0o660); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(groupWritable, LoadOptions{}); err == nil {
		t.Fatalf("LoadFile(group-writable) succeeded")
	}

	worldWritable := filepath.Join(privateRoot, "world-writable.yaml")
	if err := os.WriteFile(worldWritable, []byte(validYAML()), 0o622); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(worldWritable, 0o622); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(worldWritable, LoadOptions{}); err == nil {
		t.Fatalf("LoadFile(world-writable) succeeded")
	}

	target := filepath.Join(dir, "target.yaml")
	if err := os.WriteFile(target, []byte(validYAML()), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(privateRoot, "link.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := LoadFile(link, LoadOptions{}); err == nil {
		t.Fatalf("LoadFile(symlink) succeeded")
	}
}

func TestLoadFileRequiresPath(t *testing.T) {
	if _, err := LoadFile("", LoadOptions{}); err == nil || !strings.Contains(err.Error(), "config path: required") {
		t.Fatalf("LoadFile(empty) error = %v", err)
	}
}
