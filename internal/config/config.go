package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/pkg/certcriteria"
	"github.com/torob/certhub/pkg/netretry"
	"go.yaml.in/yaml/v4"
)

var (
	envNameRE     = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	machineNameRE = regexp.MustCompile(`^[a-z](?:[a-z0-9_]{0,62}[a-z0-9])?$`)
	dnsLabelRE    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

type SecretString string

func (s SecretString) String() string { return "[redacted]" }

type Config struct {
	Path             string
	Database         DatabaseConfig
	Encryption       EncryptionConfig
	HTTP             HTTPConfig
	Server           ServerConfig
	TLS              TLSConfig
	SelfCertificate  SelfCertificateConfig
	Log              LogConfig
	Workers          WorkersConfig
	API              APIConfig
	ACME             ACMEConfig
	DNS              DNSConfig
	OutboundHTTP     OutboundHTTPConfig
	Auth             AuthConfig
	ApplicationToken ApplicationTokenConfig
}

type DatabaseConfig struct {
	URL SecretString
}

type EncryptionConfig struct {
	Key SecretString
}

type HTTPConfig struct {
	BindAddr string
	// MetricsBindAddr is the listen address of the separate plain-HTTP
	// listener that serves only GET /metrics. Empty means no metrics
	// listener. The public listener on BindAddr never serves /metrics.
	MetricsBindAddr   string
	RequireHTTPS      bool
	TrustedProxyCIDRs []netip.Prefix
}

type ServerConfig struct {
	PublicHostname string
}

type TLSConfig struct {
	CertFile string
	KeyFile  string
}

type SelfCertificateConfig struct {
	SyncEnabled         bool
	OutputDir           string
	Issuer              string
	KeyType             string
	SyncIntervalSeconds int
}

type LogConfig struct {
	Level string
}

type WorkersConfig struct {
	Concurrency int
	// MaxNewCertificatesPerApplicationPerDay is the number of certificates that
	// one application may create in 24 hours. 0 means no limit.
	MaxNewCertificatesPerApplicationPerDay int
}

type APIConfig struct {
	DefaultRetryAfterSeconds int
}

type ACMEConfig struct {
	OrderTimeoutSeconds int
}

type DNSConfig struct {
	PropagationTimeoutSeconds int
	PropagationPollSeconds    int
	PropagationResolvers      map[string]DNSPropagationResolverConfig
}

type OutboundHTTPConfig struct {
	Proxies    map[string]ProxyConfig
	ACMEProxy  string
	Cloudflare string
	ArvanCloud string
	OIDCProxy  string
	// VaultProxy is the named proxy for Vault PKI issuer requests. Empty
	// means a direct connection.
	VaultProxy string
	Retry      netretry.Policy
}

type ProxyConfig struct {
	URL SecretString
}

type DNSPropagationResolverConfig struct {
	Type          string
	Endpoint      string
	TLSServerName string
	Proxy         string
}

type AuthConfig struct {
	Password                  PasswordConfig
	OIDC                      OIDCConfig
	UserAccessTokenTTLSeconds int
	UserSessionTTLSeconds     int
	UserInviteTTLSeconds      int
	PasswordResetTTLSeconds   int
}

type PasswordConfig struct {
	Enabled       bool
	TwoFARequired bool
}

type OIDCConfig struct {
	Enabled           bool
	IssuerURL         string
	ClientID          string
	RedirectURL       string
	AllowedReturnURLs []string
}

type ApplicationTokenConfig struct {
	DefaultTTLSeconds int
	MaxTTLSeconds     int
}

type LoadOptions struct {
	Env func(string) (string, bool)
}

type rawConfig struct {
	Database         rawDatabase         `yaml:"database"`
	Encryption       rawEncryption       `yaml:"encryption"`
	HTTP             rawHTTP             `yaml:"http"`
	Server           rawServer           `yaml:"server"`
	TLS              rawTLS              `yaml:"tls"`
	SelfCertificate  rawSelfCertificate  `yaml:"self_certificate"`
	Log              rawLog              `yaml:"log"`
	Workers          rawWorkers          `yaml:"workers"`
	API              rawAPI              `yaml:"api"`
	ACME             rawACME             `yaml:"acme"`
	DNS              rawDNS              `yaml:"dns"`
	OutboundHTTP     rawOutboundHTTP     `yaml:"outbound_http"`
	Auth             rawAuth             `yaml:"auth"`
	ApplicationToken rawApplicationToken `yaml:"application_tokens"`
}

type rawDatabase struct {
	URL    string `yaml:"url"`
	URLEnv string `yaml:"url_env"`
}

type rawEncryption struct {
	Key    string `yaml:"key"`
	KeyEnv string `yaml:"key_env"`
}

type rawHTTP struct {
	BindAddr          string   `yaml:"bind_addr"`
	MetricsBindAddr   string   `yaml:"metrics_bind_addr"`
	RequireHTTPS      *bool    `yaml:"require_https"`
	TrustedProxyCIDRs []string `yaml:"trusted_proxy_cidrs"`
}

type rawServer struct {
	PublicHostname string `yaml:"public_hostname"`
}

type rawTLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type rawSelfCertificate struct {
	SyncEnabled         *bool  `yaml:"sync_enabled"`
	OutputDir           string `yaml:"output_dir"`
	Issuer              string `yaml:"issuer"`
	KeyType             string `yaml:"key_type"`
	SyncIntervalSeconds *int   `yaml:"sync_interval_seconds"`
}

type rawLog struct {
	Level string `yaml:"level"`
}

type rawWorkers struct {
	Concurrency                            *int `yaml:"concurrency"`
	MaxNewCertificatesPerApplicationPerDay *int `yaml:"max_new_certificates_per_application_per_day"`
}

type rawAPI struct {
	DefaultRetryAfterSeconds *int `yaml:"default_retry_after_seconds"`
}

type rawACME struct {
	OrderTimeoutSeconds *int `yaml:"order_timeout_seconds"`
}

type rawDNS struct {
	PropagationTimeoutSeconds *int                                 `yaml:"propagation_timeout_seconds"`
	PropagationPollSeconds    *int                                 `yaml:"propagation_poll_seconds"`
	PropagationResolvers      map[string]rawDNSPropagationResolver `yaml:"propagation_resolvers"`
}

type rawDNSPropagationResolver struct {
	Type          string `yaml:"type"`
	Endpoint      string `yaml:"endpoint"`
	TLSServerName string `yaml:"tls_server_name"`
	Proxy         string `yaml:"proxy"`
}

type rawOutboundHTTP struct {
	Proxies      map[string]rawProxy `yaml:"proxies"`
	ACME         rawProxyRef         `yaml:"acme"`
	DNSProviders rawDNSProviders     `yaml:"dns_providers"`
	OIDC         rawProxyRef         `yaml:"oidc"`
	Vault        rawProxyRef         `yaml:"vault"`
	Retry        rawRetryPolicy      `yaml:"retry"`
}

type rawRetryPolicy struct {
	MaxAttempts           *int `yaml:"max_attempts"`
	InitialBackoffSeconds *int `yaml:"initial_backoff_seconds"`
	MaxBackoffSeconds     *int `yaml:"max_backoff_seconds"`
}

type rawProxy struct {
	URL    string `yaml:"url"`
	URLEnv string `yaml:"url_env"`
}

type rawProxyRef struct {
	Proxy string `yaml:"proxy"`
}

type rawDNSProviders struct {
	Cloudflare rawProxyRef `yaml:"cloudflare"`
	ArvanCloud rawProxyRef `yaml:"arvancloud"`
}

type rawAuth struct {
	Password                  rawPassword `yaml:"password"`
	OIDC                      rawOIDC     `yaml:"oidc"`
	UserAccessTokenTTLSeconds *int        `yaml:"user_access_token_ttl_seconds"`
	UserSessionTTLSeconds     *int        `yaml:"user_session_ttl_seconds"`
	UserInviteTTLSeconds      *int        `yaml:"user_invite_ttl_seconds"`
	PasswordResetTTLSeconds   *int        `yaml:"password_reset_ttl_seconds"`
}

type rawPassword struct {
	Enabled       *bool `yaml:"enabled"`
	TwoFARequired *bool `yaml:"2fa_required"`
}

type rawOIDC struct {
	Enabled           *bool    `yaml:"enabled"`
	IssuerURL         string   `yaml:"issuer_url"`
	ClientID          string   `yaml:"client_id"`
	RedirectURL       string   `yaml:"redirect_url"`
	AllowedReturnURLs []string `yaml:"allowed_return_urls"`
}

type rawApplicationToken struct {
	DefaultTTLSeconds *int `yaml:"default_ttl_seconds"`
	MaxTTLSeconds     *int `yaml:"max_ttl_seconds"`
}

func LoadFile(path string, opts LoadOptions) (*Config, error) {
	if path == "" {
		return nil, errors.New("config path: required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("config path: %w", err)
	}
	if err := checkConfigFileSafety(abs); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, fmt.Errorf("config file: read failed")
	}
	cfg, err := Load(data, abs, opts)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func Load(data []byte, path string, opts LoadOptions) (*Config, error) {
	if opts.Env == nil {
		opts.Env = os.LookupEnv
	}
	if err := rejectUnsafeYAML(data); err != nil {
		return nil, err
	}

	var raw rawConfig
	if err := yaml.Load(data, &raw, yaml.WithKnownFields(), yaml.WithUniqueKeys(), yaml.WithSingleDocument()); err != nil {
		return nil, fmt.Errorf("config yaml: %s", sanitizeYAMLError(err))
	}
	return normalize(raw, path, opts.Env)
}

func ValidateEncryptionKey(value string) error {
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return errors.New("must be standard base64 encoding of exactly 32 bytes")
	}
	return nil
}

func normalize(raw rawConfig, path string, env func(string) (string, bool)) (*Config, error) {
	cfg := &Config{
		Path: path,
		HTTP: HTTPConfig{BindAddr: ":8080", RequireHTTPS: true},
		SelfCertificate: SelfCertificateConfig{
			KeyType:             certcriteria.DefaultKeyType,
			SyncIntervalSeconds: 300,
		},
		Log:     LogConfig{Level: "info"},
		Workers: WorkersConfig{Concurrency: 4, MaxNewCertificatesPerApplicationPerDay: 1000},
		API:     APIConfig{DefaultRetryAfterSeconds: 10},
		ACME:    ACMEConfig{OrderTimeoutSeconds: 600},
		DNS: DNSConfig{
			PropagationTimeoutSeconds: 120,
			PropagationPollSeconds:    5,
			PropagationResolvers: map[string]DNSPropagationResolverConfig{
				"cloudflare": {Type: "system"},
				"arvancloud": {Type: "system"},
			},
		},
		OutboundHTTP: OutboundHTTPConfig{Proxies: map[string]ProxyConfig{}, Retry: netretry.DefaultPolicy()},
		Auth: AuthConfig{
			Password:                  PasswordConfig{Enabled: true, TwoFARequired: true},
			UserAccessTokenTTLSeconds: 300,
			UserSessionTTLSeconds:     28800,
			UserInviteTTLSeconds:      86400,
			PasswordResetTTLSeconds:   3600,
		},
		ApplicationToken: ApplicationTokenConfig{
			DefaultTTLSeconds: 7776000,
			MaxTTLSeconds:     31536000,
		},
	}

	dbURL, err := resolveSecret("database.url", raw.Database.URL, raw.Database.URLEnv, env, validateDatabaseURL)
	if err != nil {
		return nil, err
	}
	cfg.Database.URL = SecretString(dbURL)

	key, err := resolveSecret("encryption.key", raw.Encryption.Key, raw.Encryption.KeyEnv, env, ValidateEncryptionKey)
	if err != nil {
		return nil, err
	}
	cfg.Encryption.Key = SecretString(key)

	if raw.HTTP.BindAddr != "" {
		cfg.HTTP.BindAddr = raw.HTTP.BindAddr
	}
	if raw.HTTP.MetricsBindAddr != "" {
		if err := validateListenAddr(raw.HTTP.MetricsBindAddr); err != nil {
			return nil, fieldError("http.metrics_bind_addr", err.Error())
		}
		if raw.HTTP.MetricsBindAddr == cfg.HTTP.BindAddr {
			return nil, fieldError("http.metrics_bind_addr", "must be different from http.bind_addr")
		}
		cfg.HTTP.MetricsBindAddr = raw.HTTP.MetricsBindAddr
	}
	if raw.HTTP.RequireHTTPS != nil {
		cfg.HTTP.RequireHTTPS = *raw.HTTP.RequireHTTPS
	}
	for _, item := range raw.HTTP.TrustedProxyCIDRs {
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fieldError("http.trusted_proxy_cidrs", "must contain valid CIDRs")
		}
		cfg.HTTP.TrustedProxyCIDRs = append(cfg.HTTP.TrustedProxyCIDRs, unmapPrefix(prefix).Masked())
	}

	host, err := normalizeHostname(raw.Server.PublicHostname)
	if err != nil {
		return nil, fieldError("server.public_hostname", err.Error())
	}
	cfg.Server.PublicHostname = host

	cfg.TLS.CertFile = raw.TLS.CertFile
	cfg.TLS.KeyFile = raw.TLS.KeyFile
	if (cfg.TLS.CertFile == "") != (cfg.TLS.KeyFile == "") {
		return nil, fieldError("tls.cert_file", "must be configured together with tls.key_file")
	}

	if raw.SelfCertificate.SyncEnabled != nil {
		cfg.SelfCertificate.SyncEnabled = *raw.SelfCertificate.SyncEnabled
	}
	if raw.SelfCertificate.OutputDir != "" {
		cfg.SelfCertificate.OutputDir = raw.SelfCertificate.OutputDir
	}
	if raw.SelfCertificate.Issuer != "" {
		if !machineNameRE.MatchString(raw.SelfCertificate.Issuer) {
			return nil, fieldError("self_certificate.issuer", "must be a machine_name")
		}
		cfg.SelfCertificate.Issuer = raw.SelfCertificate.Issuer
	}
	if raw.SelfCertificate.KeyType != "" {
		if !validKeyType(raw.SelfCertificate.KeyType) {
			return nil, fieldError("self_certificate.key_type", "must be a supported key type")
		}
		cfg.SelfCertificate.KeyType = raw.SelfCertificate.KeyType
	}
	if raw.SelfCertificate.SyncIntervalSeconds != nil {
		if *raw.SelfCertificate.SyncIntervalSeconds <= 0 {
			return nil, fieldError("self_certificate.sync_interval_seconds", "must be positive")
		}
		cfg.SelfCertificate.SyncIntervalSeconds = *raw.SelfCertificate.SyncIntervalSeconds
	}
	if cfg.SelfCertificate.SyncEnabled {
		if cfg.Server.PublicHostname == "" {
			return nil, fieldError("server.public_hostname", "is required when self-certificate sync is enabled")
		}
		if cfg.SelfCertificate.OutputDir == "" {
			return nil, fieldError("self_certificate.output_dir", "is required when self-certificate sync is enabled")
		}
		if cfg.SelfCertificate.Issuer == "" {
			return nil, fieldError("self_certificate.issuer", "is required when self-certificate sync is enabled")
		}
	}

	if raw.Log.Level != "" {
		switch raw.Log.Level {
		case "debug", "info", "warn", "error":
			cfg.Log.Level = raw.Log.Level
		default:
			return nil, fieldError("log.level", "must be one of debug, info, warn, error")
		}
	}

	if err := positiveInt("workers.concurrency", raw.Workers.Concurrency, &cfg.Workers.Concurrency); err != nil {
		return nil, err
	}
	if limit := raw.Workers.MaxNewCertificatesPerApplicationPerDay; limit != nil {
		if *limit < 0 {
			return nil, fieldError("workers.max_new_certificates_per_application_per_day", "must not be negative")
		}
		cfg.Workers.MaxNewCertificatesPerApplicationPerDay = *limit
	}
	if err := positiveInt("api.default_retry_after_seconds", raw.API.DefaultRetryAfterSeconds, &cfg.API.DefaultRetryAfterSeconds); err != nil {
		return nil, err
	}
	if err := positiveInt("acme.order_timeout_seconds", raw.ACME.OrderTimeoutSeconds, &cfg.ACME.OrderTimeoutSeconds); err != nil {
		return nil, err
	}
	if err := positiveInt("dns.propagation_timeout_seconds", raw.DNS.PropagationTimeoutSeconds, &cfg.DNS.PropagationTimeoutSeconds); err != nil {
		return nil, err
	}
	if err := positiveInt("dns.propagation_poll_seconds", raw.DNS.PropagationPollSeconds, &cfg.DNS.PropagationPollSeconds); err != nil {
		return nil, err
	}
	if cfg.DNS.PropagationPollSeconds >= cfg.DNS.PropagationTimeoutSeconds {
		return nil, fieldError("dns.propagation_poll_seconds", "must be lower than dns.propagation_timeout_seconds")
	}

	if raw.OutboundHTTP.Proxies != nil {
		for name, proxy := range raw.OutboundHTTP.Proxies {
			if !machineNameRE.MatchString(name) {
				return nil, fieldError("outbound_http.proxies", "proxy names must be machine_name values")
			}
			proxyURL, err := resolveSecret("outbound_http.proxies."+name+".url", proxy.URL, proxy.URLEnv, env, validateProxyURL)
			if err != nil {
				return nil, err
			}
			cfg.OutboundHTTP.Proxies[name] = ProxyConfig{URL: SecretString(proxyURL)}
		}
	}
	cfg.OutboundHTTP.ACMEProxy = raw.OutboundHTTP.ACME.Proxy
	cfg.OutboundHTTP.Cloudflare = raw.OutboundHTTP.DNSProviders.Cloudflare.Proxy
	cfg.OutboundHTTP.ArvanCloud = raw.OutboundHTTP.DNSProviders.ArvanCloud.Proxy
	cfg.OutboundHTTP.OIDCProxy = raw.OutboundHTTP.OIDC.Proxy
	cfg.OutboundHTTP.VaultProxy = raw.OutboundHTTP.Vault.Proxy
	if raw.OutboundHTTP.Retry.MaxAttempts != nil {
		cfg.OutboundHTTP.Retry.MaxAttempts = *raw.OutboundHTTP.Retry.MaxAttempts
	}
	if err := retryDurationSeconds("outbound_http.retry.initial_backoff_seconds", raw.OutboundHTTP.Retry.InitialBackoffSeconds, &cfg.OutboundHTTP.Retry.InitialBackoff); err != nil {
		return nil, err
	}
	if err := retryDurationSeconds("outbound_http.retry.max_backoff_seconds", raw.OutboundHTTP.Retry.MaxBackoffSeconds, &cfg.OutboundHTTP.Retry.MaxBackoff); err != nil {
		return nil, err
	}
	if err := cfg.OutboundHTTP.Retry.Validate(); err != nil {
		return nil, fieldError("outbound_http.retry", err.Error())
	}
	for field, ref := range map[string]string{
		"outbound_http.acme.proxy":                     cfg.OutboundHTTP.ACMEProxy,
		"outbound_http.dns_providers.cloudflare.proxy": cfg.OutboundHTTP.Cloudflare,
		"outbound_http.dns_providers.arvancloud.proxy": cfg.OutboundHTTP.ArvanCloud,
		"outbound_http.oidc.proxy":                     cfg.OutboundHTTP.OIDCProxy,
		"outbound_http.vault.proxy":                    cfg.OutboundHTTP.VaultProxy,
	} {
		if ref != "" {
			if _, ok := cfg.OutboundHTTP.Proxies[ref]; !ok {
				return nil, fieldError(field, "references an unknown proxy")
			}
		}
	}
	if raw.DNS.PropagationResolvers != nil {
		for providerType, rawResolver := range raw.DNS.PropagationResolvers {
			field := "dns.propagation_resolvers." + providerType
			if !validDNSProviderType(providerType) {
				return nil, fieldError(field, "must be one of cloudflare, arvancloud")
			}
			resolver, err := normalizeDNSPropagationResolver(field, rawResolver, cfg.OutboundHTTP.Proxies)
			if err != nil {
				return nil, err
			}
			cfg.DNS.PropagationResolvers[providerType] = resolver
		}
	}

	if raw.Auth.Password.Enabled != nil {
		cfg.Auth.Password.Enabled = *raw.Auth.Password.Enabled
	}
	if raw.Auth.Password.TwoFARequired != nil {
		cfg.Auth.Password.TwoFARequired = *raw.Auth.Password.TwoFARequired
	}
	if raw.Auth.OIDC.Enabled != nil {
		cfg.Auth.OIDC.Enabled = *raw.Auth.OIDC.Enabled
	}
	cfg.Auth.OIDC.IssuerURL = raw.Auth.OIDC.IssuerURL
	cfg.Auth.OIDC.ClientID = raw.Auth.OIDC.ClientID
	cfg.Auth.OIDC.RedirectURL = raw.Auth.OIDC.RedirectURL
	cfg.Auth.OIDC.AllowedReturnURLs = raw.Auth.OIDC.AllowedReturnURLs
	if cfg.Auth.OIDC.Enabled {
		if err := validateHTTPSURLField("auth.oidc.issuer_url", cfg.Auth.OIDC.IssuerURL); err != nil {
			return nil, err
		}
		if cfg.Auth.OIDC.ClientID == "" {
			return nil, fieldError("auth.oidc.client_id", "is required when OIDC is enabled")
		}
		if err := validateHTTPSURLField("auth.oidc.redirect_url", cfg.Auth.OIDC.RedirectURL); err != nil {
			return nil, err
		}
	}
	if err := positiveInt("auth.user_access_token_ttl_seconds", raw.Auth.UserAccessTokenTTLSeconds, &cfg.Auth.UserAccessTokenTTLSeconds); err != nil {
		return nil, err
	}
	if err := positiveInt("auth.user_session_ttl_seconds", raw.Auth.UserSessionTTLSeconds, &cfg.Auth.UserSessionTTLSeconds); err != nil {
		return nil, err
	}
	if err := positiveInt("auth.user_invite_ttl_seconds", raw.Auth.UserInviteTTLSeconds, &cfg.Auth.UserInviteTTLSeconds); err != nil {
		return nil, err
	}
	if err := positiveInt("auth.password_reset_ttl_seconds", raw.Auth.PasswordResetTTLSeconds, &cfg.Auth.PasswordResetTTLSeconds); err != nil {
		return nil, err
	}
	if cfg.Auth.UserSessionTTLSeconds <= cfg.Auth.UserAccessTokenTTLSeconds {
		return nil, fieldError("auth.user_session_ttl_seconds", "must be greater than auth.user_access_token_ttl_seconds")
	}

	if err := positiveInt("application_tokens.default_ttl_seconds", raw.ApplicationToken.DefaultTTLSeconds, &cfg.ApplicationToken.DefaultTTLSeconds); err != nil {
		return nil, err
	}
	if err := positiveInt("application_tokens.max_ttl_seconds", raw.ApplicationToken.MaxTTLSeconds, &cfg.ApplicationToken.MaxTTLSeconds); err != nil {
		return nil, err
	}
	if cfg.ApplicationToken.MaxTTLSeconds < cfg.ApplicationToken.DefaultTTLSeconds {
		return nil, fieldError("application_tokens.max_ttl_seconds", "must be greater than or equal to application_tokens.default_ttl_seconds")
	}

	return cfg, nil
}

func resolveSecret(field, inline, envName string, env func(string) (string, bool), validate func(string) error) (string, error) {
	if (inline == "") == (envName == "") {
		return "", fieldError(field, "set exactly one inline value or matching *_env key")
	}
	value := inline
	if envName != "" {
		if !envNameRE.MatchString(envName) {
			return "", fieldError(field+"_env", "must be an environment variable name")
		}
		var ok bool
		value, ok = env(envName)
		if !ok || value == "" {
			return "", fieldError(field+"_env", "environment variable is missing or empty")
		}
	}
	if err := validate(value); err != nil {
		return "", fieldError(field, err.Error())
	}
	return value, nil
}

// validateListenAddr checks a "host:port" listen address. The host can be
// empty (all interfaces). The port must be a number from 0 to 65535.
func validateListenAddr(value string) error {
	_, port, err := net.SplitHostPort(value)
	if err != nil {
		return errors.New(`must be a "host:port" listen address, for example "127.0.0.1:9090"`)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return errors.New("must use a numeric port from 0 to 65535")
	}
	return nil
}

// unmapPrefix returns the IPv4 form of an IPv4-mapped IPv6 prefix such as
// ::ffff:192.0.2.0/120. The server compares the prefixes with addresses in the
// IPv4 form, which a mapped prefix never contains.
func unmapPrefix(prefix netip.Prefix) netip.Prefix {
	const mappedBits = 96
	if prefix.Addr().Is4In6() && prefix.Bits() >= mappedBits {
		return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-mappedBits)
	}
	return prefix
}

func positiveInt(field string, raw *int, target *int) error {
	if raw == nil {
		return nil
	}
	if *raw <= 0 {
		return fieldError(field, "must be positive")
	}
	*target = *raw
	return nil
}

func retryDurationSeconds(field string, raw *int, target *time.Duration) error {
	if raw == nil {
		return nil
	}
	seconds := int64(*raw)
	if seconds <= 0 {
		return fieldError(field, "must be positive")
	}
	if seconds > int64((time.Duration(1<<63-1))/time.Second) {
		return fieldError(field, "is too large")
	}
	*target = time.Duration(seconds) * time.Second
	return nil
}

func validateDatabaseURL(value string) error {
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errors.New("must be a PostgreSQL URL")
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return errors.New("must use postgres or postgresql scheme")
	}
	return nil
}

func validateProxyURL(value string) error {
	if err := validateProcessURL(value); err != nil {
		return err
	}
	u, err := url.Parse(value)
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.Host == "" {
		return errors.New("must be an http or https URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("must use http or https scheme")
	}
	if err := validateURLHost(u); err != nil {
		return err
	}
	if u.Path != "" && (u.Path != "/" || (u.RawPath != "" && u.RawPath != "/")) {
		return errors.New("must not include a path other than /")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return errors.New("must not include a query")
	}
	if u.Fragment != "" || strings.Contains(value, "#") {
		return errors.New("must not include a fragment")
	}
	return nil
}

func normalizeDNSPropagationResolver(field string, raw rawDNSPropagationResolver, proxies map[string]ProxyConfig) (DNSPropagationResolverConfig, error) {
	resolverType := raw.Type
	if resolverType == "" {
		resolverType = "system"
	}
	out := DNSPropagationResolverConfig{
		Type:          resolverType,
		Endpoint:      strings.TrimSpace(raw.Endpoint),
		TLSServerName: strings.TrimSpace(raw.TLSServerName),
		Proxy:         raw.Proxy,
	}
	switch resolverType {
	case "system":
		if out.Endpoint != "" {
			return DNSPropagationResolverConfig{}, fieldError(field+".endpoint", "must be empty for system resolver")
		}
		if out.TLSServerName != "" {
			return DNSPropagationResolverConfig{}, fieldError(field+".tls_server_name", "must be empty for system resolver")
		}
		if out.Proxy != "" {
			return DNSPropagationResolverConfig{}, fieldError(field+".proxy", "must be empty for system resolver")
		}
	case "dns":
		if err := validateDNSEndpoint(field+".endpoint", out.Endpoint); err != nil {
			return DNSPropagationResolverConfig{}, err
		}
		if out.TLSServerName != "" {
			return DNSPropagationResolverConfig{}, fieldError(field+".tls_server_name", "must be empty for regular dns resolver")
		}
		if out.Proxy != "" {
			return DNSPropagationResolverConfig{}, fieldError(field+".proxy", "must be empty for regular dns resolver")
		}
	case "doh":
		if err := validateDoHEndpoint(field+".endpoint", out.Endpoint); err != nil {
			return DNSPropagationResolverConfig{}, err
		}
		if out.TLSServerName != "" {
			return DNSPropagationResolverConfig{}, fieldError(field+".tls_server_name", "must be empty for doh resolver")
		}
		if err := validateOptionalProxyRef(field+".proxy", out.Proxy, proxies); err != nil {
			return DNSPropagationResolverConfig{}, err
		}
	case "dot":
		if err := validateDNSEndpoint(field+".endpoint", out.Endpoint); err != nil {
			return DNSPropagationResolverConfig{}, err
		}
		if out.TLSServerName != "" {
			if err := validateResolverTLSServerName(field+".tls_server_name", out.TLSServerName); err != nil {
				return DNSPropagationResolverConfig{}, err
			}
		}
		if err := validateOptionalProxyRef(field+".proxy", out.Proxy, proxies); err != nil {
			return DNSPropagationResolverConfig{}, err
		}
	default:
		return DNSPropagationResolverConfig{}, fieldError(field+".type", "must be one of system, dns, doh, dot")
	}
	return out, nil
}

func validateDNSEndpoint(field, value string) error {
	if value == "" {
		return fieldError(field, "is required")
	}
	if len(value) > 255 || strings.ContainsAny(value, " \t\r\n") {
		return fieldError(field, "must be host:port")
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" || port == "" {
		return fieldError(field, "must be host:port")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fieldError(field, "port must be numeric")
	}
	if err := validateResolverHost(field, host); err != nil {
		return err
	}
	return nil
}

func validateDoHEndpoint(field, value string) error {
	if value == "" {
		return fieldError(field, "is required")
	}
	if err := validateHTTPSURLField(field, value); err != nil {
		return err
	}
	u, err := url.Parse(value)
	if err != nil || u.RawQuery != "" || u.ForceQuery {
		return fieldError(field, "must not include a query")
	}
	return nil
}

func validateResolverTLSServerName(field, value string) error {
	if value == "" || strings.ContainsAny(value, " \t\r\n") || len(value) > 253 {
		return fieldError(field, "must be a DNS name")
	}
	if net.ParseIP(value) != nil {
		return nil
	}
	if _, err := normalizeHostname(value); err != nil {
		return fieldError(field, err.Error())
	}
	return nil
}

func validateResolverHost(field, value string) error {
	if value == "" {
		return fieldError(field, "host is required")
	}
	if net.ParseIP(value) != nil {
		return nil
	}
	if _, err := normalizeHostname(value); err != nil {
		return fieldError(field, err.Error())
	}
	return nil
}

func validateOptionalProxyRef(field, value string, proxies map[string]ProxyConfig) error {
	if value == "" {
		return nil
	}
	if !machineNameRE.MatchString(value) {
		return fieldError(field, "must be a machine_name")
	}
	if _, ok := proxies[value]; !ok {
		return fieldError(field, "references an unknown proxy")
	}
	return nil
}

func validDNSProviderType(value string) bool {
	switch value {
	case "cloudflare", "arvancloud":
		return true
	default:
		return false
	}
}

func validateHTTPSURLField(field, value string) error {
	if err := validateProcessURL(value); err != nil {
		return fieldError(field, err.Error())
	}
	u, err := url.Parse(value)
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.Scheme != "https" || u.Host == "" {
		return fieldError(field, "must be an HTTPS URL")
	}
	if u.User != nil {
		return fieldError(field, "must not include username or password")
	}
	if err := validateURLHost(u); err != nil {
		return fieldError(field, err.Error())
	}
	if u.Fragment != "" || strings.Contains(value, "#") {
		return fieldError(field, "must not include a fragment")
	}
	return nil
}

func validateProcessURL(value string) error {
	if value == "" {
		return errors.New("must not be empty")
	}
	if len(value) > 2048 {
		return errors.New("must be at most 2048 characters")
	}
	return nil
}

func validateURLHost(u *url.URL) error {
	host := u.Hostname()
	if host == "" {
		return errors.New("must include a valid host")
	}
	if strings.HasSuffix(u.Host, ":") {
		return errors.New("must include a valid port")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("must include a valid port")
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4In6() {
			return errors.New("must include a valid host")
		}
		return nil
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || len(host) > 253 || strings.HasPrefix(host, "*.") {
		return errors.New("must include a valid host")
	}
	for _, label := range strings.Split(host, ".") {
		if !dnsLabelRE.MatchString(label) {
			return errors.New("must include a valid host")
		}
	}
	return nil
}

func normalizeHostname(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if strings.Contains(value, "://") || strings.ContainsAny(value, "/?#") {
		return "", errors.New("must be a DNS hostname without scheme, path, query, or fragment")
	}
	host := strings.TrimSuffix(strings.ToLower(value), ".")
	if strings.Contains(host, ":") {
		return "", errors.New("must not include a port")
	}
	if strings.HasPrefix(host, "*.") || net.ParseIP(host) != nil {
		return "", errors.New("must be an exact DNS hostname")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", errors.New("must not be public-suffix-only or single-label")
	}
	for _, label := range labels {
		if !dnsLabelRE.MatchString(label) {
			return "", errors.New("must be a valid DNS hostname")
		}
	}
	return host, nil
}

func validKeyType(value string) bool {
	switch value {
	case "rsa-2048", "rsa-3072", "rsa-4096", "ecdsa-p256", "ecdsa-p384":
		return true
	default:
		return false
	}
}

func checkConfigFileSafety(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("config file: stat failed")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("config file: must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("config file: unsafe permissions")
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		dinfo, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("config file: parent directory stat failed")
		}
		if dinfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("config file: parent directories must not be symlinks")
		}
		if dinfo.Mode().Perm()&0002 != 0 {
			return fmt.Errorf("config file: parent directory is world-writable")
		}
		next := filepath.Dir(dir)
		if next == dir {
			break
		}
	}
	return nil
}

func rejectUnsafeYAML(data []byte) error {
	var node yaml.Node
	if err := yaml.Load(data, &node, yaml.WithUniqueKeys(), yaml.WithSingleDocument()); err != nil {
		return fmt.Errorf("config yaml: %s", sanitizeYAMLError(err))
	}
	if node.Kind == yaml.DocumentNode && len(node.Content) == 1 {
		return inspectNode(node.Content[0], "")
	}
	return nil
}

func inspectNode(node *yaml.Node, path string) error {
	if node.Kind == yaml.AliasNode {
		return fieldError(path, "YAML aliases are not supported")
	}
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		val := node.Content[i+1]
		child := key.Value
		if path != "" {
			child = path + "." + child
		}
		if val.Kind == yaml.AliasNode {
			return fieldError(child, "YAML aliases are not supported")
		}
		if stringField(child) && val.Kind == yaml.ScalarNode && val.ShortTag() != "!!str" {
			return fieldError(child, "must be a YAML string")
		}
		if err := inspectNode(val, child); err != nil {
			return err
		}
	}
	return nil
}

func stringField(path string) bool {
	if strings.HasPrefix(path, "outbound_http.proxies.") && (strings.HasSuffix(path, ".url") || strings.HasSuffix(path, ".url_env")) {
		return true
	}
	if strings.HasPrefix(path, "dns.propagation_resolvers.") && (strings.HasSuffix(path, ".type") || strings.HasSuffix(path, ".endpoint") || strings.HasSuffix(path, ".tls_server_name") || strings.HasSuffix(path, ".proxy")) {
		return true
	}
	switch path {
	case "database.url", "database.url_env", "encryption.key", "encryption.key_env",
		"http.bind_addr", "http.metrics_bind_addr", "server.public_hostname", "tls.cert_file", "tls.key_file",
		"self_certificate.output_dir", "self_certificate.issuer", "self_certificate.key_type",
		"log.level", "outbound_http.acme.proxy",
		"outbound_http.dns_providers.cloudflare.proxy", "outbound_http.dns_providers.arvancloud.proxy",
		"outbound_http.oidc.proxy", "outbound_http.vault.proxy", "auth.oidc.issuer_url", "auth.oidc.client_id", "auth.oidc.redirect_url":
		return true
	default:
		return false
	}
}

func fieldError(field, message string) error {
	if field == "" {
		field = "config"
	}
	return fmt.Errorf("%s: %s", field, message)
}

func sanitizeYAMLError(err error) string {
	msg := security.RedactString(err.Error())
	for _, marker := range []string{"postgres://", "postgresql://", "cth_app_v1_", "cth_uat_v1_", "-----BEGIN"} {
		if strings.Contains(msg, marker) {
			return "invalid YAML"
		}
	}
	return msg
}
