package commands

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/torob/certhub/internal/config"
	"github.com/torob/certhub/internal/httpapi"
	"github.com/torob/certhub/internal/migrations"
)

func TestBareServerPrintsHelpAndDoesNotRun(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), nil)
	if code == 0 {
		t.Fatalf("bare command returned success")
	}
	if !strings.Contains(stderr.String(), "Usage:") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "not implemented") {
		t.Fatalf("bare command ran a scaffolded subcommand: %q", stderr.String())
	}
}

func TestServerHelpSurfaces(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		contains []string
	}{
		{
			name:     "top level",
			args:     []string{"--help"},
			contains: []string{"Usage:", "certhub-server [flags]", "bootstrap", "generate-encryption-key", "migrate", "run"},
		},
		{
			name:     "help bootstrap",
			args:     []string{"help", "bootstrap"},
			contains: []string{"Usage:", "certhub-server bootstrap", "create-admin", "create-issuer", "--config"},
		},
		{
			name:     "bootstrap help",
			args:     []string{"bootstrap", "--help"},
			contains: []string{"Usage:", "certhub-server bootstrap", "create-dns-provider", "refresh-dns-provider-zones"},
		},
		{
			name:     "help bootstrap create-admin",
			args:     []string{"help", "bootstrap", "create-admin"},
			contains: []string{"Usage:", "certhub-server bootstrap create-admin", "--email", "--display-name", "--password", "--password-stdin", "--password-env", "--password-file"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), tt.args)
			if code != 0 {
				t.Fatalf("code=%d stderr=%q", code, stderr.String())
			}
			for _, want := range tt.contains {
				if !strings.Contains(stdout.String(), want) {
					t.Fatalf("stdout missing %q: %s", want, stdout.String())
				}
			}
			if stderr.Len() != 0 {
				t.Fatalf("stderr = %q", stderr.String())
			}
		})
	}
}

func TestServerBootstrapLeafHelpSurfaces(t *testing.T) {
	tests := map[string][]string{
		"create-admin":               {"--email", "--display-name", "--allow-existing-admin", "--interactive"},
		"create-issuer":              {"--name", "--directory-url", "--contact-email", "--interactive"},
		"create-dns-provider":        {"--name", "--type", "--zone-mode", "--token", "--token-stdin", "--token-env", "--token-file", "--interactive"},
		"add-dns-provider-zone":      {"--dns-provider", "--zone", "--interactive"},
		"refresh-dns-provider-zones": {"--dns-provider", "--interactive"},
		"generate-encryption-key":    {"Generate a base64 Certhub encryption key"},
		"migrate":                    {"--config", "--json"},
		"run":                        {"--config", "--migrate"},
	}
	for command, contains := range tests {
		t.Run(command, func(t *testing.T) {
			args := []string{command, "--help"}
			if strings.HasPrefix(command, "create-") || strings.Contains(command, "dns-provider") {
				args = []string{"bootstrap", command, "--help"}
			}
			var stdout, stderr bytes.Buffer
			code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), args)
			if code != 0 {
				t.Fatalf("code=%d stderr=%q", code, stderr.String())
			}
			if !strings.Contains(stdout.String(), "Usage:") {
				t.Fatalf("stdout missing Usage: %s", stdout.String())
			}
			for _, want := range contains {
				if !strings.Contains(stdout.String(), want) {
					t.Fatalf("stdout missing %q: %s", want, stdout.String())
				}
			}
			if stderr.Len() != 0 {
				t.Fatalf("stderr = %q", stderr.String())
			}
		})
	}
}

func TestServerSuggestsBootstrapForTypo(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"boostrap", "--help"})
	if code != 2 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "unknown command") || !strings.Contains(stderr.String(), "bootstrap") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestGenerateEncryptionKey(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"generate-encryption-key"})
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	output := stdout.String()
	if !strings.HasSuffix(output, "\n") || strings.Count(output, "\n") != 1 {
		t.Fatalf("output is not exactly one line: %q", output)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(output))
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 32 {
		t.Fatalf("decoded length = %d", len(decoded))
	}
	if err := config.ValidateEncryptionKey(strings.TrimSpace(output)); err != nil {
		t.Fatalf("generated key failed shared validation: %v", err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestWriteTOTPProvisioningIncludesQRCodeAndURI(t *testing.T) {
	var stdout bytes.Buffer
	uri := "otpauth://totp/Certhub:admin@example.com?secret=ABCDEFGHIJKLMNOP&issuer=Certhub"
	(ServerRunner{Stdout: &stdout}).writeTOTPProvisioning(uri)
	output := stdout.String()
	if !strings.Contains(output, "totp_qr_code:\n") {
		t.Fatalf("output missing qr label: %q", output)
	}
	if !strings.Contains(output, "totp_provisioning_uri: "+uri) {
		t.Fatalf("output missing uri: %q", output)
	}
	if strings.Count(output, "\n") < 10 {
		t.Fatalf("output does not look like a terminal QR code: %q", output)
	}
}

func TestMigrateLoadsConfigAndFailsClosedWithoutDatabase(t *testing.T) {
	configPath := writeCommandConfig(t)
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"migrate", "--config", configPath})
	if code == 0 {
		t.Fatalf("migrate unexpectedly succeeded")
	}
	if !strings.Contains(stderr.String(), "migration failed") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "secret") || strings.Contains(stdout.String(), "secret") {
		t.Fatalf("command output leaked config secret: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestMigrateJSONFailureDoesNotLeakDetails(t *testing.T) {
	configPath := writeCommandConfig(t)
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"migrate", "--config", configPath, "--json"})
	if code == 0 {
		t.Fatalf("migrate unexpectedly succeeded")
	}
	var body map[string]string
	if err := json.Unmarshal(stdout.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "failed" || body["error"] == "" {
		t.Fatalf("body = %#v", body)
	}
	if strings.Contains(stdout.String(), "postgres://") || strings.Contains(stdout.String(), "secret") || stderr.Len() != 0 {
		t.Fatalf("unexpected output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestMigrateJSONConfigLoadFailureIsMachineReadable(t *testing.T) {
	var stdout, stderr bytes.Buffer
	missingPath := filepath.Join(t.TempDir(), "missing.yaml")
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"migrate", "--config", missingPath, "--json"})
	if code == 0 {
		t.Fatalf("migrate unexpectedly succeeded")
	}
	var body map[string]string
	if err := json.Unmarshal(stdout.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "failed" || body["error"] != "config_invalid" {
		t.Fatalf("body = %#v", body)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestMigrateJSONIncompatibleStatusReportsFailed(t *testing.T) {
	var stdout, stderr bytes.Buffer
	status := migrations.Status{CurrentVersion: 99, LatestVersion: 1, Pending: 0, Compatible: false}
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).reportMigrationFailure(true, "migration failed", "migration_failed", migrations.IncompatibleError{Status: status})
	if code == 0 {
		t.Fatalf("incompatible migration failure returned success")
	}
	var body map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "failed" || body["error"] != "migration_incompatible" || body["compatible"] != false {
		t.Fatalf("body = %#v", body)
	}
	if body["current_version"].(float64) != 99 || body["latest_version"].(float64) != 1 {
		t.Fatalf("body = %#v", body)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestRunHelpIncludesMigrateFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"run", "--help"})
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "certhub-server run [flags]") || !strings.Contains(stdout.String(), "--migrate") || !strings.Contains(stdout.String(), serverConfigPathEnv) {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestServerConfigPathResolution(t *testing.T) {
	t.Setenv(serverConfigPathEnv, "")
	if _, err := resolveServerConfigPath(""); err == nil || !strings.Contains(err.Error(), serverConfigPathEnv) {
		t.Fatalf("resolveServerConfigPath(empty) error = %v", err)
	}

	t.Setenv(serverConfigPathEnv, "/env/server.yaml")
	path, err := resolveServerConfigPath("")
	if err != nil || path != "/env/server.yaml" {
		t.Fatalf("env config path = %q, %v", path, err)
	}

	path, err = resolveServerConfigPath("/flag/server.yaml")
	if err != nil || path != "/flag/server.yaml" {
		t.Fatalf("flag config path = %q, %v", path, err)
	}
}

func TestRunRequiresConfigPath(t *testing.T) {
	t.Setenv(serverConfigPathEnv, "")
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"run"})
	if code == 0 {
		t.Fatalf("run unexpectedly succeeded")
	}
	if !strings.Contains(stderr.String(), "config path is required") || !strings.Contains(stderr.String(), serverConfigPathEnv) {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestRunLoadsConfigPathFromEnv(t *testing.T) {
	configPath := writeCommandConfig(t)
	t.Setenv(serverConfigPathEnv, configPath)
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"run"})
	if code == 0 {
		t.Fatalf("run unexpectedly succeeded")
	}
	if !strings.Contains(stderr.String(), "server readiness failed") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestMigrateDoesNotValidateTLSBeforeStorage(t *testing.T) {
	dir := newCommandTempDir(t)
	configPath := writeCommandConfigInDir(t, dir, "postgres://certhub:secret@127.0.0.1:1/certhub?sslmode=disable", `
tls:
  cert_file: "`+filepath.Join(dir, "future-fullchain.pem")+`"
  key_file: "`+filepath.Join(dir, "future-privkey.pem")+`"
`)
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"migrate", "--config", configPath})
	if code == 0 {
		t.Fatalf("migrate unexpectedly succeeded")
	}
	if strings.Contains(stderr.String(), "tls validation failed") {
		t.Fatalf("migrate validated TLS before direct DB work: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "migration failed") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestBootstrapCreateAdminIsNotScaffolded(t *testing.T) {
	var stdout, stderr bytes.Buffer
	missingPath := filepath.Join(t.TempDir(), "missing.yaml")
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{
		"bootstrap", "create-admin",
		"--config", missingPath,
		"--email", "admin@example.com",
		"--display-name", "Admin User",
		"--password", "correct horse battery staple",
	})
	if code == 0 {
		t.Fatalf("bootstrap unexpectedly succeeded")
	}
	output := stdout.String() + stderr.String()
	if strings.Contains(output, "scaffolding") || strings.Contains(output, "pending") {
		t.Fatalf("bootstrap still appears scaffolded: %q", output)
	}
	if !strings.Contains(stderr.String(), "bootstrap failed") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestBootstrapCreateAdminAcceptsPasswordFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{
		"bootstrap", "create-admin",
		"--config", filepath.Join(t.TempDir(), "missing.yaml"),
		"--email", "admin@example.com",
		"--display-name", "Admin User",
		"--password", "correct horse battery staple",
	})
	if code == 0 {
		t.Fatalf("bootstrap unexpectedly succeeded")
	}
	if strings.Contains(stderr.String(), "flag provided but not defined") {
		t.Fatalf("password flag was rejected: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "bootstrap failed") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestBootstrapCreateAdminRejectsOIDCLinkFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{
		"bootstrap", "create-admin",
		"--config", filepath.Join(t.TempDir(), "missing.yaml"),
		"--email", "admin@example.com",
		"--display-name", "Admin User",
		"--oidc-issuer", "https://issuer.example.com",
		"--oidc-subject", "subject",
	})
	if code != 2 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "unknown flag") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestBootstrapDNSProviderTokenCredentials(t *testing.T) {
	tests := []struct {
		name         string
		providerType string
		token        string
		wantJSON     string
		wantErr      string
	}{
		{name: "cloudflare", providerType: "cloudflare", token: "  token-value  ", wantJSON: `{"api_token":"token-value"}`},
		{name: "arvancloud", providerType: "arvancloud", token: "Apikey token-value", wantJSON: `{"api_key":"Apikey token-value"}`},
		{name: "empty", providerType: "cloudflare", token: " ", wantErr: "token is required"},
		{name: "unsupported", providerType: "route53", token: "token-value", wantErr: "unsupported DNS provider type"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := dnsProviderTokenCredentials(tt.providerType, tt.token)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v want %q", err, tt.wantErr)
				}
				if strings.TrimSpace(tt.token) != "" && strings.Contains(err.Error(), strings.TrimSpace(tt.token)) {
					t.Fatalf("error leaked token: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.wantJSON {
				t.Fatalf("credentials = %s want %s", got, tt.wantJSON)
			}
		})
	}
}

func TestBootstrapCreateDNSProviderRejectsRemovedCredentialFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{
		"bootstrap", "create-dns-provider",
		"--credentials-file", "credentials.json",
	})
	if code != 2 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "unknown flag") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestBootstrapRootRejectsInteractiveFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"bootstrap", "--interactive"})
	if code != 2 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "unknown flag") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), "scaffolding") {
		t.Fatalf("unexpected scaffold output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestBootstrapInteractiveRequiresStderrTTY(t *testing.T) {
	dir := newCommandTempDir(t)
	in, err := os.Create(filepath.Join(dir, "stdin"))
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	errOut, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer errOut.Close()
	runner := ServerRunner{Stdin: in, Stdout: out, Stderr: errOut}
	err = runner.requireInteractiveTerminalWith(func(file *os.File) bool {
		return file != errOut
	})
	if err == nil {
		t.Fatalf("interactive terminal check accepted non-TTY stderr")
	}
}

func TestRunValidatesDirectTLSBeforeStorage(t *testing.T) {
	dir := newCommandTempDir(t)
	configPath := writeCommandConfigInDir(t, dir, "postgres://certhub:secret@127.0.0.1:1/certhub?sslmode=disable", `
tls:
  cert_file: "`+filepath.Join(dir, "missing-fullchain.pem")+`"
  key_file: "`+filepath.Join(dir, "missing-privkey.pem")+`"
`)

	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"run", "--config", configPath})
	if code == 0 {
		t.Fatalf("run unexpectedly succeeded")
	}
	if !strings.Contains(stderr.String(), "tls validation failed") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "server readiness failed") || strings.Contains(stderr.String(), "migration failed") {
		t.Fatalf("TLS validation did not fail before storage side effects: %q", stderr.String())
	}
}

func TestRunAllowsPendingSelfCertificateBeforeStorage(t *testing.T) {
	dir := newCommandTempDir(t)
	outputDir := filepath.Join(dir, "self-certificate")
	configPath := writeCommandConfigInDir(t, dir, "postgres://certhub:secret@127.0.0.1:1/certhub?sslmode=disable", `
server:
  public_hostname: "certhub.example.com"
self_certificate:
  sync_enabled: true
  output_dir: "`+outputDir+`"
  issuer: "lets_encrypt"
tls:
  cert_file: "`+filepath.Join(outputDir, "current", "fullchain.pem")+`"
  key_file: "`+filepath.Join(outputDir, "current", "privkey.pem")+`"
`)

	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"run", "--config", configPath})
	if code == 0 {
		t.Fatalf("run unexpectedly succeeded")
	}
	if strings.Contains(stderr.String(), "tls validation failed") {
		t.Fatalf("pending self-certificate was rejected: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "server readiness failed") {
		t.Fatalf("run did not proceed to storage readiness: %q", stderr.String())
	}
}

func TestRunRejectsMalformedAndMismatchedTLSBeforeStorage(t *testing.T) {
	tests := map[string]func(t *testing.T, dir string) (string, string){
		"malformed": func(t *testing.T, dir string) (string, string) {
			certFile := filepath.Join(dir, "bad-fullchain.pem")
			keyFile := filepath.Join(dir, "bad-privkey.pem")
			if err := os.WriteFile(certFile, []byte("not a certificate\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(keyFile, []byte("not a private key\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return certFile, keyFile
		},
		"mismatched": func(t *testing.T, dir string) (string, string) {
			certKey := newRSAKey(t)
			fileKey := newRSAKey(t)
			certFile := filepath.Join(dir, "fullchain.pem")
			keyFile := filepath.Join(dir, "privkey.pem")
			writeCertificatePEM(t, certFile, certKey)
			writePrivateKeyPEM(t, keyFile, fileKey)
			return certFile, keyFile
		},
	}

	for name, setup := range tests {
		t.Run(name, func(t *testing.T) {
			dir := newCommandTempDir(t)
			certFile, keyFile := setup(t, dir)
			configPath := writeCommandConfigInDir(t, dir, "postgres://certhub:secret@127.0.0.1:1/certhub?sslmode=disable", `
tls:
  cert_file: "`+certFile+`"
  key_file: "`+keyFile+`"
`)

			var stdout, stderr bytes.Buffer
			code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"run", "--config", configPath})
			if code == 0 {
				t.Fatalf("run unexpectedly succeeded")
			}
			if !strings.Contains(stderr.String(), "tls validation failed") {
				t.Fatalf("stderr = %q", stderr.String())
			}
			if strings.Contains(stderr.String(), "server readiness failed") || strings.Contains(stderr.String(), "migration failed") {
				t.Fatalf("TLS validation did not fail before storage side effects: %q", stderr.String())
			}
		})
	}
}

func TestRuntimeReadinessIncludesTLSReloadFailure(t *testing.T) {
	dir := newCommandTempDir(t)
	certKey := newRSAKey(t)
	certFile := filepath.Join(dir, "fullchain.pem")
	keyFile := filepath.Join(dir, "privkey.pem")
	writeCertificatePEM(t, certFile, certKey)
	writePrivateKeyPEM(t, keyFile, certKey)
	configPath := writeCommandConfigInDir(t, dir, "postgres://certhub:secret@127.0.0.1:1/certhub?sslmode=disable", `
server:
  public_hostname: "certhub.example.com"
tls:
  cert_file: "`+certFile+`"
  key_file: "`+keyFile+`"
`)
	cfg, err := config.LoadFile(configPath, config.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tlsLoader, err := config.NewTLSCertificateLoader(cfg)
	if err != nil {
		t.Fatal(err)
	}

	writeCertificatePEMForHost(t, certFile, certKey, "other.example.com", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(certFile, future, future); err != nil {
		t.Fatal(err)
	}

	resources := &runtimeResources{cfg: cfg, TLSLoader: tlsLoader}
	if status := readinessStatus(resources.CheckReadiness(), "tls_certificate"); status != "failed" {
		t.Fatalf("tls_certificate readiness = %q", status)
	}

	api := httpapi.New(cfg, httpapi.WithReadinessChecker(resources))
	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || strings.TrimSpace(rec.Body.String()) != `{"ready":false}` {
		t.Fatalf("readyz status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	api.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "certhub_platform_ready 0\n") {
		t.Fatalf("metrics status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestReadinessUnderLoadWithPostgres(t *testing.T) {
	dbURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set")
	}
	cfg, err := config.LoadFile(writeCommandConfigWithDatabaseURL(t, commandTestDatabaseURL(t, dbURL)), config.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	resources, err := openRuntimeResources(ctx, cfg, nil, runtimeMigrationsApply)
	if err != nil {
		t.Fatal(err)
	}
	defer resources.Close()
	handler := httpapi.New(cfg, httpapi.WithReadinessChecker(resources)).Handler()
	readyz := func() int {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		return rec.Code
	}

	before := resources.MigrationDB.Stats()
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			for range 10 {
				if got := readyz(); got != http.StatusOK {
					t.Errorf("readyz status = %d", got)
				}
			}
		})
	}
	wg.Wait()
	// database/sql counts the connections that it had to open beyond the idle
	// ones, so parallel checks would show here.
	if after := resources.MigrationDB.Stats(); after.MaxIdleClosed != before.MaxIdleClosed || after.WaitCount != before.WaitCount {
		t.Errorf("the requests ran parallel checks: before %+v after %+v", before, after)
	}

	for _, tc := range []struct {
		statement string
		want      int
	}{
		{"alter table certhub_leases rename to certhub_leases_moved", http.StatusServiceUnavailable},
		{"alter table certhub_leases_moved rename to certhub_leases", http.StatusOK},
	} {
		if _, err := resources.MigrationDB.ExecContext(ctx, tc.statement); err != nil {
			t.Fatal(err)
		}
		changed := time.Now()
		for readyz() != tc.want {
			if time.Since(changed) > 2*time.Second {
				t.Fatalf("readyz does not return %d two seconds after %q", tc.want, tc.statement)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// Without this setting the service has no limit, and nothing else would show it.
func TestCertificateServiceGetsTheNewCertificateLimit(t *testing.T) {
	cfg := &config.Config{Workers: config.WorkersConfig{MaxNewCertificatesPerApplicationPerDay: 7}}
	if got := certificateServiceConfig(cfg, &runtimeResources{}).MaxNewCertificatesPerDay; got != 7 {
		t.Fatalf("limit of the certificate service = %d, want 7", got)
	}
}

func TestSelfCertificateServiceConfigWithoutTLSFilesHasNoReloader(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{PublicHostname: "certhub.example.com"},
		SelfCertificate: config.SelfCertificateConfig{
			SyncEnabled: true,
			OutputDir:   filepath.Join(t.TempDir(), "self-certificate"),
			Issuer:      "lets_encrypt",
		},
	}
	tlsLoader, err := config.NewTLSCertificateLoader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if tlsLoader != nil {
		t.Fatalf("tls loader without tls files = %#v want nil", tlsLoader)
	}
	serviceCfg := selfCertificateServiceConfig(cfg, &runtimeResources{cfg: cfg}, tlsLoader, nil)
	if serviceCfg.TLSReloader != nil {
		t.Fatalf("TLSReloader = %#v want nil interface when no TLS files are configured", serviceCfg.TLSReloader)
	}
}

func TestRunFailsClosedWhenStorageUnavailable(t *testing.T) {
	configPath := writeCommandConfig(t)
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"run", "--config", configPath})
	if code == 0 {
		t.Fatalf("run unexpectedly succeeded")
	}
	if !strings.Contains(stderr.String(), "server readiness failed") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "secret") {
		t.Fatalf("stderr leaked secret: %q", stderr.String())
	}
}

func readinessStatus(checks []httpapi.ReadinessCheck, name string) string {
	for _, check := range checks {
		if check.Name == name {
			return check.Status
		}
	}
	return ""
}

func TestMigrateWithPostgresIntegration(t *testing.T) {
	dbURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set; skipping certhub-server migrate PostgreSQL smoke")
	}
	configPath := writeCommandConfigWithDatabaseURL(t, dbURL)
	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"migrate", "--config", configPath, "--json"})
	if code != 0 {
		t.Fatalf("migrate code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), `"status":"ok"`) {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestRunMigrationModeWithPostgresIntegration(t *testing.T) {
	dbURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set; skipping certhub-server run migration mode PostgreSQL smoke")
	}
	pendingDBURL := commandTestDatabaseURL(t, dbURL)
	pendingConfigPath := writeCommandConfigWithDatabaseURL(t, pendingDBURL)

	var stdout, stderr bytes.Buffer
	code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{"run", "--config", pendingConfigPath})
	if code == 0 {
		t.Fatalf("run unexpectedly succeeded without --migrate")
	}
	if !strings.Contains(stderr.String(), "database migrations are pending") || !strings.Contains(stderr.String(), "run --migrate") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q", stdout.String())
	}

	migratingDBURL := commandTestDatabaseURL(t, dbURL)
	migratingConfigPath := writeCommandConfigWithDatabaseURL(t, migratingDBURL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stdout.Reset()
	stderr.Reset()
	code = (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(ctx, []string{"run", "--migrate", "--config", migratingConfigPath})
	if code != 0 {
		t.Fatalf("run --migrate code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	db, err := migrations.OpenDB(migratingDBURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	status, err := migrations.NewRunner(migrations.DefaultDir).Status(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Compatible || status.Pending != 0 {
		t.Fatalf("status = %#v", status)
	}

	currentConfigPath := writeCommandConfigWithDatabaseURL(t, migratingDBURL)
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stdout.Reset()
	stderr.Reset()
	code = (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(ctx, []string{"run", "--config", currentConfigPath})
	if code != 0 {
		t.Fatalf("run on current schema code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func writeCommandConfig(t *testing.T) string {
	return writeCommandConfigWithDatabaseURL(t, "postgres://certhub:secret@127.0.0.1:1/certhub?sslmode=disable")
}

func writeCommandConfigWithDatabaseURL(t *testing.T, dbURL string) string {
	dir := newCommandTempDir(t)
	return writeCommandConfigInDir(t, dir, dbURL, "")
}

func newCommandTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", "command-config-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func commandTestDatabaseURL(t *testing.T, dbURL string) string {
	t.Helper()
	database := "command_test_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	db, err := migrations.OpenDB(dbURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(context.Background(), "create database "+database); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), "drop database if exists "+database+" with (force)")
		_ = db.Close()
	})

	parsed, err := neturl.Parse(dbURL)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Path = "/" + database
	return parsed.String()
}

func writeCommandConfigInDir(t *testing.T, dir, dbURL, extra string) string {
	t.Helper()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	path := filepath.Join(dir, "server.yaml")
	body := `
database:
  url: "` + dbURL + `"
encryption:
  key: "` + key + `"
http:
  bind_addr: "127.0.0.1:0"
  require_https: false
` + extra
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func writeCertificatePEM(t *testing.T, path string, key *rsa.PrivateKey) {
	t.Helper()
	writeCertificatePEMForHost(t, path, key, "certhub.example.com", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
}

func writeCertificatePEMForHost(t *testing.T, path string, key *rsa.PrivateKey, host string, notBefore, notAfter time.Time) {
	t.Helper()
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := pem.Encode(file, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
}

func writePrivateKeyPEM(t *testing.T, path string, key *rsa.PrivateKey) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := pem.Encode(file, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}); err != nil {
		t.Fatal(err)
	}
}
