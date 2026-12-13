package regression

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	pebbleImage       = "ghcr.io/letsencrypt/pebble:2.10.3"
	challtestsrvImage = "ghcr.io/letsencrypt/pebble-challtestsrv:2.10.3"
	vaultImage        = "hashicorp/vault:2.2.2"

	pebbleACMEAddr       = "127.0.0.1:14000"
	pebbleManagementAddr = "127.0.0.1:15000"
	challtestsrvDNSAddr  = "127.0.0.1:8053"
	challtestsrvMgmtAddr = "127.0.0.1:8055"
	vaultAddr            = "127.0.0.1:8200"
	vaultRootToken       = "certhub-e2e-vault-root-SECRETCANARY"

	acmeHost       = "acme.certhub-e2e.test"
	vaultHost      = "vault-pki.certhub-e2e.test"
	cloudflareHost = "api.cloudflare.com"
	arvanCloudHost = "napi.arvancloud.ir"

	cloudflareZone = "certhub-e2e-cf.com"
	arvanCloudZone = "certhub-e2e-arvan.ir"

	cloudflareToken = "cf-e2e-token-SECRETCANARY-cloudflare-0123456789"
	arvanCloudKey   = "Apikey arvan-e2e-SECRETCANARY-arvancloud-0123456789"
	adminEmail      = "admin@certhub-e2e.test"
	adminPassword   = "correct-horse-SECRETCANARY-battery-staple"
)

// harness is one isolated Certhub product instance with mocked upstreams.
type harness struct {
	t         *testing.T
	repoRoot  string
	dir       string
	artifacts string
	runID     string

	ca    *testCA
	proxy *routingProxy
	txt   *txtStore

	cloudflare *cloudflareMock
	arvan      *arvanCloudMock
	vaultFront *vaultFront

	databaseURL   string
	encryptionKey string
	configPath    string
	serverURL     string
	serverAddr    string
	serverCert    string
	serverKey     string
	serverLog     *lockedBuffer
	serverCmd     *exec.Cmd
	serverDone    chan struct{}

	// metricsAddr is http.metrics_bind_addr, when serverConfigOptions.metrics
	// is set. The metrics listener uses plain HTTP.
	metricsAddr string

	// binDir holds the certhub-server and certhub-cli under test.
	binDir string
	// selfCertDir is self_certificate.output_dir. The publisher refuses a
	// directory with a group- or world-writable parent, so it is a temporary
	// directory under $HOME, not under the repo.
	selfCertDir string
	// publicHost is server.public_hostname with the port, when it is set.
	// The server accepts only requests for this host.
	publicHost string

	admin           *apiClient
	adminTOTPSecret string
}

var totpSecretPattern = regexp.MustCompile(`[?&]secret=([A-Z2-7]+)`)

func requireE2E(t *testing.T) {
	t.Helper()
	if os.Getenv("CERTHUB_E2E_REGRESSION") != "1" {
		t.Skip("set CERTHUB_E2E_REGRESSION=1 (scripts/check-e2e-regression.sh) to run the full-product e2e regression test")
	}
	if os.Getenv("CERTHUB_TEST_DATABASE_URL") == "" {
		t.Fatal("CERTHUB_TEST_DATABASE_URL is required")
	}
}

// newHarness starts the mocked upstreams and a server built from this tree.
func newHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarnessInfra(t)
	h.writeServerConfig(serverConfigOptions{vaultProxy: true, metrics: true})
	h.prepareDatabase(h.binDir)
	h.startServer(h.binDir, "/readyz")
	return h
}

// newHarnessInfra starts everything except the Certhub server: the routing
// proxy, the mocks, Pebble, challtestsrv, Vault, and a new database.
func newHarnessInfra(t *testing.T) *harness {
	t.Helper()
	repoRoot := findRepoRoot(t)
	runID := randomHex(t, 4)
	artifacts := os.Getenv("CERTHUB_E2E_ARTIFACTS_DIR")
	if artifacts == "" {
		artifacts = filepath.Join(repoRoot, "certhub-full-e2e-artifacts")
	}
	artifacts = filepath.Join(artifacts, "run-"+time.Now().UTC().Format("20060102T150405Z")+"-"+runID)
	if err := os.MkdirAll(artifacts, 0o700); err != nil {
		t.Fatal(err)
	}
	// The server refuses a config file in a world-writable directory tree, so
	// the work directory is not under /tmp.
	workDir := filepath.Join(artifacts, "work")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	h := &harness{
		t:         t,
		repoRoot:  repoRoot,
		dir:       workDir,
		artifacts: artifacts,
		runID:     runID,
		ca:        newTestCA(t),
		serverLog: &lockedBuffer{},
		binDir:    os.Getenv("CERTHUB_E2E_BIN_DIR"),
	}
	if h.binDir == "" {
		h.binDir = filepath.Join(repoRoot, "dist", "bin")
	}
	for _, name := range []string{"certhub-server", "certhub-cli"} {
		if _, err := os.Stat(h.binary(name)); err != nil {
			t.Fatalf("built binary is required: %s (run scripts/check-e2e-regression.sh)", h.binary(name))
		}
	}
	for _, addr := range []string{pebbleACMEAddr, pebbleManagementAddr, challtestsrvDNSAddr, challtestsrvMgmtAddr, vaultAddr} {
		requireFreePort(t, addr)
	}
	h.proxy = newRoutingProxy(t)
	h.startChalltestsrv()
	h.txt = newTXTStore("http://" + challtestsrvMgmtAddr)
	h.startPebble()
	h.startVault()
	h.startMocks()
	h.createDatabase()
	return h
}

// prepareDatabase applies the migrations and creates the admin with the
// certhub-server in binDir.
func (h *harness) prepareDatabase(binDir string) {
	h.t.Helper()
	h.runServerCommandWith(binDir, "migrate", "--config", h.configPath)
	out := h.runServerCommandWith(binDir, "bootstrap", "create-admin", "--config", h.configPath, "--email", adminEmail, "--display-name", "E2E Admin", "--password", adminPassword)
	match := totpSecretPattern.FindStringSubmatch(out)
	if match == nil {
		h.t.Fatal("bootstrap create-admin printed no TOTP provisioning URI")
	}
	h.adminTOTPSecret = match[1]
}

// binary returns the path of a Certhub binary under test. The e2e script
// builds them into CERTHUB_E2E_BIN_DIR; the default is dist/bin.
func (h *harness) binary(name string) string {
	return filepath.Join(h.binDir, name)
}

func (h *harness) startChalltestsrv() {
	h.dockerRun("challtestsrv", challtestsrvImage, nil,
		"-dnsserver", challtestsrvDNSAddr,
		"-management", challtestsrvMgmtAddr,
		"-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "",
	)
	waitFor(h.t, 30*time.Second, "challtestsrv management API", func() error {
		return challtestsrvPost("http://"+challtestsrvMgmtAddr+"/clear-txt", map[string]string{"host": "ready.certhub-e2e.test."})
	})
}

// pebbleConfig has one certificate profile. The stock config also has a
// 6-day profile that Pebble can pick at random, which makes renewal-window
// checks non-deterministic.
const pebbleConfig = `{
  "pebble": {
    "listenAddress": "127.0.0.1:14000",
    "managementListenAddress": "127.0.0.1:15000",
    "certificate": "/test/certs/localhost/cert.pem",
    "privateKey": "/test/certs/localhost/key.pem",
    "httpPort": 5002,
    "tlsPort": 5001,
    "ocspResponderURL": "",
    "externalAccountBindingRequired": false,
    "domainBlocklist": ["blocked-domain.example"],
    "retryAfter": {"authz": 1, "order": 1},
    "keyAlgorithm": "ecdsa",
    "profiles": {
      "default": {"description": "90-day leaves", "validityPeriod": 7776000}
    }
  }
}
`

func (h *harness) startPebble() {
	configPath := filepath.Join(h.dir, "pebble-config.json")
	writeFile(h.t, configPath, []byte(pebbleConfig), 0o644)
	h.dockerRun("pebble", pebbleImage, []string{"-v", configPath + ":/e2e/pebble-config.json:ro"},
		"-config", "/e2e/pebble-config.json",
		"-dnsserver", challtestsrvDNSAddr,
	)
	waitFor(h.t, 60*time.Second, "pebble directory", func() error {
		resp, err := pebbleManagementClient().Get("https://" + pebbleACMEAddr + "/dir")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	})
	// The front server keeps the Host header, so Pebble writes every ACME URL
	// with acmeHost. All ACME traffic then goes through the routing proxy.
	target, _ := url.Parse("https://" + pebbleACMEAddr)
	reverse := httputil.NewSingleHostReverseProxy(target)
	reverse.Transport = pebbleManagementClient().Transport
	reverse.ErrorLog = discardLogger()
	h.startFront(h.t, acmeHost, reverse)
}

// startVault starts a Vault dev server and a front server for vaultHost. The
// front server is like the reverse proxy on the Vault VM: it allows only the
// Vault paths that Certhub uses and records every other request.
func (h *harness) startVault() {
	h.dockerRun("vault", vaultImage, []string{"--cap-add", "IPC_LOCK", "-e", "VAULT_DEV_ROOT_TOKEN_ID=" + vaultRootToken, "-e", "VAULT_DEV_LISTEN_ADDRESS=" + vaultAddr})
	waitFor(h.t, 60*time.Second, "vault dev server", func() error {
		resp, err := http.Get("http://" + vaultAddr + "/v1/sys/health")
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	})
	target, _ := url.Parse("http://" + vaultAddr)
	reverse := httputil.NewSingleHostReverseProxy(target)
	reverse.ErrorLog = discardLogger()
	h.vaultFront = &vaultFront{next: reverse, seen: map[string]int{}}
	h.startFront(h.t, vaultHost, h.vaultFront)
}

func (h *harness) startMocks() {
	h.cloudflare = &cloudflareMock{token: cloudflareToken, zones: map[string]string{cloudflareZone: "cfzone" + h.runID}, store: h.txt}
	h.arvan = &arvanCloudMock{apiKey: arvanCloudKey, zones: []string{arvanCloudZone}, store: h.txt}
	h.startFront(h.t, cloudflareHost, h.cloudflare)
	h.startFront(h.t, arvanCloudHost, h.arvan)
}

// dockerRun starts a detached container on the host network and removes it
// at the end of the test. On failure it saves the container log.
func (h *harness) dockerRun(role, image string, dockerArgs []string, args ...string) string {
	h.t.Helper()
	name := "certhub-e2e-" + role + "-" + h.runID
	runArgs := []string{"run", "-d", "--rm", "--name", name, "--network", "host", "-w", "/",
		"-e", "PEBBLE_VA_NOSLEEP=1", "-e", "PEBBLE_WFE_NONCEREJECT=0", "-e", "PEBBLE_AUTHZREUSE=0"}
	runArgs = append(runArgs, dockerArgs...)
	runArgs = append(runArgs, image)
	runArgs = append(runArgs, args...)
	out, err := exec.Command("docker", runArgs...).CombinedOutput()
	if err != nil {
		h.t.Fatalf("docker run %s failed: %v\n%s", image, err, out)
	}
	h.t.Cleanup(func() {
		logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
		_ = os.WriteFile(filepath.Join(h.artifacts, role+".log"), logs, 0o600)
		_ = exec.Command("docker", "rm", "-f", name).Run()
	})
	return name
}

// createDatabase creates a new database for this run, so reruns against the
// same Postgres server never share state.
func (h *harness) createDatabase() {
	h.t.Helper()
	baseURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, baseURL)
	if err != nil {
		h.t.Fatalf("connect to CERTHUB_TEST_DATABASE_URL: %v", err)
	}
	defer conn.Close(context.Background())
	dbName := "certhub_e2e_" + h.runID
	if _, err := conn.Exec(ctx, "create database "+pgx.Identifier{dbName}.Sanitize()); err != nil {
		h.t.Fatalf("create database: %v", err)
	}
	h.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := pgx.Connect(ctx, baseURL)
		if err != nil {
			return
		}
		defer conn.Close(context.Background())
		_, _ = conn.Exec(ctx, "drop database if exists "+pgx.Identifier{dbName}.Sanitize()+" with (force)")
	})
	parsed, err := url.Parse(baseURL)
	if err != nil {
		h.t.Fatal(err)
	}
	parsed.Path = "/" + dbName
	h.databaseURL = parsed.String()
}

// queryRow reads one row from the run's database. Only checks that the API
// cannot show use it.
func (h *harness) queryRow(query string, args []any, dest ...any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, h.databaseURL)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	return conn.QueryRow(ctx, query, args...).Scan(dest...)
}

// serverConfigOptions selects the optional parts of the server config.
type serverConfigOptions struct {
	// vaultProxy adds outbound_http.vault.proxy. Releases before the vault
	// issuer refuse this key.
	vaultProxy bool
	// selfCertificate turns on self-certificate sync, as in production.
	selfCertificate bool
	// metrics adds http.metrics_bind_addr on a second free port. Releases
	// before the separate metrics listener refuse this key.
	metrics bool
}

// selfCertHostname is server.public_hostname when self-certificate sync is on.
// It is in the mocked Cloudflare zone.
const selfCertHostname = "certhub." + cloudflareZone

// writeServerConfig writes the server config. The listen address, the TLS
// files, and the encryption key stay the same when it is written again.
func (h *harness) writeServerConfig(opts serverConfigOptions) {
	h.t.Helper()
	if h.serverAddr == "" {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			h.t.Fatal(err)
		}
		h.serverAddr = listener.Addr().String()
		_ = listener.Close()
		h.serverCert, h.serverKey = h.ca.writeServerFiles(h.t, h.dir, []string{"localhost", selfCertHostname}, []net.IP{net.ParseIP("127.0.0.1")})
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			h.t.Fatal(err)
		}
		h.encryptionKey = base64.StdEncoding.EncodeToString(key)
		h.serverURL = "https://" + h.serverAddr
		writeFile(h.t, filepath.Join(h.dir, "test-ca.pem"), h.ca.pem, 0o600)
		if err := os.MkdirAll(filepath.Join(h.dir, "empty-cert-dir"), 0o700); err != nil {
			h.t.Fatal(err)
		}
	}
	addr, certPath, keyPath := h.serverAddr, h.serverCert, h.serverKey
	selfCert := "self_certificate:\n  sync_enabled: false\n"
	server := ""
	if opts.selfCertificate {
		// As in production, but the server keeps serving the test CA
		// certificate: the self certificate goes to its own directory.
		server = fmt.Sprintf("server:\n  public_hostname: %q\n", selfCertHostname)
		_, port, _ := net.SplitHostPort(addr)
		h.publicHost = net.JoinHostPort(selfCertHostname, port)
		// certhub-cli reaches the public host name through the routing
		// proxy (HTTPS_PROXY), because the name does not resolve here.
		h.proxy.route(h.publicHost, addr)
		if h.selfCertDir == "" {
			dir, err := os.MkdirTemp(os.Getenv("HOME"), ".certhub-e2e-selfcert-")
			if err != nil {
				h.t.Fatal(err)
			}
			h.selfCertDir = dir
			h.t.Cleanup(func() { _ = os.RemoveAll(dir) })
		}
		selfCert = fmt.Sprintf("self_certificate:\n  sync_enabled: true\n  output_dir: %q\n  issuer: %q\n  key_type: \"ecdsa-p256\"\n  sync_interval_seconds: 5\n", h.selfCertDir, selfCertIssuerName)
	}
	vault := ""
	if opts.vaultProxy {
		vault = "  vault:\n    proxy: \"e2e_router\"\n"
	}
	metrics := ""
	if opts.metrics {
		if h.metricsAddr == "" {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				h.t.Fatal(err)
			}
			h.metricsAddr = listener.Addr().String()
			_ = listener.Close()
		}
		metrics = fmt.Sprintf("  metrics_bind_addr: %q\n", h.metricsAddr)
	}
	config := fmt.Sprintf(`database:
  url_env: "CERTHUB_DATABASE_URL"
encryption:
  key_env: "CERTHUB_ENCRYPTION_KEY"
http:
  bind_addr: %q
  require_https: true
%s%stls:
  cert_file: %q
  key_file: %q
%slog:
  level: "debug"
workers:
  concurrency: 2
acme:
  order_timeout_seconds: 180
dns:
  propagation_timeout_seconds: 90
  propagation_poll_seconds: 1
  propagation_resolvers:
    cloudflare:
      type: "dns"
      endpoint: %q
    arvancloud:
      type: "dns"
      endpoint: %q
outbound_http:
  proxies:
    e2e_router:
      url: %q
  acme:
    proxy: "e2e_router"
  dns_providers:
    cloudflare:
      proxy: "e2e_router"
    arvancloud:
      proxy: "e2e_router"
  oidc:
    proxy: "e2e_router"
%s  retry:
    max_attempts: 3
    initial_backoff_seconds: 1
    max_backoff_seconds: 2
auth:
  password:
    enabled: true
    2fa_required: true
  user_access_token_ttl_seconds: 3600
  user_session_ttl_seconds: 7200
`, addr, metrics, server, certPath, keyPath, selfCert, challtestsrvDNSAddr, challtestsrvDNSAddr, h.proxy.URL(), vault)
	h.configPath = filepath.Join(h.dir, "server.yaml")
	writeFile(h.t, h.configPath, []byte(config), 0o600)
	writeFile(h.t, filepath.Join(h.artifacts, "server.yaml"), []byte(config), 0o600)
}

// clientURL is the server URL for clients, with the public host name when
// the server has one. Such a client needs cliProxyEnv.
func (h *harness) clientURL() string {
	if h.publicHost != "" {
		return "https://" + h.publicHost
	}
	return h.serverURL
}

// cliProxyEnv routes certhub-cli to the public host name of the server.
func (h *harness) cliProxyEnv() []string {
	if h.publicHost == "" {
		return nil
	}
	return []string{"HTTPS_PROXY=" + h.proxy.URL(), "NO_PROXY="}
}

// processEnv is the environment of every Certhub subprocess. It trusts only
// the test CA and has no proxy variables.
func (h *harness) processEnv(extra ...string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + h.dir,
		"SSL_CERT_FILE=" + filepath.Join(h.dir, "test-ca.pem"),
		"SSL_CERT_DIR=" + filepath.Join(h.dir, "empty-cert-dir"),
		"CERTHUB_DATABASE_URL=" + h.databaseURL,
		"CERTHUB_ENCRYPTION_KEY=" + h.encryptionKey,
	}
	return append(env, extra...)
}

func (h *harness) runServerCommand(args ...string) string {
	h.t.Helper()
	return h.runServerCommandWith(h.binDir, args...)
}

// runServerCommandWith runs a certhub-server command with the binary in binDir.
func (h *harness) runServerCommandWith(binDir string, args ...string) string {
	h.t.Helper()
	cmd := exec.Command(filepath.Join(binDir, "certhub-server"), args...)
	cmd.Env = h.processEnv()
	out, err := cmd.CombinedOutput()
	h.serverLog.Write([]byte("$ " + filepath.Join(binDir, "certhub-server") + " " + strings.Join(redactArgs(args), " ") + "\n"))
	// Keep the TOTP provisioning secret and QR code out of the saved log.
	for _, line := range strings.Split(string(out), "\n") {
		if strings.ContainsAny(line, "\u2588\u2580\u2584") {
			continue
		}
		h.serverLog.Write([]byte(totpSecretPattern.ReplaceAllString(line, "secret=[redacted]") + "\n"))
	}
	if err != nil {
		h.t.Fatalf("certhub-server %s failed: %v\n%s", args[0], err, out)
	}
	return string(out)
}

// startServer starts "certhub-server run" from binDir with extra arguments
// (for example --migrate) and waits until waitPath answers 200.
func (h *harness) startServer(binDir, waitPath string, extraArgs ...string) {
	h.t.Helper()
	if h.serverCmd != nil {
		h.t.Fatal("a server is already running")
	}
	args := append([]string{"run", "--config", h.configPath}, extraArgs...)
	h.serverLog.Write([]byte("=== start " + filepath.Join(binDir, "certhub-server") + " " + strings.Join(args, " ") + "\n"))
	cmd := exec.Command(filepath.Join(binDir, "certhub-server"), args...)
	cmd.Env = h.processEnv()
	cmd.Stdout = h.serverLog
	cmd.Stderr = h.serverLog
	if err := cmd.Start(); err != nil {
		h.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	first := h.serverDone == nil && h.serverCmd == nil
	h.serverCmd, h.serverDone = cmd, done
	if first {
		h.t.Cleanup(func() {
			h.stopServer()
			_ = os.WriteFile(filepath.Join(h.artifacts, "certhub-server.log"), h.serverLog.Bytes(), 0o600)
		})
	}
	h.waitServerPath(waitPath, 90*time.Second)
}

// waitServerPath waits until the running server answers 200 on path.
func (h *harness) waitServerPath(path string, timeout time.Duration) {
	h.t.Helper()
	client := h.httpClient()
	done := h.serverDone
	waitFor(h.t, timeout, "certhub-server "+path, func() error {
		select {
		case <-done:
			return fmt.Errorf("certhub-server exited:\n%s", h.serverLog.String())
		default:
		}
		resp, err := client.Get(h.serverURL + path)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			return fmt.Errorf("status %d: %s", resp.StatusCode, body)
		}
		return nil
	})
}

// stopServer stops the running server with SIGINT, like a container stop.
func (h *harness) stopServer() {
	if h.serverCmd == nil {
		return
	}
	_ = h.serverCmd.Process.Signal(os.Interrupt)
	select {
	case <-h.serverDone:
	case <-time.After(20 * time.Second):
		_ = h.serverCmd.Process.Kill()
		<-h.serverDone
	}
	h.serverLog.Write([]byte("=== stopped\n"))
	h.serverCmd = nil
}

// execSQL runs a statement on the run's database.
func (h *harness) execSQL(query string, args ...any) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, h.databaseURL)
	if err != nil {
		h.t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(ctx, query, args...); err != nil {
		h.t.Fatalf("sql %q: %v", query, err)
	}
}

// httpClient trusts only the test CA, like the Certhub subprocesses.
func (h *harness) httpClient() *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{RootCAs: h.ca.pool(), MinVersion: tls.VersionTLS12},
		},
	}
}

// pebbleManagementClient talks to Pebble directly. Pebble serves its own test
// certificate; this hop is test-internal, so it skips verification.
func pebbleManagementClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- test-only hop to the local Pebble container.
		},
	}
}

func (h *harness) pebbleGet(path string) []byte {
	h.t.Helper()
	resp, err := pebbleManagementClient().Get("https://" + pebbleManagementAddr + path)
	if err != nil {
		h.t.Fatalf("pebble management %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("pebble management %s: status %d: %s", path, resp.StatusCode, body)
	}
	return body
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *lockedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func waitFor(t *testing.T, timeout time.Duration, what string, check func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		if last = check(); last == nil {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s: %v", what, last)
}

func requireFreePort(t *testing.T, addr string) {
	t.Helper()
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("port %s is in use; stop the process that uses it: %v", addr, err)
	}
	_ = listener.Close()
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func redactArgs(args []string) []string {
	out := append([]string(nil), args...)
	for i := range out {
		if i > 0 && (out[i-1] == "--password" || out[i-1] == "--token") {
			out[i] = "[redacted]"
		}
	}
	return out
}

func discardLogger() *log.Logger {
	return log.New(io.Discard, "", 0)
}

// vaultFront allows only the Vault API requests in the Certhub section of the
// PKI design (the Vault VM reverse proxy allowlist).
type vaultFront struct {
	next   http.Handler
	mu     sync.Mutex
	seen   map[string]int
	denied []string
}

var vaultAllowedPaths = []*regexp.Regexp{
	regexp.MustCompile(`^/v1/auth/approle/login$`),
	regexp.MustCompile(`^/v1/torob-intermediates/sign/[A-Za-z0-9_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?$`),
	regexp.MustCompile(`^/v1/torob-intermediates/revoke$`),
	regexp.MustCompile(`^/v1/auth/token/revoke-self$`),
}

func (v *vaultFront) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	allowed := false
	if r.Method == http.MethodPost {
		for _, pattern := range vaultAllowedPaths {
			if pattern.MatchString(r.URL.Path) {
				allowed = true
				break
			}
		}
	}
	v.mu.Lock()
	if allowed {
		v.seen[r.URL.Path]++
	} else {
		v.denied = append(v.denied, r.Method+" "+r.URL.Path)
	}
	v.mu.Unlock()
	if !allowed {
		http.Error(w, "path is not allowed", http.StatusForbidden)
		return
	}
	v.next.ServeHTTP(w, r)
}

func (v *vaultFront) snapshot() (map[string]int, []string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	seen := map[string]int{}
	for k, n := range v.seen {
		seen[k] = n
	}
	return seen, append([]string(nil), v.denied...)
}
