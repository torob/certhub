package commands

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/torob/certhub/internal/config"
	"github.com/torob/certhub/internal/migrations"
)

func TestSignupsUseTheArgon2idSlotsOfTheLogins(t *testing.T) {
	authService, userService := newIdentityServices(&config.Config{}, &runtimeResources{}, nil, nil)
	limiter := reflect.ValueOf(authService).Elem().FieldByName("loginLimiter")
	hasher := reflect.ValueOf(userService).Elem().FieldByName("hasher").Elem()
	if hasher.Type() != limiter.Type() || hasher.Pointer() != limiter.Pointer() {
		t.Fatalf("the users service hashes passwords with %v, not with the limiter of the logins", hasher.Type())
	}
}

// The users service refuses to disable a User when the server does not give it
// the session revocation, so this test covers the wiring of the real server.
func TestServerRevokesSessionsOfDisabledUserWithPostgres(t *testing.T) {
	dbURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set; skipping certhub-server disabled User PostgreSQL test")
	}
	dbURL = commandTestDatabaseURL(t, dbURL)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	configPath := filepath.Join(newCommandTempDir(t), "server.yaml")
	if err := os.WriteFile(configPath, []byte(`
database:
  url: "`+dbURL+`"
encryption:
  key: "`+base64.StdEncoding.EncodeToString(make([]byte, 32))+`"
http:
  bind_addr: "`+addr+`"
  require_https: false
auth:
  password:
    2fa_required: false
`), 0o600); err != nil {
		t.Fatal(err)
	}
	const password = "correct horse battery staple"
	for _, email := range []string{"admin@example.com", "target@example.com"} {
		var stdout, stderr bytes.Buffer
		if code := (ServerRunner{Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), []string{
			"bootstrap", "create-admin", "--config", configPath, "--json", "--allow-existing-admin",
			"--email", email, "--display-name", "Test Admin", "--password", password,
		}); code != 0 {
			t.Fatalf("create-admin code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan int, 1)
	go func() {
		stopped <- (ServerRunner{Stdout: io.Discard, Stderr: io.Discard}).Execute(ctx, []string{"run", "--config", configPath})
	}()
	defer func() {
		cancel()
		<-stopped
	}()
	client := &http.Client{Timeout: 10 * time.Second}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		resp, err := client.Get("http://" + addr + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not start: %v", err)
		}
	}
	call := func(method, path, token, body string) map[string]any {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+addr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s status = %d body = %v", method, path, resp.StatusCode, out)
		}
		return out
	}
	login := func(email string) (id, token string) {
		out := call(http.MethodPost, "/v1/auth/login", "", `{"email":"`+email+`","password":"`+password+`"}`)
		return out["user"].(map[string]any)["id"].(string), out["access_token"].(string)
	}
	_, adminToken := login("admin@example.com")
	targetID, _ := login("target@example.com")
	call(http.MethodPatch, "/v1/users/"+targetID, adminToken, `{"status":"disabled"}`)

	db, err := migrations.OpenDB(dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var revoked int
	if err := db.QueryRowContext(context.Background(), `select count(*) from user_sessions where user_id = $1 and status = 'revoked' and revoked_reason = 'disabled_user'`, targetID).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if revoked != 1 {
		t.Fatalf("revoked sessions of the disabled User = %d, want 1", revoked)
	}
}
