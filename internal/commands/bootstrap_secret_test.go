package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/torob/certhub/internal/config"
	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/dnsproviders"
	"github.com/torob/certhub/internal/users"
)

const bootstrapSecretCanary = "BOOTSTRAP-secret-canary-1"

// secretSourceArgs returns the arguments and the stdin of each source that
// gives the secret to the flag, for example "password".
func secretSourceArgs(t *testing.T, flag, secret string) map[string]struct {
	args  []string
	stdin string
} {
	t.Helper()
	path := filepath.Join(newCommandTempDir(t), "secret")
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CERTHUB_TEST_BOOTSTRAP_SECRET", secret)
	return map[string]struct {
		args  []string
		stdin string
	}{
		"flag":  {args: []string{"--" + flag, secret}},
		"stdin": {args: []string{"--" + flag + "-stdin"}, stdin: secret + "\r\n"},
		"env":   {args: []string{"--" + flag + "-env", "CERTHUB_TEST_BOOTSTRAP_SECRET"}},
		"file":  {args: []string{"--" + flag + "-file", path}},
	}
}

func bootstrapSecretCommands(configPath string) map[string][]string {
	return map[string][]string{
		"password": {"bootstrap", "create-admin", "--config", configPath, "--email", "admin@example.com", "--display-name", "Admin User"},
		"token":    {"bootstrap", "create-dns-provider", "--config", configPath, "--name", "cloudflare_main", "--type", "cloudflare", "--zone-mode", "manual"},
	}
}

// Only the flag with the secret itself is visible to other local users, so
// only that flag gives a warning.
func TestBootstrapSecretFlagWarnsAboutTheProcessList(t *testing.T) {
	for flag, command := range bootstrapSecretCommands(filepath.Join(t.TempDir(), "missing.yaml")) {
		for source, input := range secretSourceArgs(t, flag, bootstrapSecretCanary) {
			for _, jsonArgs := range [][]string{nil, {"--json"}} {
				t.Run(strings.Join(append([]string{flag, source}, jsonArgs...), " "), func(t *testing.T) {
					args := append(append(append([]string(nil), command...), input.args...), jsonArgs...)
					var stdout, stderr bytes.Buffer
					code := (ServerRunner{Stdin: strings.NewReader(input.stdin), Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), args)
					if code != 1 {
						t.Fatalf("code = %d stdout = %q stderr = %q", code, stdout.String(), stderr.String())
					}
					warned := strings.Contains(stderr.String(), "warning: other local users can read the value of --"+flag+" in the process list")
					if warned != (source == "flag") {
						t.Fatalf("stderr = %q", stderr.String())
					}
					if strings.Contains(stdout.String()+stderr.String(), bootstrapSecretCanary) {
						t.Fatalf("output has the secret: stdout = %q stderr = %q", stdout.String(), stderr.String())
					}
					// The secret was accepted, so the command failed at the
					// missing config file.
					if jsonArgs == nil {
						if !strings.Contains(stderr.String(), "config file: stat failed") {
							t.Fatalf("stderr = %q", stderr.String())
						}
						return
					}
					var body map[string]string
					if err := json.Unmarshal(stdout.Bytes(), &body); err != nil || body["error"] != "bootstrap_unavailable" {
						t.Fatalf("stdout = %q err = %v", stdout.String(), err)
					}
				})
			}
		}
	}
}

func TestBootstrapSecretSourceErrors(t *testing.T) {
	dir := newCommandTempDir(t)
	write := func(name, content string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	private := write("private", bootstrapSecretCanary, 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink("private", link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CERTHUB_TEST_BOOTSTRAP_SECRET", bootstrapSecretCanary)
	t.Setenv("CERTHUB_TEST_EMPTY", "")

	for flag, command := range bootstrapSecretCommands(filepath.Join(t.TempDir(), "missing.yaml")) {
		for _, tc := range []struct {
			name string
			args []string
			want string
		}{
			{"empty stdin", []string{"--" + flag + "-stdin"}, "--" + flag + "-stdin: stdin is empty"},
			{"missing variable", []string{"--" + flag + "-env", "CERTHUB_TEST_MISSING"}, "--" + flag + "-env: environment variable is missing or empty"},
			{"empty variable", []string{"--" + flag + "-env", "CERTHUB_TEST_EMPTY"}, "--" + flag + "-env: environment variable is missing or empty"},
			{"empty variable name", []string{"--" + flag + "-env", ""}, "--" + flag + "-env: environment variable is missing or empty"},
			{"missing file", []string{"--" + flag + "-file", filepath.Join(dir, "missing")}, "--" + flag + "-file: stat failed"},
			{"empty file name", []string{"--" + flag + "-file", ""}, "--" + flag + "-file: must be a regular non-symlink file"},
			{"empty file", []string{"--" + flag + "-file", write("empty", "\n", 0o600)}, "--" + flag + "-file: file is empty"},
			{"readable file", []string{"--" + flag + "-file", write("readable", bootstrapSecretCanary, 0o644)}, "--" + flag + "-file: unsafe permissions"},
			{"symlink", []string{"--" + flag + "-file", link}, "--" + flag + "-file: must be a regular non-symlink file"},
			{"two sources", []string{"--" + flag, bootstrapSecretCanary, "--" + flag + "-stdin"}, "at most one " + flag + " source may be selected"},
			{"variable and file", []string{"--" + flag + "-env", "CERTHUB_TEST_BOOTSTRAP_SECRET", "--" + flag + "-file", private}, "at most one " + flag + " source may be selected"},
			{"stdin and prompts", []string{"--interactive", "--" + flag + "-stdin"}, "interactive bootstrap does not support --" + flag + "-stdin"},
		} {
			t.Run(flag+" "+tc.name, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				code := (ServerRunner{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}).Execute(context.Background(), append(append([]string(nil), command...), tc.args...))
				if code != 1 || !strings.Contains(stderr.String(), tc.want) {
					t.Fatalf("code = %d stderr = %q, want %q", code, stderr.String(), tc.want)
				}
				if strings.Contains(stdout.String()+stderr.String(), bootstrapSecretCanary) {
					t.Fatalf("output has the secret: stdout = %q stderr = %q", stdout.String(), stderr.String())
				}
			})
		}
	}
}

func TestBootstrapSecretSourcesWithPostgres(t *testing.T) {
	dbURL := os.Getenv("CERTHUB_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("CERTHUB_TEST_DATABASE_URL is not set")
	}
	configPath := writeCommandConfigWithDatabaseURL(t, commandTestDatabaseURL(t, dbURL))
	cfg, err := config.LoadFile(configPath, config.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	resources, err := openRuntimeResources(ctx, cfg, nil, runtimeMigrationsApply)
	if err != nil {
		t.Fatal(err)
	}
	defer resources.Close()

	run := func(t *testing.T, stdin string, args []string, idField string) string {
		t.Helper()
		var stdout bytes.Buffer
		code := (ServerRunner{Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: io.Discard}).Execute(ctx, args)
		var body map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		id, _ := body[idField].(string)
		if code != 0 || body["status"] != "ok" || id == "" {
			t.Fatalf("code = %d body = %#v", code, body)
		}
		return id
	}
	const secret = "correct horse battery staple"
	for source, input := range secretSourceArgs(t, "password", secret) {
		t.Run("password "+source, func(t *testing.T) {
			id := run(t, input.stdin, append([]string{
				"bootstrap", "create-admin", "--json", "--config", configPath, "--allow-existing-admin",
				"--email", source + "@example.com", "--display-name", "Admin " + source,
			}, input.args...), "user_id")
			user, err := users.NewRepository(resources.Storage).Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if user.PasswordHash == nil {
				t.Fatal("the admin has no password")
			}
			if match, _, err := security.VerifyPassword(secret, *user.PasswordHash); err != nil || !match {
				t.Fatalf("stored password match = %t err = %v", match, err)
			}
		})
	}
	for source, input := range secretSourceArgs(t, "token", secret) {
		t.Run("token "+source, func(t *testing.T) {
			id := run(t, input.stdin, append([]string{
				"bootstrap", "create-dns-provider", "--json", "--config", configPath,
				"--name", "cloudflare_" + source, "--type", "cloudflare", "--zone-mode", "manual",
			}, input.args...), "dns_provider_id")
			encrypted, err := dnsproviders.NewRepository(resources.Storage).GetCredentialsEncrypted(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			credentials, err := resources.KeySet.OpenDatabaseValue(encrypted, "v1:table=dns_providers:column=credentials_encrypted:row_id="+id)
			if err != nil || string(credentials) != `{"api_token":"`+secret+`"}` {
				t.Fatalf("stored credentials = %s err = %v", credentials, err)
			}
		})
	}
}
