package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/torob/certhub/pkg/certhubclient"
	"github.com/torob/certhub/pkg/material"
)

func TestRunOnceCreatesThenPollsAndWritesMaterial(t *testing.T) {
	outDir := t.TempDir()
	if err := os.Chmod(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var paths []string
	var sawApplicationID bool
	var sleeps []time.Duration
	originalSleep := sleepContext
	sleepContext = func(_ context.Context, d time.Duration) bool {
		sleeps = append(sleeps, d)
		return true
	}
	t.Cleanup(func() { sleepContext = originalSleep })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if _, ok := body["application_id"]; ok {
			sawApplicationID = true
		}
		w.Header().Set("X-Request-ID", "req-test")
		switch r.URL.Path {
		case "/v1/sync/certificates/tls-material":
			if len(paths) == 1 {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"code":"certificate_not_found","message":"missing","retryable":false,"details":{}}}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(materialJSON()))
		case "/v1/sync/certificates":
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"certificate":{"id":"cert-1","application_id":"app-1","normalized_sans":["api.example.com"],"key_type":"ecdsa-p256","issuer_id":"issuer-1","status":"pending","created_at":"2026-06-24T00:00:00Z","updated_at":"2026-06-24T00:00:00Z"}}`))
		default:
			t.Fatalf("unexpected path %q", r.URL.Path)
		}
	}))
	defer server.Close()

	cfg := Config{URL: server.URL, Token: testAppToken, AllowPlainHTTPForLocalDev: true, Sync: SyncConfig{PerCertificateTimeout: 5 * time.Second, PollInterval: time.Millisecond}}
	plan := []PlanItem{{Criteria: testCriteria(), OutDir: outDir, Wait: true, Timeout: 5 * time.Second, PollInterval: time.Millisecond}}
	runner, err := NewSyncRunner(cfg, plan)
	if err != nil {
		t.Fatal(err)
	}
	summary := runner.RunOnce(t.Context())
	if summary.ExitCode() != 0 || summary.Failed != 0 || !summary.Changed {
		t.Fatalf("summary = %#v", summary)
	}
	if sawApplicationID {
		t.Fatalf("request body included application_id")
	}
	if len(paths) != 3 || paths[0] != "/v1/sync/certificates/tls-material" || paths[1] != "/v1/sync/certificates" || paths[2] != "/v1/sync/certificates/tls-material" {
		t.Fatalf("paths = %#v", paths)
	}
	if len(sleeps) != 1 || sleeps[0] != 2*time.Second {
		t.Fatalf("sleeps = %#v; want 2s Retry-After", sleeps)
	}
	keyInfo, err := os.Stat(filepath.Join(outDir, "current", "privkey.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("privkey mode = %o; want 0600", keyInfo.Mode().Perm())
	}
	metadata, err := ReadMetadata(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.MaterialETag == "" || metadata.CertificateID != "cert-1" {
		t.Fatalf("metadata = %#v", metadata)
	}
}

func TestRunOnceNoContentLeavesCurrentUnchanged(t *testing.T) {
	outDir := t.TempDir()
	if err := os.Chmod(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := PublishMaterial(t.Context(), outDir, testMaterial("OLD"), time.Unix(1, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	before, err := os.Readlink(filepath.Join(outDir, "current"))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("If-None-Match"); got == "" {
			t.Fatalf("missing If-None-Match")
		}
		w.Header().Set("X-Request-ID", "req-204")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	cfg := Config{URL: server.URL, Token: testAppToken, AllowPlainHTTPForLocalDev: true, Sync: SyncConfig{PerCertificateTimeout: time.Second, PollInterval: time.Millisecond}}
	runner, err := NewSyncRunner(cfg, []PlanItem{{Criteria: testCriteria(), OutDir: outDir, Timeout: time.Second, PollInterval: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	summary := runner.RunOnce(t.Context())
	if summary.ExitCode() != 0 || summary.Changed {
		t.Fatalf("summary = %#v", summary)
	}
	after, err := os.Readlink(filepath.Join(outDir, "current"))
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("current changed on 204: before=%q after=%q", before, after)
	}
}

func TestRunOnceUsesConfiguredRequestRetryPolicy(t *testing.T) {
	tests := []struct {
		name         string
		maxAttempts  int
		failures     int
		wantCalls    int
		wantExitCode int
	}{
		{name: "eventual success", maxAttempts: 3, failures: 2, wantCalls: 3, wantExitCode: ExitSuccess},
		{name: "single attempt disables retry", maxAttempts: 1, failures: 2, wantCalls: 1, wantExitCode: ExitTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outDir := t.TempDir()
			if err := os.Chmod(outDir, 0o700); err != nil {
				t.Fatal(err)
			}
			calls := 0
			var requestID string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if calls == 1 {
					requestID = r.Header.Get("X-Request-ID")
				} else if r.Header.Get("X-Request-ID") != requestID {
					t.Fatalf("request ID changed across attempts: first=%q current=%q", requestID, r.Header.Get("X-Request-ID"))
				}
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if calls <= tt.failures {
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"error":{"code":"service_unavailable","message":"temporary","retryable":true,"details":{}}}`))
					return
				}
				_, _ = w.Write([]byte(materialJSON()))
			}))
			defer server.Close()

			cfg := Config{URL: server.URL, Token: testAppToken, AllowPlainHTTPForLocalDev: true, Sync: SyncConfig{
				PerCertificateTimeout: time.Second,
				RequestTimeout:        time.Second,
				RetryMaxAttempts:      tt.maxAttempts,
				RetryInitialBackoff:   time.Nanosecond,
				RetryMaxBackoff:       time.Nanosecond,
			}}
			runner, err := NewSyncRunner(cfg, []PlanItem{{Criteria: testCriteria(), OutDir: outDir, Timeout: time.Second}})
			if err != nil {
				t.Fatal(err)
			}
			summary := runner.RunOnce(t.Context())
			if calls != tt.wantCalls || summary.ExitCode() != tt.wantExitCode {
				t.Fatalf("calls=%d exit=%d summary=%#v; want calls=%d exit=%d", calls, summary.ExitCode(), summary, tt.wantCalls, tt.wantExitCode)
			}
			if tt.wantExitCode == ExitSuccess {
				entries, err := os.ReadDir(filepath.Join(outDir, "releases"))
				if err != nil {
					t.Fatal(err)
				}
				if len(entries) != 1 {
					t.Fatalf("release count = %d; want 1", len(entries))
				}
			}
		})
	}
}

func TestPublishMaterialRejectsUnsafeSymlink(t *testing.T) {
	outDir := t.TempDir()
	if err := os.Chmod(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(outDir, "releases")); err != nil {
		t.Fatal(err)
	}
	if err := PublishMaterial(t.Context(), outDir, testMaterial("BAD"), time.Now()); err == nil {
		t.Fatalf("PublishMaterial accepted symlink releases dir")
	}
}

func TestPublishMaterialRejectsSymlinkLock(t *testing.T) {
	outDir := t.TempDir()
	if err := os.Chmod(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "lock"), filepath.Join(outDir, ".certhub.lock")); err != nil {
		t.Fatal(err)
	}
	if err := PublishMaterial(t.Context(), outDir, testMaterial("BAD"), time.Now()); err == nil {
		t.Fatalf("PublishMaterial accepted symlink lock file")
	}
}

func TestPublishMaterialRejectsEscapingCurrentSymlink(t *testing.T) {
	outDir := t.TempDir()
	if err := os.Chmod(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside", filepath.Join(outDir, "current")); err != nil {
		t.Fatal(err)
	}
	if err := PublishMaterial(t.Context(), outDir, testMaterial("BAD"), time.Now()); err == nil {
		t.Fatalf("PublishMaterial accepted escaping current symlink")
	}
}

// Another user who owns a directory above out_dir can replace out_dir at any
// time. The CLI must then not write, change or remove a file that this user
// chooses.
func TestPublishMaterialIgnoresReplacedOutDir(t *testing.T) {
	for _, tt := range []struct {
		name string
		// releaseExists makes the update fail, so that the CLI cleans up.
		releaseExists bool
	}{
		{"update", false},
		{"failed update", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for range 10 {
				if publishToReplacedOutDir(t, tt.releaseExists) {
					return
				}
			}
			t.Fatal("out_dir was never replaced during an update")
		})
	}
}

// publishToReplacedOutDir reports whether out_dir was replaced in time.
func publishToReplacedOutDir(t *testing.T, releaseExists bool) bool {
	t.Helper()
	dir := t.TempDir()
	outDir, moved, fake, outside := filepath.Join(dir, "tls"), filepath.Join(dir, "moved"), filepath.Join(dir, "fake"), filepath.Join(dir, "outside")
	// The large file leaves enough time to replace out_dir while it is written.
	mat, now := testMaterial(strings.Repeat("A", 32<<20)), time.Unix(1, 0)
	staging, release := filepath.Join(".certhub-staging", releaseName(mat, now)), filepath.Join("releases", releaseName(mat, now))
	makeDir(t, outDir, 0o750)
	makeDir(t, filepath.Join(fake, "releases"), 0o750)
	if releaseExists {
		makeDir(t, filepath.Join(outDir, release, "old"), 0o750)
		makeDir(t, filepath.Join(fake, release, "old"), 0o750)
	}
	makeDir(t, filepath.Join(fake, staging), 0o750)
	makeLink(t, outside, filepath.Join(fake, staging, "cert.pem"))
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := listTree(t, fake)

	published, replaced := make(chan struct{}), make(chan bool, 1)
	go func() {
		for {
			if _, err := os.Lstat(filepath.Join(outDir, staging, "cert.pem")); err == nil {
				replaced <- os.Rename(outDir, moved) == nil && os.Rename(fake, outDir) == nil
				return
			}
			select {
			case <-published:
				replaced <- false
				return
			default:
			}
		}
	}()
	err := PublishMaterial(t.Context(), outDir, mat, now)
	close(published)
	if !<-replaced {
		return false
	}

	if got := fileMode(t, outside); got != 0o600 {
		t.Fatalf("mode of the file behind the link = %o; want 600", got)
	}
	if err := os.Rename(outDir, fake); err != nil {
		t.Fatal(err)
	}
	if got := listTree(t, fake); !slices.Equal(got, want) {
		t.Fatalf("directory that replaced out_dir has %q; want %q", got, want)
	}
	if (err != nil) != releaseExists {
		t.Fatalf("PublishMaterial error = %v; want error %v", err, releaseExists)
	}
	if _, err := os.Lstat(filepath.Join(moved, staging)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging directory remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(moved, "current", "privkey.pem")); (err != nil) != releaseExists {
		t.Fatalf("private key in the directory that was opened: %v", err)
	}
	return true
}

func TestPublishMaterialModesDoNotDependOnUmask(t *testing.T) {
	for _, umask := range []int{0, 0o077} {
		outDir := filepath.Join(t.TempDir(), "tls")
		previous := syscall.Umask(umask)
		err := PublishMaterial(t.Context(), outDir, testMaterial("CERT"), time.Unix(1, 0))
		syscall.Umask(previous)
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]os.FileMode{
			"cert.pem": 0o644, "chain.pem": 0o644, "fullchain.pem": 0o644, "privkey.pem": 0o600, ".certhub-material.json": 0o644,
		} {
			if got := fileMode(t, filepath.Join(outDir, "current", name)); got != want {
				t.Fatalf("umask %o: %s mode = %o; want %o", umask, name, got, want)
			}
		}
		for _, name := range []string{".", "releases", ".certhub-staging", "current"} {
			if got, want := fileMode(t, filepath.Join(outDir, name)), 0o750&^os.FileMode(umask); got != want {
				t.Fatalf("umask %o: %s mode = %o; want %o", umask, name, got, want)
			}
		}
	}
}

// The first item cannot finish in time, or has a trap in out_dir. The second
// item must be synced anyway.
func TestRunOnceItemCannotStopTheNextItem(t *testing.T) {
	const slowDomain = "slow.example.com"
	tests := []struct {
		name string
		// prepare changes the out_dir of the first item, which has a release.
		prepare func(t *testing.T, outDir string)
		// respond answers the requests of the first item.
		respond     http.HandlerFunc
		timeout     time.Duration
		wantExit    int
		wantMessage string
	}{
		{
			name: "named pipe as metadata",
			prepare: func(t *testing.T, outDir string) {
				path := filepath.Join(outDir, "current", ".certhub-material.json")
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := syscall.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			timeout:  10 * time.Second,
			wantExit: ExitSuccess,
		},
		{
			name: "lock is held",
			prepare: func(t *testing.T, outDir string) {
				f, err := os.Open(filepath.Join(outDir, ".certhub.lock"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { f.Close() })
				if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
					t.Fatal(err)
				}
			},
			timeout:     time.Second,
			wantExit:    ExitFilesystem,
			wantMessage: "another process holds",
		},
		{
			name: "long Retry-After",
			respond: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "3600")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":{"code":"service_unavailable","message":"temporary","retryable":true,"details":{}}}`))
			},
			timeout:  300 * time.Millisecond,
			wantExit: ExitTimeout,
		},
		{
			name:        "no answer",
			respond:     func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
			timeout:     300 * time.Millisecond,
			wantExit:    ExitTimeout,
			wantMessage: "per_certificate_timeout exceeded",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			slowDir, nextDir := filepath.Join(t.TempDir(), "slow"), filepath.Join(t.TempDir(), "next")
			if err := PublishMaterial(t.Context(), slowDir, testMaterial("OLD"), time.Unix(1, 0)); err != nil {
				t.Fatal(err)
			}
			if tt.prepare != nil {
				tt.prepare(t, slowDir)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Domains []string `json:"domains"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if tt.respond != nil && slices.Contains(body.Domains, slowDomain) {
					tt.respond(w, r)
					return
				}
				_, _ = w.Write([]byte(materialJSON()))
			}))
			defer server.Close()
			cfg := Config{URL: server.URL, Token: testAppToken, AllowPlainHTTPForLocalDev: true, Sync: SyncConfig{
				RequestTimeout: time.Minute, RetryMaxAttempts: 5, RetryInitialBackoff: time.Second, RetryMaxBackoff: time.Second,
			}}
			runner, err := NewSyncRunner(cfg, []PlanItem{
				{Criteria: certhubclient.CertificateCriteria{Domains: []string{slowDomain}}, OutDir: slowDir, Timeout: tt.timeout, PollInterval: time.Millisecond},
				{Criteria: testCriteria(), OutDir: nextDir, Timeout: 10 * time.Second, PollInterval: time.Millisecond},
			})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan Summary, 1)
			go func() { done <- runner.RunOnce(t.Context()) }()
			select {
			case summary := <-done:
				if got := summary.Results[0]; got.ExitCode != tt.wantExit || !strings.Contains(got.ErrorMessage, tt.wantMessage) {
					t.Fatalf("first item = %#v; want exit code %d and message %q", got, tt.wantExit, tt.wantMessage)
				}
				if got := summary.Results[1]; got.ExitCode != ExitSuccess || !got.Changed {
					t.Fatalf("second item = %#v; want success", got)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the first item stops the sync")
			}
		})
	}
}

func TestRunOnceChecksOutDirBeforeRequests(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "tls")
	if err := PublishMaterial(t.Context(), outDir, testMaterial("OLD"), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	makeDir(t, outDir, 0o770)
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the CLI sent a request for an unsafe out_dir")
	}))
	defer server.Close()
	cfg := Config{URL: server.URL, Token: testAppToken, AllowPlainHTTPForLocalDev: true}
	runner, err := NewSyncRunner(cfg, []PlanItem{{Criteria: testCriteria(), OutDir: outDir, Timeout: 10 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	summary := runner.RunOnce(t.Context())
	if got := summary.Results[0]; got.ExitCode != ExitFilesystem || got.ErrorCode != "local_filesystem_write_failed" {
		t.Fatalf("result = %#v; want a filesystem failure", got)
	}
}

func TestRunOnceReplacesUnusableMetadata(t *testing.T) {
	tests := map[string]func(path string) error{
		"link": func(path string) error {
			target := filepath.Join(filepath.Dir(path), "metadata.json")
			return errors.Join(os.Rename(path, target), os.Symlink("metadata.json", path))
		},
		"larger than the limit": func(path string) error {
			data, err := os.ReadFile(path)
			return errors.Join(err, os.WriteFile(path, append([]byte(strings.Repeat(" ", maxMetadataSize)), data...), 0o644))
		},
		"not JSON": func(path string) error { return os.WriteFile(path, []byte("{"), 0o644) },
	}
	for name, damage := range tests {
		t.Run(name, func(t *testing.T) {
			outDir := filepath.Join(t.TempDir(), "tls")
			if err := PublishMaterial(t.Context(), outDir, testMaterial("OLD"), time.Unix(1, 0)); err != nil {
				t.Fatal(err)
			}
			if err := damage(filepath.Join(outDir, "current", ".certhub-material.json")); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("If-None-Match"); got != "" {
					t.Errorf("If-None-Match = %q; want none", got)
				}
				_, _ = w.Write([]byte(materialJSON()))
			}))
			defer server.Close()
			cfg := Config{URL: server.URL, Token: testAppToken, AllowPlainHTTPForLocalDev: true}
			runner, err := NewSyncRunner(cfg, []PlanItem{{Criteria: testCriteria(), OutDir: outDir, Timeout: 10 * time.Second}})
			if err != nil {
				t.Fatal(err)
			}
			if summary := runner.RunOnce(t.Context()); summary.ExitCode() != ExitSuccess || !summary.Changed {
				t.Fatalf("summary = %#v", summary)
			}
			if metadata, err := ReadMetadata(outDir); err != nil || metadata.MaterialETag == "" {
				t.Fatalf("metadata = %#v, %v", metadata, err)
			}
		})
	}
}

// The backend asks for a longer wait than the item has left. The CLI still
// polls once more, and early enough to get the answer.
func TestRunOnceLastPollHasTimeLeft(t *testing.T) {
	var sleeps []time.Duration
	originalSleep := sleepContext
	sleepContext = func(_ context.Context, d time.Duration) bool {
		sleeps = append(sleeps, d)
		return true
	}
	t.Cleanup(func() { sleepContext = originalSleep })
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls++; calls == 1 {
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":{"code":"certificate_not_ready","message":"pending","retryable":true,"details":{}}}`))
			return
		}
		_, _ = w.Write([]byte(materialJSON()))
	}))
	defer server.Close()
	cfg := Config{URL: server.URL, Token: testAppToken, AllowPlainHTTPForLocalDev: true}
	runner, err := NewSyncRunner(cfg, []PlanItem{{
		Criteria: testCriteria(), OutDir: filepath.Join(t.TempDir(), "tls"), Wait: true, Timeout: 10 * time.Minute, PollInterval: time.Second,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if summary := runner.RunOnce(t.Context()); summary.ExitCode() != ExitSuccess || calls != 2 {
		t.Fatalf("calls = %d, summary = %#v", calls, summary)
	}
	if len(sleeps) != 1 || sleeps[0] < 8*time.Minute || sleeps[0] > 9*time.Minute {
		t.Fatalf("sleeps = %v; want one of nearly 9m", sleeps)
	}
}

func testCriteria() certhubclient.CertificateCriteria {
	return certhubclient.CertificateCriteria{Domains: []string{"api.example.com"}, KeyType: "ecdsa-p256"}
}

func testMaterial(cert string) material.TLSMaterial {
	now := time.Date(2026, 6, 24, 0, 0, 0, 0, time.UTC)
	return material.TLSMaterial{
		CertificateID:        "cert-1",
		ApplicationID:        "app-1",
		Domains:              []string{"api.example.com"},
		KeyType:              "ecdsa-p256",
		IssuerID:             "issuer-1",
		IssuerName:           "letsencrypt",
		Version:              3,
		CertPEM:              cert,
		ChainPEM:             "CHAIN",
		FullchainPEM:         "FULLCHAIN",
		PrivateKeyPEM:        "PRIVATE",
		NotBefore:            now,
		NotAfter:             now.Add(90 * 24 * time.Hour),
		SerialNumber:         "03aabb",
		FingerprintSHA256:    "abc123",
		KeyFingerprintSHA256: "def456",
		MaterialETag:         `"cth-mat-v1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`,
	}
}

func materialJSON() string {
	return `{
		"certificate_id":"cert-1",
		"application_id":"app-1",
		"domains":["api.example.com"],
		"key_type":"ecdsa-p256",
		"issuer_id":"issuer-1",
		"issuer_name":"letsencrypt",
		"version":3,
		"cert_pem":"CERT",
		"chain_pem":"CHAIN",
		"fullchain_pem":"FULLCHAIN",
		"private_key_pem":"PRIVATE",
		"not_before":"2026-06-24T00:00:00Z",
		"not_after":"2026-09-22T00:00:00Z",
		"serial_number":"03aabb",
		"fingerprint_sha256":"abc123",
		"key_fingerprint_sha256":"def456",
		"material_etag":"\"cth-mat-v1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\""
	}`
}
