package vaultpki

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	testRoleID   = "role-id-CANARY-1111"
	testSecretID = "secret-id-CANARY-2222"
	testToken    = "hvs.CAESIToken-CANARY-3333-abcdefghijklmnop"
)

type recordedRequest struct {
	Method string
	Path   string
	Token  string
	Body   map[string]any
}

func newVaultServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, body map[string]any)) (*httptest.Server, *[]recordedRequest) {
	t.Helper()
	var requests []recordedRequest
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.Header.Get("X-Vault-Request") != "true" {
			t.Errorf("missing X-Vault-Request header on %s", r.URL.Path)
		}
		requests = append(requests, recordedRequest{Method: r.Method, Path: r.URL.Path, Token: r.Header.Get("X-Vault-Token"), Body: body})
		handler(w, r, body)
	}))
	t.Cleanup(server.Close)
	return server, &requests
}

func TestLoginSignRevokeAndRevokeSelfUseOnlyTheAllowedPaths(t *testing.T) {
	server, requests := newVaultServer(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		switch r.URL.Path {
		case "/v1/auth/approle/login":
			if body["role_id"] != testRoleID || body["secret_id"] != testSecretID {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = fmt.Fprintf(w, `{"auth":{"client_token":%q}}`, testToken)
		case "/v1/torob-intermediates/sign/leaf-trob-ir":
			_, _ = w.Write([]byte(`{"data":{"certificate":"LEAF","issuing_ca":"INT","ca_chain":["INT"],"serial_number":"0a:0b"}}`))
		case "/v1/torob-intermediates/revoke", "/v1/auth/token/revoke-self":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	})
	client := NewClient(server.Client())
	ctx := context.Background()
	token, err := client.Login(ctx, server.URL, "", Credentials{RoleID: testRoleID, SecretID: testSecretID})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(token) != "[redacted]" || fmt.Sprintf("%#v", token) == testToken {
		t.Fatal("token formatting must be redacted")
	}
	result, err := client.Sign(ctx, SignRequest{Address: server.URL, Token: token, Mount: "torob-intermediates", Role: "leaf-trob-ir", CSRPEM: "CSR", CommonName: "api.trob.ir", AltNames: []string{"api.trob.ir", "x.trob.ir"}})
	if err != nil {
		t.Fatal(err)
	}
	if result.CertificatePEM != "LEAF" || result.IssuingCAPEM != "INT" || result.SerialNumber != "0a:0b" {
		t.Fatalf("result = %#v", result)
	}
	if err := client.Revoke(ctx, server.URL, token, "torob-intermediates", "0a:0b"); err != nil {
		t.Fatal(err)
	}
	if err := client.RevokeSelf(ctx, server.URL, token); err != nil {
		t.Fatal(err)
	}
	want := []string{"/v1/auth/approle/login", "/v1/torob-intermediates/sign/leaf-trob-ir", "/v1/torob-intermediates/revoke", "/v1/auth/token/revoke-self"}
	if len(*requests) != len(want) {
		t.Fatalf("requests = %#v", *requests)
	}
	for i, req := range *requests {
		if req.Method != http.MethodPost || req.Path != want[i] {
			t.Fatalf("request %d = %s %s, want POST %s", i, req.Method, req.Path, want[i])
		}
		if i == 0 && req.Token != "" {
			t.Fatal("login must not send a token")
		}
		if i > 0 && req.Token != testToken {
			t.Fatalf("request %d did not send the login token", i)
		}
	}
	sign := (*requests)[1].Body
	if sign["csr"] != "CSR" || sign["common_name"] != "api.trob.ir" || sign["alt_names"] != "api.trob.ir,x.trob.ir" || sign["format"] != "pem" {
		t.Fatalf("sign body = %#v", sign)
	}
	if (*requests)[2].Body["serial_number"] != "0a:0b" {
		t.Fatalf("revoke body = %#v", (*requests)[2].Body)
	}
}

func TestErrorsAreClassifiedAndCarryNoSecrets(t *testing.T) {
	status := http.StatusForbidden
	server, _ := newVaultServer(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"errors":["permission denied for secret_id=%s token %s\nX-Vault-Token: %s"]}`, testSecretID, testToken, testToken)
	})
	client := NewClient(server.Client())
	for _, tt := range []struct {
		status    int
		retryable bool
		rejected  bool
	}{
		{http.StatusForbidden, false, true},
		{http.StatusBadRequest, false, true},
		{http.StatusTooManyRequests, true, false},
		{http.StatusServiceUnavailable, true, false},
	} {
		status = tt.status
		_, err := client.Login(context.Background(), server.URL, "approle", Credentials{RoleID: testRoleID, SecretID: testSecretID})
		if err == nil {
			t.Fatalf("status %d: expected an error", tt.status)
		}
		if IsRetryable(err) != tt.retryable || IsRejected(err) != tt.rejected {
			t.Fatalf("status %d: retryable=%v rejected=%v", tt.status, IsRetryable(err), IsRejected(err))
		}
		for _, canary := range []string{testRoleID, testSecretID, testToken, "\n"} {
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("status %d: error leaks %q: %s", tt.status, canary, err)
			}
		}
	}
}

func TestTransportErrorIsRetryable(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	client := NewClient(server.Client())
	address := server.URL
	server.Close()
	_, err := client.Login(context.Background(), address, "approle", Credentials{RoleID: testRoleID, SecretID: testSecretID})
	if err == nil || !IsRetryable(err) || IsRejected(err) {
		t.Fatalf("err = %v", err)
	}
}

func TestClientNeverFollowsARedirect(t *testing.T) {
	var followed atomic.Int32
	// The target answers every request like a Vault that accepts it.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed.Add(1)
		_, _ = fmt.Fprintf(w, `{"auth":{"client_token":%q},"data":{"certificate":"LEAF","issuing_ca":"INT"}}`, testToken)
	}))
	defer target.Close()
	ctx := context.Background()
	token := Token{value: testToken}
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, location := range []string{target.URL + "/v1/redirected", "/followed"} {
			server, requests := newVaultServer(t, func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
				w.Header().Set("Location", location)
				w.WriteHeader(status)
			})
			client := NewClient(server.Client())
			calls := map[string]func() error{
				OpLogin: func() error {
					_, err := client.Login(ctx, server.URL, "approle", Credentials{RoleID: testRoleID, SecretID: testSecretID})
					return err
				},
				OpSign: func() error {
					_, err := client.Sign(ctx, SignRequest{Address: server.URL, Token: token, Mount: "pki", Role: "leaf", CSRPEM: "CSR", CommonName: "a.example"})
					return err
				},
				OpRevoke:     func() error { return client.Revoke(ctx, server.URL, token, "pki", "0a:0b") },
				OpRevokeSelf: func() error { return client.RevokeSelf(ctx, server.URL, token) },
			}
			for op, call := range calls {
				*requests = nil
				err := call()
				if err == nil || !IsRetryable(err) || IsRejected(err) || !strings.Contains(err.Error(), fmt.Sprintf("status %d", status)) {
					t.Fatalf("%s with status %d to %s: err = %v", op, status, location, err)
				}
				if strings.Contains(err.Error(), "/v1/redirected") {
					t.Fatalf("%s: error has the redirect target: %v", op, err)
				}
				if len(*requests) != 1 {
					t.Fatalf("%s with status %d to %s: requests = %#v", op, status, location, *requests)
				}
			}
		}
	}
	if got := followed.Load(); got != 0 {
		t.Fatalf("requests to the redirect target = %d; want 0", got)
	}
}

func TestClientRefusesInvalidInputWithoutARequest(t *testing.T) {
	server, requests := newVaultServer(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {})
	client := NewClient(server.Client())
	ctx := context.Background()
	if _, err := client.Login(ctx, "http://vault.example", "approle", Credentials{RoleID: "a", SecretID: "b"}); err == nil {
		t.Fatal("plain HTTP address must be refused")
	}
	if _, err := client.Login(ctx, server.URL, "../sys", Credentials{RoleID: "a", SecretID: "b"}); err == nil {
		t.Fatal("auth mount with a path must be refused")
	}
	if _, err := client.Sign(ctx, SignRequest{Address: server.URL, Mount: "pki/../sys", Role: "r"}); err == nil {
		t.Fatal("mount with a path must be refused")
	}
	if _, err := client.Sign(ctx, SignRequest{Address: server.URL, Mount: "pki", Role: "a/b"}); err == nil {
		t.Fatal("role with a path must be refused")
	}
	if len(*requests) != 0 {
		t.Fatalf("invalid input sent requests: %#v", *requests)
	}
}

func TestValidPathSegment(t *testing.T) {
	for _, valid := range []string{"approle", "torob-intermediates", "leaf-trob-ir", "a", "_x", "a.b_c-d"} {
		if !ValidPathSegment(valid) {
			t.Fatalf("%q must be valid", valid)
		}
	}
	for _, invalid := range []string{"", "-a", "a-", ".a", "a/b", "..", "a b", strings.Repeat("a", 129)} {
		if ValidPathSegment(invalid) {
			t.Fatalf("%q must be invalid", invalid)
		}
	}
}

func TestFormatSerial(t *testing.T) {
	for _, tt := range []struct {
		in   *big.Int
		want string
	}{
		{big.NewInt(0), "00"},
		{big.NewInt(10), "0a"},
		{big.NewInt(0x1767), "17:67"},
		{new(big.Int).SetBytes([]byte{0x01, 0x00, 0xff}), "01:00:ff"},
	} {
		if got := FormatSerial(tt.in); got != tt.want {
			t.Fatalf("FormatSerial(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestCredentialsFormattingIsRedacted(t *testing.T) {
	creds := Credentials{RoleID: testRoleID, SecretID: testSecretID}
	for _, text := range []string{fmt.Sprint(creds), fmt.Sprintf("%v", creds), fmt.Sprintf("%#v", creds), fmt.Sprintf("%+v", creds)} {
		if strings.Contains(text, testRoleID) || strings.Contains(text, testSecretID) {
			t.Fatalf("credentials formatting leaks: %s", text)
		}
	}
}
