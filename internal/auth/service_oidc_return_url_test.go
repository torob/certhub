package auth

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/torob/certhub/internal/config"
	security "github.com/torob/certhub/internal/crypto"
)

const testLoginID = "0123456789abcdef0123456789abcdef"

func newReturnURLTestService(t *testing.T, repo *oidcFakeRepo, allowed ...string) *Service {
	t.Helper()
	keys, err := security.NewKeySet(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	provider := oidcDiscoveryServer(t, func(base string) map[string]string {
		return map[string]string{
			"issuer":                 base,
			"authorization_endpoint": base + "/oauth/v2/authorize",
			"token_endpoint":         base + "/oauth/v2/token",
			"jwks_uri":               base + "/oauth/v2/keys",
		}
	})
	return NewService(ServiceConfig{
		AuthRepository:  repo,
		UserRepository:  repo,
		AuditRepository: repo,
		KeySet:          keys,
		Config: config.AuthConfig{
			UserAccessTokenTTLSeconds: 300,
			UserSessionTTLSeconds:     3600,
			OIDC: config.OIDCConfig{
				Enabled:           true,
				IssuerURL:         provider.URL,
				ClientID:          "certhub-web",
				RedirectURL:       "https://certhub.example.com/v1/auth/oidc/callback",
				AllowedReturnURLs: allowed,
			},
		},
		HTTPClient: provider.Client(),
	})
}

func TestStartOIDCLoginKeepsTheLoginIDOfAListedReturnURL(t *testing.T) {
	for _, tt := range []struct {
		name      string
		allowed   string
		returnURL string
	}{
		{"listed URL", "https://certhub.example.com/auth/callback", "https://certhub.example.com/auth/callback?login_id=" + testLoginID},
		{"listed URL without a path", "https://certhub.example.com", "https://certhub.example.com?login_id=" + testLoginID},
		{"listed URL with a query", "https://certhub.example.com/app?view=all", "https://certhub.example.com/app?view=all&login_id=" + testLoginID},
		{"longest ID and all characters", "https://certhub.example.com/", "https://certhub.example.com/?login_id=" + "Az09-_" + strings.Repeat("x", 58)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			repo := &oidcFakeRepo{}
			service := newReturnURLTestService(t, repo, "https://app.example.com/callback", tt.allowed)
			if _, err := service.StartOIDCLogin(context.Background(), tt.returnURL, AuditContext{}); err != nil {
				t.Fatal(err)
			}
			stored := repo.createdState.FrontendReturnURL
			if stored == nil || *stored != tt.returnURL {
				t.Fatalf("stored return URL = %v; want %q", stored, tt.returnURL)
			}
			// The callback sends the browser to this URL with the handoff ID.
			address, err := appendHandoffID(service.callbackReturnURL(stored), "cth_oidc_handoff_test")
			if err != nil {
				t.Fatal(err)
			}
			got, err := url.Parse(address)
			if err != nil {
				t.Fatal(err)
			}
			want, err := url.Parse(tt.returnURL)
			if err != nil {
				t.Fatal(err)
			}
			if got.Host != want.Host || got.Path != want.Path ||
				got.Query().Get("login_id") != want.Query().Get("login_id") || got.Query().Get("handoff_id") != "cth_oidc_handoff_test" {
				t.Fatalf("callback address = %q", address)
			}
		})
	}
}

func TestStartOIDCLoginRejectsOtherChangesOfAListedReturnURL(t *testing.T) {
	const listed = "https://certhub.example.com/auth/callback"
	const listedWithQuery = "https://certhub.example.com/app?view=all"
	repo := &oidcFakeRepo{}
	service := newReturnURLTestService(t, repo, listed, listedWithQuery)
	for name, returnURL := range map[string]string{
		"another parameter":           listed + "?next=" + testLoginID,
		"name with another case":      listed + "?Login_id=" + testLoginID,
		"parameter before the ID":     listed + "?next=1&login_id=" + testLoginID,
		"parameter after the ID":      listed + "?login_id=" + testLoginID + "&next=1",
		"two IDs":                     listed + "?login_id=" + testLoginID + "&login_id=" + testLoginID,
		"empty ID":                    listed + "?login_id=",
		"ID that is too long":         listed + "?login_id=" + strings.Repeat("x", 65),
		"percent encoding":            listed + "?login_id=%61bc",
		"space":                       listed + "?login_id=a b",
		"plus sign":                   listed + "?login_id=a+b",
		"line break":                  listed + "?login_id=abc\n",
		"non-ASCII letter":            listed + "?login_id=é",
		"slash":                       listed + "?login_id=//evil.example.com",
		"fragment":                    listed + "?login_id=" + testLoginID + "#top",
		"wrong separator":             listed + "&login_id=" + testLoginID,
		"second question mark":        listedWithQuery + "?login_id=" + testLoginID,
		"changed query":               "https://certhub.example.com/app?view=one&login_id=" + testLoginID,
		"missing query":               "https://certhub.example.com/app?login_id=" + testLoginID,
		"longer path":                 listed + "/more?login_id=" + testLoginID,
		"URL that is not listed":      "https://certhub.example.com/?login_id=" + testLoginID,
		"host that is not listed":     "https://evil.example.com/auth/callback?login_id=" + testLoginID,
		"host that starts the same":   "https://certhub.example.com.evil.example/auth/callback?login_id=" + testLoginID,
		"user name before the host":   "https://user@certhub.example.com/auth/callback?login_id=" + testLoginID,
		"plain HTTP":                  "http://certhub.example.com/auth/callback?login_id=" + testLoginID,
		"listed URL as the parameter": "https://evil.example.com/?next=" + listed + "?login_id=" + testLoginID,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := service.StartOIDCLogin(context.Background(), returnURL, AuditContext{}); !errors.Is(err, ErrForbidden) {
				t.Fatalf("return URL %q: err = %v", returnURL, err)
			}
		})
	}
	if repo.createdState.FrontendReturnURL != nil {
		t.Fatalf("a rejected return URL was stored: %q", *repo.createdState.FrontendReturnURL)
	}
}
