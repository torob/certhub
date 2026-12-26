package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/torob/certhub/internal/auth"
	security "github.com/torob/certhub/internal/crypto"
)

type oidcStartFakeRepo struct {
	identityFakeAuthRepo
	returnURL *string
}

func (f *oidcStartFakeRepo) CreateOIDCState(_ context.Context, params auth.CreateOIDCStateParams) (auth.OIDCLoginState, error) {
	f.returnURL = params.FrontendReturnURL
	return auth.OIDCLoginState{ID: params.ID, FrontendReturnURL: params.FrontendReturnURL}, nil
}

// The web UI adds its login ID to the return URL of the runtime config and
// starts the login with it (web/src/oidc-login.ts). The server must accept this
// URL in every configuration.
func TestRuntimeConfigReturnURLStartsAnOIDCLogin(t *testing.T) {
	var provider *httptest.Server
	provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 provider.URL,
			"authorization_endpoint": provider.URL + "/authorize",
			"token_endpoint":         provider.URL + "/token",
			"jwks_uri":               provider.URL + "/keys",
		})
	}))
	defer provider.Close()
	keys, err := security.NewKeySet(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		allowed string
		want    string
	}{
		{"no list", `[]`, "https://certhub.example.com/"},
		{"one listed URL", `["https://certhub.example.com/auth/callback"]`, "https://certhub.example.com/auth/callback"},
		{"the web UI is not the first listed URL", `["https://app.example.com/callback", "https://certhub.example.com/app?view=all"]`, "https://certhub.example.com/app?view=all"},
		{"no listed URL on the origin of the server", `["https://app.example.com/callback", "https://other.example.com/"]`, "https://app.example.com/callback"},
		{"characters with a meaning in JavaScript", `["https://certhub.example.com/?q=\"+'</script>\\"]`, `https://certhub.example.com/?q="+'</script>\`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t, `
auth:
  oidc:
    enabled: true
    issuer_url: "https://idp.example.com"
    client_id: "certhub-web"
    redirect_url: "https://certhub.example.com/v1/auth/oidc/callback"
    allowed_return_urls: `+tc.allowed+"\n")
			authConfig := cfg.Auth
			authConfig.OIDC.IssuerURL = provider.URL
			repo := &oidcStartFakeRepo{}
			handler := New(cfg, WithIdentityServices(auth.NewService(auth.ServiceConfig{
				AuthRepository:  repo,
				UserRepository:  &identityFakeUserRepo{},
				AuditRepository: identityFakeAudit{},
				KeySet:          keys,
				Config:          authConfig,
				HTTPClient:      provider.Client(),
			}), nil)).Handler()

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/certhub-runtime-config.js", nil))
			match := regexp.MustCompile(`^window\.__CERTHUB_CONFIG__=\{auth:\{oidcEnabled:true,oidcReturnURL:(".*")\}\};\n$`).FindStringSubmatch(rec.Body.String())
			if match == nil {
				t.Fatalf("runtime config = %s", rec.Body.String())
			}
			if strings.ContainsAny(match[1], "<>") {
				t.Fatalf("the literal is not safe: %s", match[1])
			}
			var returnURL string
			if err := json.Unmarshal([]byte(match[1]), &returnURL); err != nil {
				t.Fatal(err)
			}
			if returnURL != tc.want {
				t.Fatalf("return URL = %q; want %q", returnURL, tc.want)
			}

			separator := "?"
			if strings.Contains(returnURL, "?") {
				separator = "&"
			}
			returnURL += separator + "login_id=0123456789abcdef0123456789abcdef"
			rec = httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/login?return_url="+url.QueryEscape(returnURL), nil))
			if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), provider.URL+"/authorize?") {
				t.Fatalf("login start = %d %s", rec.Code, rec.Body.String())
			}
			if repo.returnURL == nil || *repo.returnURL != returnURL {
				t.Fatalf("stored return URL = %v; want %q", repo.returnURL, returnURL)
			}
		})
	}
}

func TestRuntimeConfigHasNoReturnURLWithoutOIDC(t *testing.T) {
	rec := httptest.NewRecorder()
	New(testConfig(t, "")).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/certhub-runtime-config.js", nil))
	if got := rec.Body.String(); got != "window.__CERTHUB_CONFIG__={auth:{oidcEnabled:false}};\n" {
		t.Fatalf("runtime config = %s", got)
	}
}
