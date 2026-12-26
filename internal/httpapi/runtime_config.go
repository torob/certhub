package httpapi

import (
	"net/url"

	"github.com/torob/certhub/internal/config"
)

// consoleReturnURL returns the URL to which an OIDC login of the web UI
// returns. auth.Service accepts this URL with the login ID that the web UI adds
// to it. The browser keeps that ID for one origin. So a listed URL on the origin
// of redirect_url, where this server also serves the web UI, has priority.
func consoleReturnURL(cfg config.OIDCConfig) string {
	redirect, err := url.Parse(cfg.RedirectURL)
	if err != nil {
		return ""
	}
	for _, allowed := range cfg.AllowedReturnURLs {
		if u, err := url.Parse(allowed); err == nil && u.Scheme == redirect.Scheme && u.Host == redirect.Host {
			return allowed
		}
	}
	if len(cfg.AllowedReturnURLs) > 0 {
		return cfg.AllowedReturnURLs[0]
	}
	return (&url.URL{Scheme: redirect.Scheme, Host: redirect.Host, Path: "/"}).String()
}
