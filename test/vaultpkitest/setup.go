// Package vaultpkitest sets up the Torob app private PKI layout in a Vault
// dev server for tests: a root mount, an intermediate mount with one
// name-constrained intermediate, a leaf role, and an AppRole that can only
// sign on that role and revoke. It follows the design in
// app-private-pki-design.md (sections 4 and 5). Only tests use it.
package vaultpkitest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Layout describes the PKI to create.
type Layout struct {
	RootMount         string
	IntermediateMount string
	RootIssuer        string
	IntermediateName  string
	Role              string
	AppRole           string
	// Domain is the permitted_dns_domains value of the intermediate.
	Domain string
	// Names are the role allowed_domains (exact names or "*.<name>").
	Names []string
}

// DefaultLayout returns the design layout for one domain.
func DefaultLayout(domain string, names []string) Layout {
	label := strings.ReplaceAll(domain, ".", "-")
	return Layout{
		RootMount:         "torob-root-ca",
		IntermediateMount: "torob-intermediates",
		RootIssuer:        "root-2026",
		IntermediateName:  "int-" + label + "-2026",
		Role:              "leaf-" + label,
		AppRole:           "certhub-" + label,
		Domain:            domain,
		Names:             names,
	}
}

// Result holds what a test needs after the setup.
type Result struct {
	RootPEM         string
	IntermediatePEM string
	RoleID          string
	SecretID        string
}

// Admin calls the Vault API with a root token.
type Admin struct {
	HTTP    *http.Client
	Address string
	Token   string
}

// Setup creates the layout. It fails on the first Vault error.
func (a Admin) Setup(ctx context.Context, l Layout) (Result, error) {
	var out Result
	if err := a.call(ctx, http.MethodPost, "sys/mounts/"+l.RootMount, map[string]any{"type": "pki", "config": map[string]any{"max_lease_ttl": "87600h"}}, nil); err != nil {
		return out, err
	}
	var root struct {
		Data struct {
			Certificate string `json:"certificate"`
		} `json:"data"`
	}
	if err := a.call(ctx, http.MethodPost, l.RootMount+"/root/generate/internal", map[string]any{
		"common_name": "Torob App Root CA", "organization": "Torob", "country": "IR",
		"issuer_name": l.RootIssuer, "key_type": "ec", "key_bits": 384, "ttl": "87600h",
	}, &root); err != nil {
		return out, err
	}
	out.RootPEM = root.Data.Certificate

	if err := a.call(ctx, http.MethodPost, "sys/mounts/"+l.IntermediateMount, map[string]any{"type": "pki", "config": map[string]any{"max_lease_ttl": "43800h"}}, nil); err != nil {
		return out, err
	}
	commonName := "Torob App Intermediate " + l.Domain + " 2026"
	var csr struct {
		Data struct {
			CSR string `json:"csr"`
		} `json:"data"`
	}
	if err := a.call(ctx, http.MethodPost, l.IntermediateMount+"/intermediate/generate/internal", map[string]any{
		"common_name": commonName, "key_type": "ec", "key_bits": 256,
	}, &csr); err != nil {
		return out, err
	}
	var signed struct {
		Data struct {
			Certificate string `json:"certificate"`
		} `json:"data"`
	}
	if err := a.call(ctx, http.MethodPost, l.RootMount+"/issuer/"+l.RootIssuer+"/sign-intermediate", map[string]any{
		"csr": csr.Data.CSR, "common_name": commonName, "organization": "Torob", "country": "IR",
		"use_csr_values": false, "max_path_length": 0, "ttl": "26280h",
		"permitted_dns_domains": []string{l.Domain},
		"excluded_ip_ranges":    []string{"0.0.0.0/0", "::/0"},
	}, &signed); err != nil {
		return out, err
	}
	out.IntermediatePEM = signed.Data.Certificate
	// Import only the intermediate, so the intermediate mount has no root and
	// the sign response chain holds only the intermediate.
	var imported struct {
		Data struct {
			ImportedIssuers []string `json:"imported_issuers"`
		} `json:"data"`
	}
	if err := a.call(ctx, http.MethodPost, l.IntermediateMount+"/intermediate/set-signed", map[string]any{"certificate": signed.Data.Certificate}, &imported); err != nil {
		return out, err
	}
	if len(imported.Data.ImportedIssuers) != 1 {
		return out, fmt.Errorf("set-signed imported %d issuers, want 1", len(imported.Data.ImportedIssuers))
	}
	if err := a.call(ctx, http.MethodPost, l.IntermediateMount+"/issuer/"+imported.Data.ImportedIssuers[0], map[string]any{
		"issuer_name": l.IntermediateName, "leaf_not_after_behavior": "err",
	}, nil); err != nil {
		return out, err
	}
	if err := a.createRole(ctx, l, l.Role); err != nil {
		return out, err
	}
	if err := a.writePolicy(ctx, l, l.Role); err != nil {
		return out, err
	}
	if err := a.call(ctx, http.MethodPost, "sys/auth/approle", map[string]any{"type": "approle"}, nil); err != nil && !strings.Contains(err.Error(), "path is already in use") {
		return out, err
	}
	if err := a.call(ctx, http.MethodPost, "auth/approle/role/"+l.AppRole, map[string]any{
		"token_policies": []string{l.AppRole}, "token_ttl": "15m", "token_max_ttl": "15m", "secret_id_ttl": "0",
	}, nil); err != nil {
		return out, err
	}
	var roleID struct {
		Data struct {
			RoleID string `json:"role_id"`
		} `json:"data"`
	}
	if err := a.call(ctx, http.MethodGet, "auth/approle/role/"+l.AppRole+"/role-id", nil, &roleID); err != nil {
		return out, err
	}
	var secretID struct {
		Data struct {
			SecretID string `json:"secret_id"`
		} `json:"data"`
	}
	if err := a.call(ctx, http.MethodPost, "auth/approle/role/"+l.AppRole+"/secret-id", map[string]any{}, &secretID); err != nil {
		return out, err
	}
	out.RoleID = roleID.Data.RoleID
	out.SecretID = secretID.Data.SecretID
	return out, nil
}

// AddRole creates one more leaf role in the intermediate mount, with the same
// settings as the role of Setup, and lets the AppRole sign with both roles.
// A test uses it to change the role of a Certhub vault issuer.
func (a Admin) AddRole(ctx context.Context, l Layout, role string) error {
	if err := a.createRole(ctx, l, role); err != nil {
		return err
	}
	return a.writePolicy(ctx, l, l.Role, role)
}

// createRole creates a leaf role of the layout intermediate.
func (a Admin) createRole(ctx context.Context, l Layout, role string) error {
	return a.call(ctx, http.MethodPost, l.IntermediateMount+"/roles/"+role, map[string]any{
		"issuer_ref":                  l.IntermediateName,
		"allowed_domains":             l.Names,
		"allow_bare_domains":          true,
		"allow_subdomains":            false,
		"allow_glob_domains":          false,
		"allow_wildcard_certificates": true,
		"allow_ip_sans":               false,
		"allow_localhost":             false,
		"key_type":                    "ec",
		"key_bits":                    256,
		"key_usage":                   []string{"DigitalSignature"},
		"ext_key_usage":               []string{},
		"server_flag":                 true,
		"client_flag":                 false,
		"ttl":                         "720h",
		"max_ttl":                     "720h",
	}, nil)
}

// writePolicy sets the AppRole policy: sign with each role, and revoke.
func (a Admin) writePolicy(ctx context.Context, l Layout, roles ...string) error {
	var policy strings.Builder
	for _, role := range roles {
		fmt.Fprintf(&policy, "path %q {\n  capabilities = [\"update\"]\n}\n", l.IntermediateMount+"/sign/"+role)
	}
	fmt.Fprintf(&policy, "path %q {\n  capabilities = [\"update\"]\n}\n", l.IntermediateMount+"/revoke")
	return a.call(ctx, http.MethodPut, "sys/policies/acl/"+l.AppRole, map[string]any{"policy": policy.String()}, nil)
}

// RevocationTime returns the Vault revocation time of a leaf (0 when it is
// not revoked). serial is in the Vault format ("aa:bb:...").
func (a Admin) RevocationTime(ctx context.Context, mount, serial string) (int64, error) {
	var body struct {
		Data struct {
			RevocationTime int64 `json:"revocation_time"`
		} `json:"data"`
	}
	if err := a.call(ctx, http.MethodGet, mount+"/cert/"+serial, nil, &body); err != nil {
		return 0, err
	}
	return body.Data.RevocationTime, nil
}

// WaitReady waits until Vault answers sys/health as unsealed.
func (a Admin) WaitReady(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(a.Address, "/")+"/v1/sys/health", nil)
		if err != nil {
			return err
		}
		resp, err := a.HTTP.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			last = fmt.Errorf("sys/health status %d", resp.StatusCode)
		} else {
			last = err
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("vault is not ready: %v", last)
}

func (a Admin) call(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.Address, "/")+"/v1/"+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", a.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("vault %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("vault %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("vault %s %s: %w", method, path, err)
		}
	}
	return nil
}
