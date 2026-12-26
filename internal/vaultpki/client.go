// Package vaultpki is the Certhub client for the HashiCorp Vault PKI secrets
// engine. Certhub uses only these Vault API paths:
//
//   - POST /v1/auth/<auth mount>/login (AppRole login)
//   - POST /v1/<mount>/sign/<role> (sign a Certhub CSR)
//   - POST /v1/<mount>/revoke (revoke a leaf by serial number)
//   - POST /v1/auth/token/revoke-self (drop the login token)
//
// The Vault VM reverse proxy allows only these paths. The client never calls
// issue, sign-verbatim, or issuer/<ref>/sign/<role>.
package vaultpki

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/torob/certhub/internal/config"
	security "github.com/torob/certhub/internal/crypto"
)

// DefaultAuthMount is the default AppRole auth mount path.
const DefaultAuthMount = "approle"

const (
	maxResponseBytes   = 1 << 20
	maxErrorMessages   = 3
	maxMessageLength   = 256
	vaultTokenHeader   = "X-Vault-Token"
	vaultRequestHeader = "X-Vault-Request"
)

// Operation names, used in errors and failure codes.
const (
	OpLogin      = "login"
	OpSign       = "sign"
	OpRevoke     = "revoke"
	OpRevokeSelf = "revoke_self"
)

var pathSegmentPattern = regexp.MustCompile(`^[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,126}[A-Za-z0-9_])?$`)

// ValidPathSegment reports whether value is a valid Vault mount or role name
// for Certhub: one path segment with letters, digits, "_", "-", and ".". It
// starts and ends with a letter, a digit, or "_". The database and the Vault
// VM reverse proxy allowlist use the same pattern.
func ValidPathSegment(value string) bool {
	return pathSegmentPattern.MatchString(value)
}

// Credentials are the AppRole credentials of one Certhub vault issuer.
type Credentials struct {
	RoleID   string `json:"role_id"`
	SecretID string `json:"secret_id"`
}

// String hides the credentials, so they never reach a log by accident.
func (Credentials) String() string { return "vaultpki.Credentials([redacted])" }

// GoString hides the credentials in %#v output.
func (Credentials) GoString() string { return "vaultpki.Credentials([redacted])" }

// Token is a Vault client token. Its formatted value is always redacted.
type Token struct {
	value string
}

// String returns a redacted value.
func (Token) String() string { return security.Redacted }

// GoString returns a redacted value.
func (Token) GoString() string { return "vaultpki.Token([redacted])" }

// Empty reports whether the token has no value.
func (t Token) Empty() bool { return t.value == "" }

// Error is a failed Vault call. StatusCode is 0 for a transport error.
type Error struct {
	Op         string
	StatusCode int
	Messages   []string
	transport  string
}

func (e *Error) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "vault %s failed", e.Op)
	if e.StatusCode != 0 {
		fmt.Fprintf(&b, ": status %d", e.StatusCode)
	}
	if e.transport != "" {
		b.WriteString(": ")
		b.WriteString(e.transport)
	}
	if len(e.Messages) > 0 {
		b.WriteString(": ")
		b.WriteString(strings.Join(e.Messages, "; "))
	}
	return b.String()
}

// Retryable reports whether a later attempt can succeed: a transport error, a
// redirect (a standby node that cannot reach the active node), 429, or a 5xx
// status (for example, a sealed Vault returns 503).
func (e *Error) Retryable() bool {
	return e.StatusCode == 0 || isRedirect(e.StatusCode) || e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500
}

// Rejected reports whether Vault refused the request (a 4xx status other
// than 429): wrong credentials, a missing permission, or a name that the role
// does not allow.
func (e *Error) Rejected() bool {
	return e.StatusCode >= 400 && e.StatusCode < 500 && e.StatusCode != http.StatusTooManyRequests
}

// IsRetryable reports whether err is a retryable Vault error.
func IsRetryable(err error) bool {
	var vaultErr *Error
	return errors.As(err, &vaultErr) && vaultErr.Retryable()
}

// IsRejected reports whether err is a Vault error that refused the request.
func IsRejected(err error) bool {
	var vaultErr *Error
	return errors.As(err, &vaultErr) && vaultErr.Rejected()
}

// Client calls the Vault API. HTTP is the outbound client for Vault
// (outbound_http.vault.proxy).
type Client struct {
	HTTP *http.Client
}

// NewClient returns a Vault client that uses httpClient.
func NewClient(httpClient *http.Client) *Client {
	return &Client{HTTP: httpClient}
}

// Login does an AppRole login and returns the client token.
func (c *Client) Login(ctx context.Context, address, authMount string, creds Credentials) (Token, error) {
	if authMount == "" {
		authMount = DefaultAuthMount
	}
	if !ValidPathSegment(authMount) {
		return Token{}, &Error{Op: OpLogin, transport: "auth mount is invalid"}
	}
	if creds.RoleID == "" || creds.SecretID == "" {
		return Token{}, &Error{Op: OpLogin, transport: "credentials are required"}
	}
	var body struct {
		Auth *struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := c.post(ctx, OpLogin, address, Token{}, []string{"auth", authMount, "login"}, map[string]string{"role_id": creds.RoleID, "secret_id": creds.SecretID}, &body); err != nil {
		return Token{}, err
	}
	if body.Auth == nil || body.Auth.ClientToken == "" {
		return Token{}, &Error{Op: OpLogin, transport: "response has no client token"}
	}
	return Token{value: body.Auth.ClientToken}, nil
}

// RevokeSelf revokes the login token.
func (c *Client) RevokeSelf(ctx context.Context, address string, token Token) error {
	if token.Empty() {
		return nil
	}
	return c.post(ctx, OpRevokeSelf, address, token, []string{"auth", "token", "revoke-self"}, map[string]string{}, nil)
}

// SignRequest is a request to sign a CSR with a Vault PKI role.
type SignRequest struct {
	Address    string
	Token      Token
	Mount      string
	Role       string
	CSRPEM     string
	CommonName string
	AltNames   []string
}

// SignResult is the signed leaf from Vault.
type SignResult struct {
	CertificatePEM string
	IssuingCAPEM   string
	CAChainPEM     []string
	SerialNumber   string
}

// Sign calls POST /v1/<mount>/sign/<role>. The role (its issuer_ref) selects
// the intermediate. Certhub never selects the issuer in the path.
func (c *Client) Sign(ctx context.Context, req SignRequest) (SignResult, error) {
	if !ValidPathSegment(req.Mount) || !ValidPathSegment(req.Role) {
		return SignResult{}, &Error{Op: OpSign, transport: "mount or role is invalid"}
	}
	payload := map[string]any{
		"csr":                  req.CSRPEM,
		"common_name":          req.CommonName,
		"format":               "pem",
		"exclude_cn_from_sans": false,
	}
	if len(req.AltNames) > 0 {
		payload["alt_names"] = strings.Join(req.AltNames, ",")
	}
	var body struct {
		Data *struct {
			Certificate  string   `json:"certificate"`
			IssuingCA    string   `json:"issuing_ca"`
			CAChain      []string `json:"ca_chain"`
			SerialNumber string   `json:"serial_number"`
		} `json:"data"`
	}
	if err := c.post(ctx, OpSign, req.Address, req.Token, []string{req.Mount, "sign", req.Role}, payload, &body); err != nil {
		return SignResult{}, err
	}
	if body.Data == nil || body.Data.Certificate == "" || body.Data.IssuingCA == "" {
		return SignResult{}, &Error{Op: OpSign, transport: "response has no certificate or issuing CA"}
	}
	return SignResult{
		CertificatePEM: body.Data.Certificate,
		IssuingCAPEM:   body.Data.IssuingCA,
		CAChainPEM:     body.Data.CAChain,
		SerialNumber:   body.Data.SerialNumber,
	}, nil
}

// Revoke revokes a leaf by its serial number (Vault format, see FormatSerial).
func (c *Client) Revoke(ctx context.Context, address string, token Token, mount, serial string) error {
	if !ValidPathSegment(mount) {
		return &Error{Op: OpRevoke, transport: "mount is invalid"}
	}
	if serial == "" {
		return &Error{Op: OpRevoke, transport: "serial number is required"}
	}
	return c.post(ctx, OpRevoke, address, token, []string{mount, "revoke"}, map[string]string{"serial_number": serial}, nil)
}

// FormatSerial returns a certificate serial number in the Vault format:
// lowercase hex bytes separated by ":".
func FormatSerial(serial *big.Int) string {
	if serial == nil {
		return ""
	}
	raw := serial.Bytes()
	if len(raw) == 0 {
		raw = []byte{0}
	}
	parts := make([]string, len(raw))
	for i, b := range raw {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return strings.Join(parts, ":")
}

func (c *Client) post(ctx context.Context, op, address string, token Token, segments []string, payload any, out any) error {
	if c == nil || c.HTTP == nil {
		return &Error{Op: op, transport: "vault client is not configured"}
	}
	endpoint, err := endpointURL(address, segments)
	if err != nil {
		return &Error{Op: op, transport: err.Error()}
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return &Error{Op: op, transport: "request encoding failed"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return &Error{Op: op, transport: "request is invalid"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(vaultRequestHeader, "true")
	if !token.Empty() {
		req.Header.Set(vaultTokenHeader, token.value)
	}
	// Never follow a redirect: it would send the AppRole credentials or the
	// token to a URL that the operator did not configure, and it can turn a
	// revoke into a GET that succeeds without a revocation.
	resp, err := config.RefuseRedirects(c.HTTP).Do(req)
	if err != nil {
		return &Error{Op: op, transport: transportMessage(err)}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return &Error{Op: op, StatusCode: resp.StatusCode, transport: "response read failed"}
	}
	if len(body) > maxResponseBytes {
		return &Error{Op: op, StatusCode: resp.StatusCode, transport: "response is too large"}
	}
	if isRedirect(resp.StatusCode) {
		return &Error{Op: op, StatusCode: resp.StatusCode, transport: "redirects are not followed"}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &Error{Op: op, StatusCode: resp.StatusCode, Messages: vaultErrorMessages(body)}
	}
	if out == nil || resp.StatusCode == http.StatusNoContent || len(bytes.TrimSpace(body)) == 0 {
		if out != nil {
			return &Error{Op: op, StatusCode: resp.StatusCode, transport: "response is empty"}
		}
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return &Error{Op: op, StatusCode: resp.StatusCode, transport: "response is not valid JSON"}
	}
	return nil
}

func isRedirect(status int) bool { return status >= 300 && status < 400 }

func endpointURL(address string, segments []string) (string, error) {
	base, err := url.Parse(address)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return "", errors.New("vault address must be an https URL")
	}
	elems := append([]string{"v1"}, segments...)
	return base.JoinPath(elems...).String(), nil
}

// vaultErrorMessages reads the Vault {"errors": [...]} body. Messages are
// redacted, have no control characters, and are short.
func vaultErrorMessages(body []byte) []string {
	var parsed struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(body, &parsed) != nil {
		return nil
	}
	out := make([]string, 0, maxErrorMessages)
	for _, message := range parsed.Errors {
		if len(out) == maxErrorMessages {
			break
		}
		message = cleanMessage(message)
		if message != "" {
			out = append(out, message)
		}
	}
	return out
}

func transportMessage(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return cleanMessage(err.Error())
}

func cleanMessage(message string) string {
	message = security.RedactString(message)
	message = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, message)
	message = strings.Join(strings.Fields(message), " ")
	if len(message) > maxMessageLength {
		message = message[:maxMessageLength]
	}
	return message
}
