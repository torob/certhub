package regression

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/torob/certhub/internal/auth"
)

// apiClient calls the Certhub HTTP API with one bearer token (a User access
// token or an application token). It keeps every response body, so the test
// can scan them for secrets at the end.
type apiClient struct {
	h     *harness
	token string
}

type apiResponse struct {
	Status int
	Header http.Header
	Body   []byte
	JSON   map[string]any
}

var (
	responseMu  sync.Mutex
	responseLog bytes.Buffer
)

func (c *apiClient) do(method, path string, body any) apiResponse {
	c.h.t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			c.h.t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.h.serverURL+path, reader)
	if err != nil {
		c.h.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.h.publicHost != "" {
		req.Host = c.h.publicHost
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.h.httpClient().Do(req)
	if err != nil {
		c.h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		c.h.t.Fatal(err)
	}
	out := apiResponse{Status: resp.StatusCode, Header: resp.Header, Body: data}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") && len(data) > 0 {
		_ = json.Unmarshal(data, &out.JSON)
	}
	responseMu.Lock()
	fmt.Fprintf(&responseLog, "%s %s -> %d\n", method, path, resp.StatusCode)
	if !isMaterialPath(path) {
		responseLog.Write(data)
		responseLog.WriteByte('\n')
	}
	responseMu.Unlock()
	return out
}

// isMaterialPath reports responses that hold private keys by design. The
// secret scan skips them.
func isMaterialPath(path string) bool {
	return strings.Contains(path, "tls-material") || strings.Contains(path, "tls-archive")
}

// must calls the API and fails the test when the status differs.
func (c *apiClient) must(method, path string, body any, want int) apiResponse {
	c.h.t.Helper()
	resp := c.do(method, path, body)
	if resp.Status != want {
		c.h.t.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.Status, want, resp.Body)
	}
	return resp
}

func (c *apiClient) expectError(method, path string, body any, wantStatus int, wantCode string) apiResponse {
	c.h.t.Helper()
	resp := c.do(method, path, body)
	if resp.Status != wantStatus || errorCode(resp) != wantCode {
		c.h.t.Fatalf("%s %s: got %d %q, want %d %q: %s", method, path, resp.Status, errorCode(resp), wantStatus, wantCode, resp.Body)
	}
	return resp
}

func errorCode(resp apiResponse) string {
	errObj, _ := resp.JSON["error"].(map[string]any)
	code, _ := errObj["code"].(string)
	return code
}

// loginAdmin does the password login with a TOTP code. Bootstrap
// create-admin already enrolled the TOTP secret.
func (h *harness) loginAdmin() *apiClient {
	h.t.Helper()
	anon := &apiClient{h: h}
	code := auth.GenerateTOTP(h.adminTOTPSecret, time.Now().Unix()/30, 6)
	resp := anon.must(http.MethodPost, "/v1/auth/login", map[string]any{"email": adminEmail, "password": adminPassword, "totp_code": code}, http.StatusOK)
	token := str(resp.JSON, "access_token")
	if token == "" {
		h.t.Fatalf("login returned no access token: %s", resp.Body)
	}
	return &apiClient{h: h, token: token}
}

func obj(m map[string]any, key string) map[string]any {
	v, _ := m[key].(map[string]any)
	return v
}

func str(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func list(m map[string]any, key string) []map[string]any {
	raw, _ := m[key].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if v, ok := item.(map[string]any); ok {
			out = append(out, v)
		}
	}
	return out
}

func num(m map[string]any, key string) int {
	v, _ := m[key].(float64)
	return int(v)
}
