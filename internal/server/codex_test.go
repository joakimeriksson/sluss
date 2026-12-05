package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/agents"
	"github.com/joakimeriksson/sluss/internal/config"
	"github.com/joakimeriksson/sluss/internal/intercept"
	"github.com/joakimeriksson/sluss/internal/secrets"
)

const (
	realCodexAccess = "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjk5OTk5OTk5OTl9.REALcodexACCESS"
	realCodexID     = "eyJhbGciOiJSUzI1NiJ9.eyJlbWFpbCI6ImFAYi5jIn0.REALcodexID"
)

// Codex's ChatGPT sign-in stays on the host: the box gets an auth.json of surrogates, chatgpt.com sees the real
// access token and account id, only Codex's paths are served, and Codex's token refresh is answered by sluss.
func TestCodexSignInStaysOnTheHost(t *testing.T) {
	h, f := boxHarness(t)
	ca, err := intercept.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Host+" "+r.URL.Path+" "+r.Header.Get("Authorization")+" "+r.Header.Get("Chatgpt-Account-Id"))
		mu.Unlock()
		io.WriteString(w, "you sent "+r.Header.Get("Authorization"))
	}))
	up.TLS = &tls.Config{GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) { return ca.Leaf(hi.ServerName) }}
	up.StartTLS()
	defer up.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate())
	h.sv.UpstreamRoots = roots
	h.sv.DialService = func(ctx context.Context, addr string) (net.Conn, error) {
		if addr != "chatgpt.com:443" {
			return nil, errors.New("unexpected upstream " + addr)
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", up.Listener.Addr().String())
	}
	h.sv.CodexLogin = func() (secrets.CodexLogin, error) {
		return secrets.CodexLogin{AccessToken: realCodexAccess, IDToken: realCodexID, AccountID: "acct-123"}, nil
	}
	h.sv.cfg.Agents["codex"] = config.Agent{Kind: "codex", Driver: "docker", Image: "img", StateVolume: "vol",
		Services: []string{"chatgpt"}}

	first, code, done := h.open("codex", h.proj)
	defer done()
	if code != 200 {
		t.Fatalf("box: %d %v", code, first)
	}
	if cmd, _ := json.Marshal(first["command"]); string(cmd) != `["`+agents.TunnelBin+`","codex"]` {
		t.Fatalf("command: %s", cmd)
	}
	env, _ := first["env"].(map[string]any)
	for k, v := range env {
		if s, _ := v.(string); strings.Contains(s, "REAL") {
			t.Fatalf("a real token reached the box's environment (%s)", k)
		}
	}
	var auth struct {
		AuthMode string `json:"auth_mode"`
		Tokens   struct {
			IDToken      string `json:"id_token"`
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			AccountID    string `json:"account_id"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal([]byte(env["SLUSS_CODEX_AUTH"].(string)), &auth); err != nil || auth.AuthMode != "chatgpt" ||
		auth.Tokens.AccountID != "acct-123" || auth.Tokens.AccessToken == "" || auth.Tokens.RefreshToken == "" {
		t.Fatalf("auth.json for the box: %+v %v", auth, err)
	}
	if c, err := secrets.JWTClaims(auth.Tokens.IDToken); err != nil || c["email"] != "a@b.c" {
		t.Fatalf("the id token's claims are kept: %v %v", c, err)
	}
	if env["SLUSS_CODEX_BASE_URL"] != "http://127.0.0.1:3132/backend-api/codex" ||
		env["CODEX_REFRESH_TOKEN_URL_OVERRIDE"] != "http://127.0.0.1:3132/sluss/oauth/token" {
		t.Fatalf("env: %v", env)
	}
	f.mu.Lock()
	route := f.route
	pem := f.specs[0].Env["SLUSS_CA_PEM"]
	f.mu.Unlock()
	if env["CODEX_CA_CERTIFICATE"] == nil || env["SSL_CERT_FILE"] == nil || !strings.Contains(pem, "BEGIN CERTIFICATE") {
		t.Fatalf("Codex is pointed at the project's CA: %v", env)
	}
	if _, ok := env["SLUSS_CODEX_CHATGPT_URL"]; ok {
		t.Fatal("the workspace backend stays https://chatgpt.com")
	}
	boxRoots := x509.NewCertPool()
	boxRoots.AppendCertsFromPEM([]byte(pem))

	// over the plain service port (the model provider), or as https://chatgpt.com (Codex's workspace backend):
	// either way sluss answers it, never the firewall
	viaTLS := false
	call := func(method, path, authz, body string) (int, string) {
		target, url := agents.ServiceTarget("chatgpt"), "http://127.0.0.1:3132"+path
		if viaTLS {
			target, url = "chatgpt.com:443", "https://chatgpt.com"+path
		}
		raw, err := route(target)
		if err != nil {
			t.Fatal(err)
		}
		c := raw
		if viaTLS {
			c = tls.Client(raw, &tls.Config{ServerName: "chatgpt.com", RootCAs: boxRoots})
		}
		defer c.Close()
		req, _ := http.NewRequest(method, url, strings.NewReader(body))
		if authz != "" {
			req.Header.Set("Authorization", authz)
		}
		req.Header.Set("Chatgpt-Account-Id", "acct-forged")
		if err := req.Write(c); err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	bearer := "Bearer " + auth.Tokens.AccessToken

	if code, body := call("POST", "/backend-api/codex/responses", bearer, "{}"); code != 200 || strings.Contains(body, "REAL") ||
		!strings.Contains(body, auth.Tokens.AccessToken) {
		t.Fatalf("responses: %d %q", code, body)
	}
	for _, p := range []string{"/backend-api/conversations", "/backend-api/ps/plugins/installed", "/backend-api/wham/tasks"} {
		if code, _ := call("GET", p, bearer, ""); code != 403 {
			t.Fatalf("the rest of chatgpt.com (%s): %d", p, code)
		}
	}
	viaTLS = true
	if code, _ := call("GET", "/backend-api/wham/accounts/check", bearer, ""); code != 200 {
		t.Fatalf("the account check over https: %d", code)
	}
	if code, _ := call("POST", "/backend-api/wham/accounts/check", bearer, "{}"); code != 403 {
		t.Fatalf("the account check is read-only: %d", code)
	}
	if code, _ := call("GET", "/backend-api/ps/plugins/installed", bearer, ""); code != 403 {
		t.Fatalf("plugins over https: %d", code)
	}
	if code, _ := call("GET", "/backend-api/wham/accounts/check", "Bearer someone-elses-token", ""); code != 401 {
		t.Fatalf("another token over https: %d", code)
	}
	viaTLS = false
	if code, _ := call("POST", "/backend-api/codex/responses", "Bearer someone-elses-token", "{}"); code != 401 {
		t.Fatalf("another token: %d", code)
	}
	code, body := call("POST", "/sluss/oauth/token", "", `{"grant_type":"refresh_token","refresh_token":"`+auth.Tokens.RefreshToken+`"}`)
	var ref map[string]string
	_ = json.Unmarshal([]byte(body), &ref)
	if code != 200 || ref["access_token"] != auth.Tokens.AccessToken || strings.Contains(body, "REAL") {
		t.Fatalf("refresh: %d %q", code, body)
	}
	if code, _ := call("POST", "/sluss/oauth/token", "", `{"refresh_token":"guess"}`); code != 401 {
		t.Fatalf("refresh with another token: %d", code)
	}

	mu.Lock()
	got := strings.Join(seen, "\n")
	mu.Unlock()
	if got != "chatgpt.com /backend-api/codex/responses Bearer "+realCodexAccess+" acct-123\n"+
		"chatgpt.com /backend-api/wham/accounts/check Bearer "+realCodexAccess+" acct-123" {
		t.Fatalf("upstream saw: %q", got)
	}
	if raw := readFile(t, h.audit); strings.Contains(raw, "REAL") || strings.Contains(raw, auth.Tokens.AccessToken) {
		t.Fatal("the audit log holds no token")
	}
}

func TestCodexBoxRefusedWithoutSignIn(t *testing.T) {
	h, f := boxHarness(t)
	h.sv.CodexLogin = func() (secrets.CodexLogin, error) { return secrets.CodexLogin{}, errors.New("codex login: not found") }
	h.sv.cfg.Agents["codex"] = config.Agent{Kind: "codex", Driver: "docker", Image: "img", StateVolume: "vol",
		Services: []string{"chatgpt"}}
	first, code, done := h.open("codex", h.proj)
	defer done()
	if code == 200 || !strings.Contains(first["error"].(string), "codex login") || len(f.specs) != 0 {
		t.Fatalf("no sign-in: %d %v", code, first)
	}
}
