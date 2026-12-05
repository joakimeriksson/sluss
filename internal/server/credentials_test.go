package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/agents"
	"github.com/joakimeriksson/sluss/internal/config"
	"github.com/joakimeriksson/sluss/internal/egress"
	"github.com/joakimeriksson/sluss/internal/intercept"
)

type fakeStore map[string]string

func (f fakeStore) Get(name string) (string, error) {
	if v, ok := f[name]; ok {
		return v, nil
	}
	return "", errors.New("not found")
}

const (
	realClaude = "sk-ant-oat01-REAL-claude-token-0123456789abcdef"
	realGitHub = "ghp_REALgithubTOKEN0123456789abcdefABCD"
)

// upstream is a TLS server for api.anthropic.com and api.github.com (its certificates from a test CA) that echoes the
// credential it received, in a header and in the body.
func upstream(t *testing.T) (addr string, roots *x509.CertPool, seen func() []string) {
	ca, err := intercept.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []string
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cred := r.Header.Get("Authorization")
		mu.Lock()
		got = append(got, r.Host+" "+cred)
		mu.Unlock()
		w.Header().Set("X-Echo", cred)
		fmt.Fprintf(w, "you sent %s", cred)
	}))
	ts.TLS = &tls.Config{GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) { return ca.Leaf(hi.ServerName) }}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	roots = x509.NewCertPool()
	roots.AddCert(ca.Certificate())
	return ts.Listener.Addr().String(), roots, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string{}, got...) }
}

func TestCredentialsStayOnTheHost(t *testing.T) {
	h, f := boxHarness(t)
	addr, roots, seen := upstream(t)
	dialUp := func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
	h.sv.Secrets = fakeStore{"anthropic": realClaude, "github": realGitHub}
	h.sv.DialService, h.sv.UpstreamRoots = dialUp, roots
	h.sv.Firewall = func(fw *egress.Firewall) {
		fw.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("140.82.112.6")}, nil
		}
		fw.Dial = dialUp
		f.mu.Lock()
		f.fw, f.grants = fw, fw.Granted
		f.mu.Unlock()
	}
	h.sv.cfg.Secrets = map[string]config.Secret{"GH_TOKEN": {Keychain: "github"}}
	h.sv.cfg.Network = config.Network{Rules: map[string]config.Rule{
		"github": {Allow: []string{"api.github.com"}, Inject: []string{"GH_TOKEN"}}}}
	a := h.sv.cfg.Agents["claude-dev"]
	a.Services, a.Secrets = []string{"anthropic"}, []string{"GH_TOKEN"}
	h.sv.cfg.Agents["claude-dev"] = a

	first, code, done := h.open("claude-dev", h.proj)
	defer done()
	if code != 200 {
		t.Fatalf("box: %d %v", code, first)
	}
	env, _ := first["env"].(map[string]any)
	surClaude, _ := env["CLAUDE_CODE_OAUTH_TOKEN"].(string)
	surGH, _ := env["GH_TOKEN"].(string)
	if surClaude == "" || surGH == "" || env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:3130" || env["SSL_CERT_FILE"] == nil {
		t.Fatalf("env: %v", env)
	}
	if len(surGH) != len(realGitHub) || surGH == realGitHub || !strings.HasPrefix(surGH, "ghp_") {
		t.Fatalf("a secret's surrogate has its length and prefix: %q", surGH)
	}
	for _, v := range env {
		if s, _ := v.(string); strings.Contains(s, "REAL") {
			t.Fatal("a real credential reached the box's environment")
		}
	}
	f.mu.Lock()
	pem := f.specs[0].Env["SLUSS_CA_PEM"]
	route := f.route
	f.mu.Unlock()
	if !strings.Contains(pem, "BEGIN CERTIFICATE") || strings.Contains(pem, "PRIVATE") {
		t.Fatal("the box gets the project CA's certificate, never its key")
	}

	// the model API: the box's surrogate becomes the real token on the way out, and back on the way in
	get := func(c net.Conn, host, auth string) (*http.Response, string) {
		req, _ := http.NewRequest("GET", "http://"+host+"/v1/models?x=1", nil)
		req.Header.Set("Authorization", auth)
		if err := req.Write(c); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	c, err := route(agents.ServiceTarget("anthropic"))
	if err != nil {
		t.Fatal(err)
	}
	resp, body := get(c, "127.0.0.1:3130", "Bearer "+surClaude)
	c.Close()
	if resp.StatusCode != 200 || strings.Contains(body, "REAL") || !strings.Contains(body, surClaude) ||
		resp.Header.Get("X-Echo") != "Bearer "+surClaude {
		t.Fatalf("service: %d %q %q", resp.StatusCode, body, resp.Header.Get("X-Echo"))
	}
	c, _ = route(agents.ServiceTarget("anthropic"))
	resp, _ = get(c, "127.0.0.1:3130", "Bearer sk-ant-oat01-someone-elses-token-000000000000")
	c.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("another credential: %d", resp.StatusCode)
	}

	// a rule that injects: TLS from the box ends on the host with the project CA, the secret is swapped in
	c, err = route("api.github.com:443")
	if err != nil {
		t.Fatal(err)
	}
	boxRoots := x509.NewCertPool()
	boxRoots.AppendCertsFromPEM([]byte(pem))
	tc := tls.Client(c, &tls.Config{ServerName: "api.github.com", RootCAs: boxRoots, NextProtos: []string{"http/1.1"}})
	resp, body = get(tc, "api.github.com", "token "+surGH)
	tc.Close()
	if resp.StatusCode != 200 || strings.Contains(body, "REAL") || !strings.Contains(body, surGH) {
		t.Fatalf("intercept: %d %q", resp.StatusCode, body)
	}
	got := strings.Join(seen(), "\n")
	for _, want := range []string{"Bearer " + realClaude, "token " + realGitHub} {
		if !strings.Contains(got, want) {
			t.Fatalf("upstream did not get the real credential: %q", got)
		}
	}
	if strings.Contains(got, surClaude) || strings.Contains(got, surGH) || strings.Contains(got, "someone-elses") {
		t.Fatalf("upstream saw a surrogate or a refused credential: %q", got)
	}
	// a request's audit entry is written just after its response: wait for it
	raw := readFile(t, h.audit)
	for i := 0; i < 100 && !strings.Contains(raw, `"event":"intercept"`); i++ {
		time.Sleep(20 * time.Millisecond)
		raw = readFile(t, h.audit)
	}
	if strings.Contains(raw, "REAL") || strings.Contains(raw, surGH) || strings.Contains(raw, "x=1") {
		t.Fatal("the audit log holds no credential, surrogate or query")
	}
	for _, want := range []string{`"event":"service"`, `"event":"intercept"`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("audit log lacks %s", want)
		}
	}
}

func TestBoxRefusedWithoutCredential(t *testing.T) {
	h, f := boxHarness(t)
	h.sv.Secrets = fakeStore{}
	a := h.sv.cfg.Agents["claude-dev"]
	a.Services = []string{"anthropic"}
	h.sv.cfg.Agents["claude-dev"] = a
	first, code, done := h.open("claude-dev", h.proj)
	defer done()
	if code != 412 || !strings.Contains(fmt.Sprint(first["error"]), "setup-token") {
		t.Fatalf("no credential: %d %v", code, first)
	}
	if len(f.specs) != 0 {
		t.Fatal("no box starts without its credential")
	}
}

func TestAgentAsksForAccess(t *testing.T) {
	h, f := boxHarness(t)
	var mu sync.Mutex
	var texts []string
	h.sv.Prompt = func(ctx context.Context, title, text string) string {
		mu.Lock()
		texts = append(texts, text)
		mu.Unlock()
		return "allow"
	}
	_, _, done := h.open("claude-dev", h.proj)
	defer done()
	c, err := f.mcp()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	m, _ := newMCP(t, c, bufio.NewReader(c))
	tools := fmt.Sprint(m.call("tools/list", map[string]any{})["result"])
	if !strings.Contains(tools, "request_access") {
		t.Fatalf("a box is offered request_access: %s", tools)
	}
	txt, isErr := m.tool("request_access", map[string]any{"targets": []string{"pypi.example.org"},
		"reason": "install \x1b[31mdeps\x1b[0m\nnow‮"})
	if isErr || !strings.Contains(txt, "pypi.example.org:443") {
		t.Fatalf("request_access: %s", txt)
	}
	if !strings.Contains(strings.Join(f.grants.List(), " "), "pypi.example.org:443") {
		t.Fatal("an allowed request is a grant for the session")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(texts) != 1 || strings.ContainsAny(texts[0], "\x1b‮") || !strings.Contains(texts[0], "install [31mdeps[0m now") {
		t.Fatalf("the reason is shown cleaned: %q", texts)
	}
	if txt, isErr := m.tool("request_access", map[string]any{"targets": []string{"127.0.0.1:22"}, "reason": "x"}); !isErr {
		t.Fatalf("this computer is never grantable: %s", txt)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := osReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var osReadFile = func(p string) ([]byte, error) { return os.ReadFile(p) }
