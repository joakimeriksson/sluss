package services

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// A service limited to some paths (Codex's part of chatgpt.com) refuses the rest before the credential is even
// looked at, answers its local paths itself, and lets the host set headers on the way out.
func TestPathsLocalAndHeader(t *testing.T) {
	f := newFixture(t)
	f.svc.Paths = []string{"/v1/messages"}
	f.svc.Header = func(h http.Header) { h.Set("Chatgpt-Account-Id", "acct-real") }
	f.svc.Local = map[string]http.HandlerFunc{"/sluss/oauth/token": func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		io.WriteString(w, "local")
	}}
	c := f.client()
	auth := map[string]string{"Authorization": "Bearer " + f.svc.Surrogate, "Chatgpt-Account-Id": "acct-from-box"}

	for _, p := range []string{"/v1/other", "/sse", "/v1/messages/../../sse", "/v1/messages/%2e%2e/%2e%2e/sse", "/v1/messages//x/../../sse"} {
		resp := f.do(c, p, auth)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", p, resp.StatusCode)
		}
	}
	if n := f.upstreamHits(); n != 0 {
		t.Fatalf("upstream contacted %d times for refused paths", n)
	}

	resp := f.do(c, "/sluss/oauth/token", nil)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTeapot || string(b) != "local" || f.upstreamHits() != 0 {
		t.Fatalf("local: %d %q", resp.StatusCode, b)
	}

	resp = f.do(c, "/v1/messages", auth)
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("allowed path: %d", resp.StatusCode)
	}
	f.mu.Lock()
	got := f.seen[0].Header.Get("Chatgpt-Account-Id")
	f.mu.Unlock()
	if got != "acct-real" {
		t.Fatalf("header hook: %q", got)
	}
	f.mu.Lock()
	audit := strings.Join(f.audit, "\n")
	f.mu.Unlock()
	if !strings.Contains(audit, "path not served") || !strings.Contains(audit, "answered by sluss") {
		t.Fatalf("audit: %s", audit)
	}
}
