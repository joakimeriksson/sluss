package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The dashboard: a one-time link logs a browser in; a used link (or a new tab) in a logged-in browser gets the
// session's CSRF token; nothing works without the cookie, from another Host, or (for changes) without the token.
func TestDashboardLogin(t *testing.T) {
	h := newCC(t)
	ts := httptest.NewUnstartedServer(nil)
	addr := ts.Listener.Addr().String()
	ts.Config.Handler = h.sv.EnableDashboard(addr, h.audit)
	ts.Start()
	defer ts.Close()
	link, err := h.sv.mintDashboardLink("")
	if err != nil {
		t.Fatal(err)
	}
	tok := link[strings.Index(link, "#t=")+3:]

	do := func(method, path, body string, hdr map[string]string) (*http.Response, map[string]string) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		if hdr["Host"] != "" {
			req.Host = hdr["Host"]
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var j map[string]string
		_ = json.Unmarshal(b, &j)
		return resp, j
	}
	resp, j := do("POST", "/dash/login", `{"token":"`+tok+`"}`, nil)
	if resp.StatusCode != 200 || j["csrf"] == "" {
		t.Fatalf("login: %d %v", resp.StatusCode, j)
	}
	cookie := resp.Cookies()[0]
	ck := map[string]string{"Cookie": cookie.Name + "=" + cookie.Value}

	if resp, _ := do("POST", "/dash/login", `{"token":"`+tok+`"}`, nil); resp.StatusCode != 401 {
		t.Fatalf("a link works once: %d", resp.StatusCode)
	}
	if resp, s := do("GET", "/dash/api/session", "", ck); resp.StatusCode != 200 || s["csrf"] != j["csrf"] {
		t.Fatalf("session for a logged-in browser: %d %v", resp.StatusCode, s)
	}
	if resp, _ := do("GET", "/dash/api/session", "", nil); resp.StatusCode != 401 {
		t.Fatalf("session without the cookie: %d", resp.StatusCode)
	}
	if resp, _ := do("GET", "/dash/api/session", "", map[string]string{"Cookie": ck["Cookie"], "Host": "evil.example:80"}); resp.StatusCode != 403 {
		t.Fatalf("another Host: %d", resp.StatusCode)
	}
	if resp, _ := do("POST", "/dash/api/cc/halt", `{"halt":false}`, ck); resp.StatusCode != 403 {
		t.Fatalf("a change without the CSRF token: %d", resp.StatusCode)
	}
	if resp, _ := do("POST", "/dash/api/cc/halt", `{"halt":false}`, map[string]string{"Cookie": ck["Cookie"], "X-CSRF": j["csrf"]}); resp.StatusCode != 200 {
		t.Fatalf("a change with it: %d", resp.StatusCode)
	}
}
