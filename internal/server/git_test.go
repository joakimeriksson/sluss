package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/gitrule"
)

// Requests to a watched git host: the lists decide, then the session's grants, then the person; a repository the
// person allows stays allowed for the session, and the dashboard shows it among the grants.
func TestGitCheck(t *testing.T) {
	h, _ := boxHarness(t)
	h.sv.Prompt = func(ctx context.Context, title, text string) string { <-ctx.Done(); return "" }
	first, _, done := h.open("claude-dev", h.proj)
	defer done()
	id, _ := first["session"].(string)
	rules, err := gitrule.New([]string{"github.com/contiki-ng/*"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	check := h.sv.gitCheck(id, "github.com", rules)
	req := func(method, path string) bool {
		ok, _ := check(httptest.NewRequest(method, "https://github.com"+path, nil))
		return ok
	}
	if !req("POST", "/contiki-ng/contiki-ng.git/git-upload-pack") {
		t.Error("a listed repository refused")
	}
	if req("GET", "/login") {
		t.Error("a non-repository page allowed")
	}

	res := make(chan bool, 1)
	go func() { res <- req("GET", "/someone/lib.git/info/refs?service=git-upload-pack") }()
	var askID string
	for i := 0; i < 400 && askID == ""; i++ {
		h.sv.ccMu.Lock()
		for _, a := range h.sv.pendingAsks() {
			if a.Target == "git-read github.com/someone/lib" {
				askID = a.ID
			}
		}
		h.sv.ccMu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	if askID == "" {
		t.Fatal("no question about the repository")
	}
	if code, body := dash(t, h, "answer", askID, map[string]bool{"allow": true}); code != 200 {
		t.Fatalf("answer: %d %s", code, body)
	}
	if !<-res {
		t.Fatal("allowed by the person, still refused")
	}
	// granted for the session now: no new question; a push is still another matter
	if !req("POST", "/someone/lib.git/git-upload-pack") {
		t.Error("the grant did not hold")
	}
	h.sv.ccMu.Lock()
	b := h.sv.ccBoxes[id]
	h.sv.ccMu.Unlock()
	if g := h.sv.sessionGrants(id, b); len(g) != 1 || g[0] != "git-read github.com/someone/lib" {
		t.Errorf("grants %q", g)
	}
	// the person takes it back in the dashboard
	if code, body := dash(t, h, "grant", id, map[string]any{"entry": "git-read github.com/someone/lib", "remove": true}); code != 200 || strings.Contains(body, "someone") {
		t.Errorf("remove: %d %s", code, body)
	}
}
