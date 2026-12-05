package server

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/sandbox"
)

// A box has its inbox read-only at /inbox; a given file is a copy there, logged, shown, and gone when its time is
// up, when taken back, or when the session ends.
func TestGive(t *testing.T) {
	h, f := boxHarness(t)
	first, _, done := h.open("claude-dev", h.proj)
	id, _ := first["session"].(string)
	f.mu.Lock()
	sp := f.specs[0]
	f.mu.Unlock()
	var inbox *sandbox.Folder
	for i := range sp.Folders {
		if sp.Folders[i].Target == sandbox.InboxTarget {
			inbox = &sp.Folders[i]
		}
	}
	if inbox == nil || !inbox.ReadOnly || inbox.Host != h.sv.inboxDir(id) {
		t.Fatalf("inbox folder: %+v", inbox)
	}

	if _, err := h.sv.give(id, "../../etc/passwd", fromBody(strings.NewReader("x")), time.Hour, "test"); err != nil {
		t.Fatalf("a path is reduced to its name: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.sv.inboxDir(id), "passwd")); err != nil {
		t.Errorf("not in the inbox under its base name: %v", err)
	}
	for _, bad := range []string{".env", "", "a\nb"} {
		if _, err := h.sv.give(id, bad, fromBody(strings.NewReader("x")), time.Hour, "test"); err == nil {
			t.Errorf("%q given", bad)
		}
	}
	g, err := h.sv.give(id, "plan.md", fromBody(strings.NewReader("# the plan\n")), 50*time.Millisecond, "test")
	if err != nil || g.Bytes != 11 {
		t.Fatalf("give: %+v %v", g, err)
	}
	b, err := os.ReadFile(filepath.Join(h.sv.inboxDir(id), "plan.md"))
	if err != nil || string(b) != "# the plan\n" {
		t.Fatalf("copy: %q %v", b, err)
	}
	h.sv.ccMu.Lock()
	n := len(h.sv.cc[id].Given)
	h.sv.ccMu.Unlock()
	if n != 2 {
		t.Errorf("given list: %d", n)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(h.sv.inboxDir(id), "plan.md")); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not removed when its time was up")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// taken back through the socket API, the box picked by its folder
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/v1/cc/take", strings.NewReader(`{"cwd":"`+h.proj+`","name":"passwd"}`))
	h.sv.socketTake(w, r)
	if w.Code != 200 {
		t.Fatalf("take: %d %s", w.Code, w.Body)
	}
	// given through the socket API, until the session ends
	w = httptest.NewRecorder()
	r = httptest.NewRequest("POST", "/v1/cc/give?cwd="+h.proj+"&name=notes.txt&for=session", strings.NewReader("hi"))
	h.sv.socketGive(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"/inbox/notes.txt"`) {
		t.Fatalf("socket give: %d %s", w.Code, w.Body)
	}
	log := readFile(t, h.audit)
	if !strings.Contains(log, `"event":"cc_give"`) || !strings.Contains(log, `"sha256"`) || strings.Contains(log, "the plan") {
		t.Errorf("audit: given files are logged by name and hash, never content")
	}
	done()
	<-f.stopped
	deadline = time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(h.sv.inboxDir(id)); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the inbox outlived its session")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// sluss give hands sluss a path: the file is cloned where it can be (APFS), else copied; either way it is a file of
// its own, so changing the original afterwards changes nothing in the box. Links and folders are not given.
func TestGiveFromPath(t *testing.T) {
	h, f := boxHarness(t)
	first, _, done := h.open("claude-dev", h.proj)
	defer func() { done(); <-f.stopped }()
	id, _ := first["session"].(string)
	src := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(src, []byte("original content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := h.sv.give(id, "big.bin", fromPath(src), time.Hour, "sluss give")
	if err != nil || g.Bytes != 17 || (g.How != "clone" && g.How != "copy") {
		t.Fatalf("give: %+v %v", g, err)
	}
	t.Logf("made as a %s", g.How)
	in := filepath.Join(h.sv.inboxDir(id), "big.bin")
	if err := os.WriteFile(src, []byte("changed afterwards\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(in)
	if err != nil || string(b) != "original content\n" {
		t.Errorf("the given file followed the original: %q %v", b, err)
	}
	if fi, err := os.Stat(in); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v %v", fi.Mode(), err)
	}
	if fi, _ := os.Stat(src); fi.Mode().Perm() != 0o600 {
		t.Errorf("the original's mode changed: %v", fi.Mode())
	}
	link := filepath.Join(t.TempDir(), "link")
	_ = os.Symlink(src, link)
	for _, bad := range []string{link, filepath.Dir(src), "relative/path"} {
		if _, err := h.sv.give(id, "x", fromPath(bad), time.Hour, "sluss give"); err == nil {
			t.Errorf("%s given", bad)
		}
	}
	// the path is honoured on the socket only, never from the dashboard
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/dash/api/cc/"+id+"/give?name=y&path="+src, strings.NewReader("from the browser"))
	r.SetPathValue("id", id)
	h.sv.dashGive(w, r)
	if b, _ := os.ReadFile(filepath.Join(h.sv.inboxDir(id), "y")); w.Code != 200 || string(b) != "from the browser" {
		t.Errorf("dashboard give: %d %q", w.Code, b)
	}
}
