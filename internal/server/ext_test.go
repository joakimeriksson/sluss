package server

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joakimeriksson/sluss/gate"
)

// refuser is an extension with every checkpoint: it refuses what contains "nej", and panics on "panik".
type refuser struct{ denied string }

func (r *refuser) Name() string                                { return "test" }
func (r *refuser) Init(h gate.Host, cfg json.RawMessage) error { return nil }
func (r *refuser) Close() error                                { return nil }
func (r *refuser) DeniedPaths() []string                       { return []string{r.denied} }
func (r *refuser) say(s string) error {
	if strings.Contains(s, "panik") {
		panic("boom")
	}
	if strings.Contains(s, "nej") {
		return errors.New("nej tack")
	}
	return nil
}
func (r *refuser) CheckBox(b gate.BoxStart) error               { return r.say(b.Project) }
func (r *refuser) CheckMail(from, to gate.Peer, t string) error { return r.say(t) }
func (r *refuser) CheckHook(ev gate.HookEvent) error            { return r.say(ev.Target) }

type failingInit struct{ refuser }

func (f *failingInit) Init(h gate.Host, cfg json.RawMessage) error { return errors.New("bad config") }

func TestExtensionCheckpoints(t *testing.T) {
	h, f := boxHarness(t)
	denied := filepath.Join(h.home, "work", "ext-policy")
	if err := os.MkdirAll(denied, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := h.sv.Use(&refuser{denied: denied}); err != nil {
		t.Fatal(err)
	}
	if err := h.sv.Use(&failingInit{}); err == nil || !strings.Contains(err.Error(), "bad config") {
		t.Fatalf("an extension that cannot start stops the gate: %v", err)
	}

	// hooks: the extension's folder is denied like the core's, and its check refuses as ext.test (a panic too)
	for file, want := range map[string]string{
		filepath.Join(denied, "levels.csv"): "refuses every tool inside",
		filepath.Join(h.proj, "nej.md"):     "nej tack",
		filepath.Join(h.proj, "panik.md"):   "extension test failed",
		filepath.Join(h.proj, "ja.md"):      "",
	} {
		d, why := h.call("PreToolUse", "Read", map[string]any{"file_path": file})
		if (want == "") != (d == "") || !strings.Contains(why, want) {
			t.Errorf("%s: %q %q, want %q", file, d, why, want)
		}
	}

	// containers: refused before anything starts
	nej := filepath.Join(h.home, "work", "nej")
	if err := os.MkdirAll(nej, 0o700); err != nil {
		t.Fatal(err)
	}
	if res, code, _ := h.open("claude-dev", nej); code != 403 || !strings.Contains(mustJSONString(res), "ext.test") {
		t.Fatalf("box: %d %v", code, res)
	}
	f.mu.Lock()
	started := len(f.specs)
	f.mu.Unlock()
	if started != 0 {
		t.Fatal("a refused box never starts")
	}

	// mail
	first, _, done := h.open("claude-dev", h.proj)
	defer done()
	if first["session"] == nil {
		t.Fatalf("box: %v", first)
	}
	a, _ := f.mcp()
	b, _ := f.mcp()
	t.Cleanup(func() { a.Close(); b.Close() })
	ma, _ := newMCP(t, a, bufReader(a))
	_, nameB := newMCP(t, b, bufReader(b))
	if txt, isErr := ma.tool("send", map[string]any{"to": nameB, "text": "nej"}); !isErr || !strings.Contains(txt, "refused (test)") {
		t.Fatalf("mail: %s", txt)
	}
	if txt, isErr := ma.tool("send", map[string]any{"to": nameB, "text": "panik"}); !isErr || !strings.Contains(txt, "failed") {
		t.Fatalf("a panicking check is a refusal: %s", txt)
	}
	if txt, isErr := ma.tool("send", map[string]any{"to": nameB, "text": "hej"}); isErr {
		t.Fatalf("mail: %s", txt)
	}
	raw, _ := os.ReadFile(h.audit)
	if !strings.Contains(string(raw), `"rule":"ext.test"`) {
		t.Fatal("an extension's refusal is in the audit log with its name")
	}
}

func mustJSONString(v any) string { b, _ := json.Marshal(v); return string(b) }

func bufReader(c net.Conn) *bufio.Reader { return bufio.NewReader(c) }
