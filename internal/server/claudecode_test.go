package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joakimeriksson/sluss/internal/audit"
	"github.com/joakimeriksson/sluss/internal/config"
)

type ccHarness struct {
	t                        *testing.T
	sv                       *Server
	url, audit               string
	home, secret, data, proj string
}

func newCC(t *testing.T) *ccHarness {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	h := &ccHarness{t: t, home: filepath.Join(root, "home"), data: filepath.Join(root, "gate-data")}
	h.secret = filepath.Join(h.home, "work", "secret-data")
	h.proj = filepath.Join(h.home, "work", "proj")
	for _, d := range []string{h.secret, h.proj, h.data, filepath.Join(h.home, ".claude"), filepath.Join(h.proj, ".claude")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", h.home)
	h.audit = filepath.Join(root, "audit.jsonl")
	log, err := audit.Open(h.audit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	cfg := &config.Config{DataDir: h.data, ClaudeCode: config.ClaudeCode{DenyPaths: []string{h.secret}}}
	h.sv = New(cfg, log)
	ts := httptest.NewServer(h.sv.Handler())
	t.Cleanup(ts.Close)
	h.url = ts.URL
	return h
}

// call sends one hook event and returns the gate's decision ("deny" or "").
func (h *ccHarness) call(event, tool string, input map[string]any) (string, string) {
	body, _ := json.Marshal(map[string]any{"input": map[string]any{"session_id": "sess-1", "cwd": h.proj,
		"hook_event_name": event, "tool_name": tool, "tool_input": input}, "pane": "pane-7"})
	r, err := http.Post(h.url+"/v1/cc/hook", "application/json", bytes.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	defer r.Body.Close()
	var out map[string]string
	_ = json.NewDecoder(r.Body).Decode(&out)
	if r.StatusCode != 200 {
		h.t.Fatalf("HTTP %d: %v", r.StatusCode, out)
	}
	return out["decision"], out["reason"]
}

func (h *ccHarness) want(decision, event, tool string, input map[string]any) {
	h.t.Helper()
	if d, why := h.call(event, tool, input); d != decision {
		h.t.Fatalf("%s %v: decision %q (%s), want %q", tool, input, d, why, decision)
	}
}

func TestClaudeCodeDeniedAndProtectedPaths(t *testing.T) {
	h := newCC(t)
	h.want("", "SessionStart", "", nil)
	h.want("", "PreToolUse", "Read", map[string]any{"file_path": filepath.Join(h.proj, "main.go")})
	h.want("deny", "PreToolUse", "Read", map[string]any{"file_path": filepath.Join(h.secret, "students.csv")})
	h.want("deny", "PreToolUse", "Grep", map[string]any{"path": h.secret, "pattern": "x"})
	h.want("deny", "PreToolUse", "Glob", map[string]any{"pattern": h.secret + "/**/*.xlsx"})
	h.want("deny", "PreToolUse", "Read", map[string]any{"file_path": "../secret-data/x.csv"}) // relative to the session's folder
	h.want("deny", "PreToolUse", "Read", map[string]any{"file_path": "~/work/secret-data/x.csv"})
	h.want("deny", "PreToolUse", "Read", map[string]any{"file_path": filepath.Join(h.data, "audit.jsonl")}) // the gate's own data

	// a link into a denied folder is followed
	link := filepath.Join(h.proj, "shortcut")
	if err := os.Symlink(h.secret, link); err != nil {
		t.Fatal(err)
	}
	h.want("deny", "PreToolUse", "Read", map[string]any{"file_path": filepath.Join(link, "x.csv")})

	// Claude Code's own settings: readable, never writable by a tool
	user := filepath.Join(h.home, ".claude", "settings.json")
	h.want("", "PreToolUse", "Read", map[string]any{"file_path": user})
	h.want("deny", "PreToolUse", "Edit", map[string]any{"file_path": user})
	h.want("deny", "PreToolUse", "Write", map[string]any{"file_path": filepath.Join(h.proj, ".claude", "settings.local.json")})
	h.want("", "PreToolUse", "Write", map[string]any{"file_path": filepath.Join(h.proj, "notes.md")})

	// a shell command that names a denied folder (the session's sandbox is the real barrier for the shell)
	h.want("deny", "PreToolUse", "Bash", map[string]any{"command": "cat ~/work/secret-data/students.csv | head"})
	h.want("deny", "PreToolUse", "Bash", map[string]any{"command": "ls $HOME/work/secret-data"})
	h.want("", "PreToolUse", "Bash", map[string]any{"command": "go test ./..."})
}

func TestClaudeCodeFreezeHaltAndAudit(t *testing.T) {
	h := newCC(t)
	h.want("", "PreToolUse", "Bash", map[string]any{"command": "SECRET_TOKEN=abc123 curl https://example.com"})

	post := func(path string, body any, fn func(w http.ResponseWriter, r *http.Request), id string) {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", path, bytes.NewReader(b))
		if id != "" {
			req.SetPathValue("id", id)
		}
		w := httptest.NewRecorder()
		fn(w, req)
		if w.Code != 200 {
			t.Fatalf("%s: HTTP %d %s", path, w.Code, w.Body.String())
		}
	}
	post("/dash/api/cc/sess-1/freeze", map[string]bool{"frozen": true}, h.sv.dashCCFreeze, "sess-1")
	h.want("deny", "PreToolUse", "Read", map[string]any{"file_path": filepath.Join(h.proj, "main.go")})
	post("/dash/api/cc/sess-1/freeze", map[string]bool{"frozen": false}, h.sv.dashCCFreeze, "sess-1")
	h.want("", "PreToolUse", "Read", map[string]any{"file_path": filepath.Join(h.proj, "main.go")})
	post("/dash/api/cc/halt", map[string]bool{"halt": true}, h.sv.dashCCHalt, "")
	h.want("deny", "PreToolUse", "Bash", map[string]any{"command": "ls"})
	post("/dash/api/cc/halt", map[string]bool{"halt": false}, h.sv.dashCCHalt, "")
	h.want("", "PreToolUse", "Bash", map[string]any{"command": "ls"})
	h.want("", "SessionEnd", "", nil)

	// the registry: one session, its pane, its counts; the shell command shown only as its program
	w := httptest.NewRecorder()
	h.sv.dashCC(w, httptest.NewRequest("GET", "/dash/api/cc", nil))
	var j struct {
		Sessions []ccSession `json:"sessions"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &j)
	if len(j.Sessions) != 1 || j.Sessions[0].Pane != "pane-7" || !j.Sessions[0].Ended || j.Sessions[0].Refused != 2 || j.Sessions[0].Allowed != 3 {
		t.Fatalf("registry: %+v", j.Sessions)
	}
	if strings.Contains(w.Body.String(), "abc123") || strings.Contains(w.Body.String(), "example.com") {
		t.Fatalf("the dashboard must show a shell command's program only: %s", w.Body.String())
	}

	// the audit log: start/end, freezes and refusals; never a command or a secret in it
	raw, _ := os.ReadFile(h.audit)
	for _, bad := range []string{"abc123", "SECRET_TOKEN", "curl https"} {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("audit log contains %q", bad)
		}
	}
	for _, want := range []string{`"event":"cc_freeze"`, `"event":"cc_halt"`, `"rule":"dashboard.freeze"`, `"rule":"dashboard.halt"`, `"what":"end"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("audit log lacks %s", want)
		}
	}
	if _, err := audit.Verify(h.audit); err != nil {
		t.Fatal(err)
	}
}

func TestProgramShowsOnlyTheCommandName(t *testing.T) {
	for in, want := range map[string]string{"FOO=1 BAR=2 /usr/bin/python3 x.py --key s": "python3", "  ls -la": "ls", "": ""} {
		if got := program(in); got != want {
			t.Fatalf("program(%q) = %q, want %q", in, got, want)
		}
	}
}
