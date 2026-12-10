package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/agents"
	"github.com/joakimeriksson/sluss/internal/config"
	"github.com/joakimeriksson/sluss/internal/egress"
	"github.com/joakimeriksson/sluss/internal/sandbox"
)

type fakeBoxes struct {
	mu       sync.Mutex
	specs    []sandbox.Spec
	guard    func() error
	onEgress func(egress.Event)
	grants   *egress.Grants
	mcp      func() (net.Conn, error)
	route    func(string) (net.Conn, error)
	fw       *egress.Firewall
	stopped  chan string
}

func (f *fakeBoxes) start(ctx context.Context, a config.Agent, spec sandbox.Spec, route func(string) (net.Conn, error),
	onEgress func(egress.Event), guard func() error, conns *agents.ConnSet) (string, func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.specs = append(f.specs, spec)
	f.guard, f.onEgress, f.route = guard, onEgress, route
	f.mcp = func() (net.Conn, error) { return route(agents.MCPTarget) }
	name := "sluss-box-test"
	var once sync.Once
	return name, func() { once.Do(func() { f.stopped <- name }) }, nil
}

func boxHarness(t *testing.T) (*ccHarness, *fakeBoxes) {
	h := newCC(t)
	h.sv.cfg.Agents = map[string]config.Agent{"claude-dev": {Kind: "claude-code", Driver: "docker", Image: "img",
		StateVolume: "vol", Pids: 1024}}
	f := &fakeBoxes{stopped: make(chan string, 4)}
	h.sv.StartBox = f.start
	h.sv.BoxExec = func(context.Context, string, string, string, []string) ([]byte, error) {
		return nil, errors.New("no box runtime in tests")
	}
	h.sv.Firewall = func(fw *egress.Firewall) {
		f.mu.Lock()
		f.fw, f.grants = fw, fw.Granted
		f.mu.Unlock()
	}
	return h, f
}

// open starts `sluss claude` against the harness: it returns the first line and a cancel that ends the session.
func (h *ccHarness) open(agent, project string, allow ...string) (map[string]any, int, context.CancelFunc) {
	return h.open2(agent, project, allow, nil)
}

// open2 is open with allow packages (-pkg) too.
func (h *ccHarness) open2(agent, project string, allow, pkgs []string) (map[string]any, int, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	body, _ := json.Marshal(map[string]any{"agent": agent, "project": project, "pane": "p3", "allow": allow, "packages": pkgs})
	req, _ := http.NewRequestWithContext(ctx, "POST", h.url+"/v1/cc/box", bytes.NewReader(body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	var first map[string]any
	line, _ := bufio.NewReader(resp.Body).ReadBytes('\n')
	_ = json.Unmarshal(line, &first)
	return first, resp.StatusCode, func() { cancel(); resp.Body.Close() }
}

func TestClaudeBoxRefusesFoldersItMustNotMount(t *testing.T) {
	h, f := boxHarness(t)
	work := filepath.Join(h.home, "work")
	for _, p := range []string{
		h.home,                           // the home folder itself
		filepath.Join(h.home, ".claude"), // hidden
		filepath.Join(h.secret, "sub"),   // inside a denied folder
		work,                             // holds a denied folder
		h.data,                           // the gate's own data
	} {
		_ = os.MkdirAll(p, 0o700)
		first, code, done := h.open("claude-dev", p)
		done()
		if code != 403 || first["refused"] == nil {
			t.Fatalf("%s: HTTP %d %v, want a refusal", p, code, first)
		}
	}
	if _, code, done := h.open("no-such-agent", h.proj); code != 400 {
		t.Fatalf("an agent that is not interactive: HTTP %d", code)
	} else {
		done()
	}
	if len(f.specs) != 0 {
		t.Fatalf("no container may start for a refused folder: %v", f.specs)
	}
}

func TestClaudeBoxGrants(t *testing.T) {
	h, f := boxHarness(t)
	if _, code, done := h.open("claude-dev", h.proj, "127.0.0.1:11434"); code != 400 {
		t.Fatalf("-allow of this computer: HTTP %d, want 400", code)
	} else {
		done()
	}
	if len(f.specs) != 0 {
		t.Fatal("no container may start with a refused -allow")
	}
	first, code, done := h.open("claude-dev", h.proj, "10.0.0.5:22", "pypi.example.org")
	defer done()
	if code != 200 {
		t.Fatalf("HTTP %d %v", code, first)
	}
	id, _ := first["session"].(string)
	if got := strings.Join(f.grants.List(), " "); got != "10.0.0.5:22 pypi.example.org:443" {
		t.Fatalf("grants from -allow: %q", got)
	}
	grant := func(entry string, remove bool) (int, string) {
		b, _ := json.Marshal(map[string]any{"entry": entry, "remove": remove})
		req := httptest.NewRequest("POST", "/dash/api/cc/"+id+"/grant", bytes.NewReader(b))
		req.SetPathValue("id", id)
		w := httptest.NewRecorder()
		h.sv.dashCCGrant(w, req)
		return w.Code, w.Body.String()
	}
	if code, body := grant("192.168.1.7:1883", false); code != 200 || !strings.Contains(body, "192.168.1.7:1883") {
		t.Fatalf("grant: %d %s", code, body)
	}
	if code, _ := grant("169.254.169.254:80", false); code != 400 {
		t.Fatalf("the metadata service must never be grantable: %d", code)
	}
	if code, _ := grant("10.0.0.5:22", true); code != 200 {
		t.Fatalf("remove: %d", code)
	}
	if got := strings.Join(f.grants.List(), " "); got != "192.168.1.7:1883 pypi.example.org:443" {
		t.Fatalf("after grant and remove: %q", got)
	}
	w := httptest.NewRecorder()
	h.sv.dashCC(w, httptest.NewRequest("GET", "/dash/api/cc", nil))
	if !strings.Contains(w.Body.String(), `"grants":["192.168.1.7:1883","pypi.example.org:443"]`) {
		t.Fatalf("the dashboard must show the session's grants: %s", w.Body.String())
	}
	raw, _ := os.ReadFile(h.audit)
	for _, want := range []string{`"by":"sluss claude -allow"`, `"target":"10.0.0.5:22"`, `"by":"dashboard"`,
		`"target":"192.168.1.7:1883"`, `"granted":false`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("audit log lacks %s", want)
		}
	}
}

func TestClaudeBoxLifecycleFreezeAndStop(t *testing.T) {
	h, f := boxHarness(t)
	first, code, done := h.open("claude-dev", h.proj)
	if code != 200 || first["box"] != "sluss-box-test" {
		t.Fatalf("HTTP %d %v", code, first)
	}
	id, _ := first["session"].(string)
	if spec := f.specs[0]; spec.Workspace != h.proj || spec.Pids != 1024 || !strings.HasPrefix(spec.StateVolume, "vol-") || spec.StateVolume != "vol-"+projectHash(h.proj) {
		t.Fatalf("spec %+v: only the project folder, the agent's home volume and limits", spec)
	}
	if err := f.guard(); err != nil {
		t.Fatalf("a running session may connect: %v", err)
	}
	f.onEgress(egress.Event{Host: "api.anthropic.com", Port: 443, Allowed: true, Why: "on the list"})
	f.onEgress(egress.Event{Host: "evil.example", Port: 443, Allowed: false, Why: "not on the list"})

	freeze := func(on bool) {
		b, _ := json.Marshal(map[string]bool{"frozen": on})
		req := httptest.NewRequest("POST", "/dash/api/cc/"+id+"/freeze", bytes.NewReader(b))
		req.SetPathValue("id", id)
		w := httptest.NewRecorder()
		h.sv.dashCCFreeze(w, req)
		if w.Code != 200 {
			t.Fatalf("freeze: %d %s", w.Code, w.Body.String())
		}
	}
	freeze(true)
	if err := f.guard(); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("a frozen session must get no network: %v", err)
	}
	freeze(false)
	if err := f.guard(); err != nil {
		t.Fatalf("released: %v", err)
	}

	w := httptest.NewRecorder()
	h.sv.dashCC(w, httptest.NewRequest("GET", "/dash/api/cc", nil))
	var j struct {
		Sessions []ccSession `json:"sessions"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &j)
	if len(j.Sessions) != 1 || j.Sessions[0].Box == "" || j.Sessions[0].NetAllowed != 1 || j.Sessions[0].NetRefused != 1 || j.Sessions[0].Pane != "p3" {
		t.Fatalf("registry: %+v", j.Sessions)
	}

	// the dashboard's stop removes the container and ends the session
	req := httptest.NewRequest("POST", "/dash/api/cc/"+id+"/stop", nil)
	req.SetPathValue("id", id)
	sw := httptest.NewRecorder()
	h.sv.dashCCStop(sw, req)
	select {
	case <-f.stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("the container was not removed")
	}
	done()

	// a second session: ending `sluss claude` removes its container
	_, _, done2 := h.open("claude-dev", h.proj)
	done2()
	select {
	case <-f.stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("the container outlived sluss claude")
	}
	raw, _ := os.ReadFile(h.audit)
	for _, want := range []string{`"event":"egress"`, `"host":"evil.example"`, `"event":"cc_stop"`, `"box":"sluss-box-test"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("audit log lacks %s", want)
		}
	}
}
