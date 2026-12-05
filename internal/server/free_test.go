package server

import (
	"github.com/joakimeriksson/sluss/internal/agents"
	"strings"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/config"
	"github.com/joakimeriksson/sluss/internal/sandbox"
)

// A free agent's box runs its commands as root and is saved per project and agent; what it changed reaches the
// session (dashboard) and the audit log. A locked agent's box is neither.
func TestFreeBox(t *testing.T) {
	h, f := boxHarness(t)
	h.sv.cfg.Agents["Dev Free"] = config.Agent{Kind: "claude-code", Driver: "docker", Image: "img", StateVolume: "vol2", Free: true}

	first, code, done := h.open("claude-dev", h.proj)
	if code != 200 || first["user"] != sandbox.User {
		t.Fatalf("locked: HTTP %d %v", code, first)
	}
	done()
	<-f.stopped
	if sp := f.specs[0]; sp.Free || sp.SaveAs != "" {
		t.Fatalf("locked agent got a free box: %+v", sp)
	}

	first, code, done = h.open("Dev Free", h.proj)
	if code != 200 || first["user"] != sandbox.Root {
		t.Fatalf("free: HTTP %d %v", code, first)
	}
	cmd, _ := first["command"].([]any)
	if len(cmd) < 4 || cmd[0] != agents.TunnelBin || cmd[1] != "as-root" || cmd[2] != "--" || cmd[3] != "claude" {
		t.Errorf("a free agent is not started through as-root: %v", cmd)
	}
	env, _ := first["env"].(map[string]any)
	if env["IS_SANDBOX"] != "1" {
		t.Errorf("env: %v", env)
	}
	f.mu.Lock()
	sp := f.specs[1]
	f.mu.Unlock()
	want := "sluss-saved/dev-free-" + projectHash(h.proj) + ":latest"
	if !sp.Free || sp.SaveAs != want || sp.Fresh {
		t.Fatalf("free spec: Free %v SaveAs %q Fresh %v", sp.Free, sp.SaveAs, sp.Fresh)
	}
	id, _ := first["session"].(string)
	// what the sandbox reports reaches the session
	sp.OnStart(sandbox.StartInfo{Image: want, Resumed: true, User: sandbox.Root})
	sp.OnSave(sandbox.SaveReport{Image: want, Saved: true, Changed: 42, Added: []string{"openjdk-17-jdk"}})
	h.sv.ccMu.Lock()
	se := h.sv.cc[id]
	ok := se != nil && se.Free && se.Resumed && se.Image == want && se.Save != nil && se.Save.Changed == 42
	h.sv.ccMu.Unlock()
	if !ok {
		t.Fatalf("session: %+v", se)
	}
	done()
	<-f.stopped
	deadline := time.Now().Add(2 * time.Second)
	for {
		b := readFile(t, h.audit)
		if strings.Contains(b, `"event":"cc_save"`) && strings.Contains(b, "openjdk-17-jdk") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no cc_save in the audit log")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSavedImageName(t *testing.T) {
	for agent, want := range map[string]string{"claude-free": "sluss-saved/claude-free-abc:latest", "Dev Free!": "sluss-saved/dev-free-abc:latest",
		"--": "sluss-saved/agent-abc:latest"} {
		if got := savedImage(agent, "abc"); got != want {
			t.Errorf("%q: %q", agent, got)
		}
	}
}
