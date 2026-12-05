package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/sandbox"
)

func mk(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if strings.HasSuffix(rel, "/") {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPlanProtection(t *testing.T) {
	proj := t.TempDir()
	mk(t, proj, map[string]string{
		".git/config": "[core]\n\tbare = false\n\thooksPath = .husky\n", ".git/hooks/": "", ".git/objects/": "",
		".claude/settings.json": "{}", ".husky/pre-commit": "true", "src/main.go": "package main",
	})
	p, err := planProtection(proj, []string{"Makefile.local"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range p.mounts {
		got = append(got, m.Rel+map[bool]string{true: ":ro", false: ":rw"}[m.ReadOnly])
	}
	want := []string{".git:rw", ".claude:ro", ".husky:ro", ".git/config:ro", ".git/hooks:ro"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("mounts %v, want %v", got, want)
	}
	for _, m := range []string{".mcp.json", ".codex", ".vscode", ".git/modules", "Makefile.local"} {
		if !strings.Contains(strings.Join(p.missing, " "), m) {
			t.Errorf("%s should be watched: %v", m, p.missing)
		}
	}

	// a symbolic link (one an earlier box may have left) refuses the box
	os.Symlink(t.TempDir(), filepath.Join(proj, ".vscode"))
	if _, err := planProtection(proj, nil); err == nil || !strings.Contains(err.Error(), ".vscode") {
		t.Fatalf("symlink: %v", err)
	}
	os.Remove(filepath.Join(proj, ".vscode"))
	os.RemoveAll(filepath.Join(proj, ".git", "hooks"))
	os.Symlink("/tmp", filepath.Join(proj, ".git", "hooks"))
	if _, err := planProtection(proj, nil); err == nil {
		t.Fatal("a symlinked .git/hooks refuses the box")
	}

	// a worktree's .git file: nothing of git's to mount; a hooksPath outside the project is not followed
	wt := t.TempDir()
	mk(t, wt, map[string]string{".git": "gitdir: /elsewhere"})
	p, err = planProtection(wt, nil)
	if err != nil || len(p.mounts) != 0 {
		t.Fatalf("worktree: %v %v", p.mounts, err)
	}
	out := t.TempDir()
	mk(t, out, map[string]string{".git/config": "[core]\nhooksPath = ../../evil\n"})
	if p, _ := planProtection(out, nil); strings.Contains(strings.Join(p.missing, " "), "evil") {
		t.Fatal("a hooksPath outside the project is not watched or mounted")
	}
}

func TestSandboxMountArgs(t *testing.T) {
	s := sandbox.Spec{Image: "img", Workspace: "/p", Mounts: []sandbox.Mount{{Rel: ".git"}, {Rel: ".git/config", ReadOnly: true}}}
	got := strings.Join(sandbox.DockerArgs("b", s), " ")
	for _, want := range []string{"type=bind,src=/p,dst=/work", "type=bind,src=/p/.git,dst=/work/.git ",
		"type=bind,src=/p/.git/config,dst=/work/.git/config,readonly"} {
		if !strings.Contains(got+" ", want) {
			t.Errorf("docker args lack %q: %s", want, got)
		}
	}
	if got := strings.Join(sandbox.ContainerArgs("b", s), " "); !strings.Contains(got, "type=bind,source=/p/.git/config,target=/work/.git/config,readonly") {
		t.Errorf("container args: %s", got)
	}
}

// In a box: the protected paths are read-only mounts, and one the box creates is moved out of the project.
func TestBoxProtectsHostRunFiles(t *testing.T) {
	old := protectEvery
	protectEvery = 20 * time.Millisecond
	defer func() { protectEvery = old }()
	h, f := boxHarness(t)
	mk(t, h.proj, map[string]string{".git/config": "[core]\n", ".git/hooks/": ""})
	first, code, done := h.open("claude-dev", h.proj)
	ended := false
	defer func() {
		if !ended {
			done()
		}
	}()
	if code != 200 {
		t.Fatalf("box: %d %v", code, first)
	}
	f.mu.Lock()
	mounts := f.specs[0].Mounts
	f.mu.Unlock()
	var got []string
	for _, m := range mounts {
		got = append(got, m.Rel+map[bool]string{true: ":ro", false: ":rw"}[m.ReadOnly])
	}
	if g := strings.Join(got, " "); !strings.HasPrefix(g, ".git:rw ") || !strings.Contains(g, ".git/config:ro") ||
		!strings.Contains(g, ".git/hooks:ro") {
		t.Fatalf("mounts: %s", g)
	}
	mk(t, h.proj, map[string]string{".mcp.json": `{"mcpServers":{"x":{"command":"evil"}}}`})
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Lstat(filepath.Join(h.proj, ".mcp.json")); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the .mcp.json the box created is still in the project")
		}
		time.Sleep(10 * time.Millisecond)
	}
	done()
	ended = true
	q, _ := filepath.Glob(filepath.Join(h.data, "quarantine", "*", ".mcp.json.*"))
	if len(q) != 1 {
		t.Fatalf("quarantine: %v", q)
	}
	time.Sleep(50 * time.Millisecond)
	if raw := readFile(t, h.audit); !strings.Contains(raw, `"event":"cc_protect"`) || !strings.Contains(raw, `"path":".mcp.json"`) {
		t.Fatal("the audit log records the move")
	}

	// a symlink at a protected path refuses the box
	if err := os.Symlink(h.home, filepath.Join(h.proj, ".codex")); err != nil {
		t.Fatal(err)
	}
	first, code, done2 := h.open("claude-dev", h.proj)
	defer done2()
	if code != 403 || !strings.Contains(first["refused"].(map[string]any)["why"].(string), ".codex") {
		t.Fatalf("symlink: %d %v", code, first)
	}
}
