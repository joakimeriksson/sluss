package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExampleConfigVerifies(t *testing.T) {
	c, err := Load("../../sluss.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Rules(); err != nil {
		t.Fatal(err)
	}
	if !c.Agents["claude"].IsTransparent() {
		t.Fatal("transparent networking is on unless switched off")
	}
}

func TestVerifyRefuses(t *testing.T) {
	no := false
	for name, c := range map[string]Config{
		"no socket": {DataDir: "/d"},
		"dashboard not loopback": {Socket: "/s", DataDir: "/d", Dashboard: struct {
			Addr string `json:"addr"`
		}{"0.0.0.0:1"}},
		"bad policy":  {Socket: "/s", DataDir: "/d", Network: Network{Policy: "maybe"}},
		"bad pattern": {Socket: "/s", DataDir: "/d", Network: Network{Rules: map[string]Rule{"x": {Allow: []string{"a*b.com"}}}}},
		"unknown inject": {Socket: "/s", DataDir: "/d", Network: Network{Rules: map[string]Rule{
			"x": {Allow: []string{"api.github.com"}, Inject: []string{"NOPE"}}}}},
		"inject everywhere": {Socket: "/s", DataDir: "/d", Secrets: map[string]Secret{"T": {Env: "T"}},
			Network: Network{Rules: map[string]Rule{"x": {Allow: []string{"*"}, Inject: []string{"T"}}}}},
		"secret two sources": {Socket: "/s", DataDir: "/d", Secrets: map[string]Secret{"T": {Env: "T", Keychain: "t"}}},
		"secret bad name":    {Socket: "/s", DataDir: "/d", Secrets: map[string]Secret{"t-x": {Env: "T"}}},
		"apple without transparent": {Socket: "/s", DataDir: "/d", Agents: map[string]Agent{"a": {Kind: "claude-code",
			Driver: "apple-container", Image: "i", StateVolume: "v", Transparent: &no}}},
		"unknown service": {Socket: "/s", DataDir: "/d", Agents: map[string]Agent{"a": {Kind: "claude-code",
			Driver: "docker", Image: "i", StateVolume: "v", Services: []string{"gemini"}}}},
		"chatgpt for claude": {Socket: "/s", DataDir: "/d", Agents: map[string]Agent{"a": {Kind: "claude-code",
			Driver: "docker", Image: "i", StateVolume: "v", Services: []string{"chatgpt"}}}},
		"default for unknown command": {Socket: "/s", DataDir: "/d", DefaultAgents: map[string]string{"gemini": "x"}},
		"default to missing agent":    {Socket: "/s", DataDir: "/d", DefaultAgents: map[string]string{"claude": "nope"}},
		"default of the wrong kind": {Socket: "/s", DataDir: "/d", DefaultAgents: map[string]string{"claude": "a"},
			Agents: map[string]Agent{"a": {Kind: "codex", Driver: "docker", Image: "i", StateVolume: "v"}}},
		"bad git pattern": {Socket: "/s", DataDir: "/d", Git: Git{Read: []string{"github.com/../x"}}},
		"bad agent git": {Socket: "/s", DataDir: "/d", Agents: map[string]Agent{"a": {Kind: "claude-code", Driver: "docker",
			Image: "i", StateVolume: "v", Git: Git{Write: []string{"nohost"}}}}},
		"protect outside":    {Socket: "/s", DataDir: "/d", ProtectInProject: []string{"../x"}},
		"relative project":   {Socket: "/s", DataDir: "/d", Projects: map[string]Project{"work/x": {}}},
		"relative with":      {Socket: "/s", DataDir: "/d", Projects: map[string]Project{"/w/x": {With: []string{"csim:ro"}}}},
		"protect absolute":   {Socket: "/s", DataDir: "/d", ProtectInProject: []string{"/etc"}},
		"relative deny path": {Socket: "/s", DataDir: "/d", ClaudeCode: ClaudeCode{DenyPaths: []string{"x"}}},
	} {
		if err := c.Verify(); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

func TestDefaultAgent(t *testing.T) {
	c := Config{DefaultAgents: map[string]string{"claude": "claude-vm"}}
	for cmd, want := range map[string]string{"claude": "claude-vm", "codex": "codex", "run": "shell"} {
		if got := c.DefaultAgent(cmd); got != want {
			t.Errorf("%s: %q, want %q", cmd, got, want)
		}
	}
}

func TestWorkspaceOK(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	t.Setenv("HOME", home)
	data := filepath.Join(home, "data")
	for _, d := range []string{"work/p", ".ssh/x", "Library/y", "data/z"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := WorkspaceOK(filepath.Join(home, "work", "p"), data); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{home, filepath.Join(home, ".ssh", "x"), filepath.Join(home, "Library", "y"),
		filepath.Join(home, "data", "z"), home + "/../"} {
		if err := WorkspaceOK(bad, data); err == nil {
			t.Errorf("%s: allowed", bad)
		} else if strings.Contains(err.Error(), "%!") {
			t.Error(err)
		}
	}
}
