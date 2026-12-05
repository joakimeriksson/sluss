package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/joakimeriksson/sluss/internal/config"
	"github.com/joakimeriksson/sluss/internal/sandbox"
)

// openWith is open with -with folders.
func (h *ccHarness) openWith(agent, project string, with []string) (map[string]any, int, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	body, _ := json.Marshal(map[string]any{"agent": agent, "project": project, "with": with})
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

// A project's other repositories: from the config and -with, each at /projects/<name>, read-write ones protected
// like the project, read-only ones entirely; the agent is told where they are.
func TestBoxWithFolders(t *testing.T) {
	h, f := boxHarness(t)
	work := filepath.Join(h.home, "work")
	csim, sdk, other := filepath.Join(work, "csim"), filepath.Join(work, "nrf sdk"), filepath.Join(work, "other", "csim")
	for _, d := range []string{filepath.Join(csim, ".git", "hooks"), sdk, other} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(csim, ".git", "config"), []byte("[core]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.sv.cfg.Projects = map[string]config.Project{h.proj: {With: []string{csim}}}

	first, code, done := h.openWith("claude-dev", h.proj, []string{sdk + ":ro", other, csim + ":ro"})
	if code != 200 {
		t.Fatalf("HTTP %d %v", code, first)
	}
	done()
	<-f.stopped
	sp := f.specs[0]
	if len(sp.Folders) != 4 || sp.Folders[3].Target != sandbox.InboxTarget { // the inbox comes last, in every box
		t.Fatalf("folders: %+v", sp.Folders)
	}
	c, s, o := sp.Folders[0], sp.Folders[1], sp.Folders[2]
	if c.Name != "csim" || c.ReadOnly || c.Host != csim { // config's read-write wins over -with's :ro
		t.Errorf("csim: %+v", c)
	}
	if s.Name != "nrf-sdk" || !s.ReadOnly || len(s.Mounts) != 0 {
		t.Errorf("sdk: %+v", s)
	}
	if o.Name != "csim-2" || o.ReadOnly {
		t.Errorf("other csim: %+v", o)
	}
	rels := []string{}
	for _, m := range c.Mounts {
		rels = append(rels, m.Rel)
	}
	if !slices.Contains(rels, ".git") || !slices.Contains(rels, ".git/config") || !slices.Contains(rels, ".git/hooks") {
		t.Errorf("csim is not protected: %v", rels)
	}
	args := strings.Join(sandbox.DockerArgs("n", sp), " ")
	for _, want := range []string{"src=" + csim + ",dst=/projects/csim ", "dst=/projects/csim/.git/config,readonly",
		"dst=/projects/nrf-sdk,readonly"} {
		if !strings.Contains(args+" ", want) {
			t.Errorf("docker args lack %q: %s", want, args)
		}
	}
	cmd, _ := first["command"].([]any)
	if len(cmd) < 2 || !strings.Contains(cmd[len(cmd)-1].(string), "/projects/csim (read-write) = "+csim) {
		t.Errorf("the agent is not told: %v", cmd)
	}
	if env, _ := first["env"].(map[string]any); !strings.Contains(env["SLUSS_PROJECTS"].(string), "nrf-sdk=/projects/nrf-sdk:ro") {
		t.Errorf("env: %v", env)
	}

	// refused: inside the project, a folder holding the project, a denied folder, the home folder
	for _, bad := range []string{filepath.Join(h.proj, ".claude"), work, h.secret, h.home, filepath.Join(work, "missing")} {
		first, code, done := h.openWith("claude-dev", h.proj, []string{bad})
		done()
		if code != 403 {
			t.Errorf("%s: HTTP %d %v", bad, code, first)
		}
	}
	if len(f.specs) != 1 {
		t.Errorf("a refused box started: %d", len(f.specs))
	}
}

// Every box has the shared folder at /shared (created when missing), read-write unless its agent says ro or off; a
// project inside it gets no /shared, and is still started.
func TestBoxShared(t *testing.T) {
	h, f := boxHarness(t)
	shared := filepath.Join(h.home, "sluss-shared")
	h.sv.cfg.Shared.Dir = shared
	h.sv.cfg.Agents["ro"] = config.Agent{Kind: "codex", Driver: "docker", Image: "img", StateVolume: "v", Shared: "ro"}
	h.sv.cfg.Agents["off"] = config.Agent{Kind: "shell", Driver: "docker", Image: "img", StateVolume: "v", Shared: "off"}

	sharedOf := func(agent, project string) (*sandbox.Folder, map[string]any) {
		t.Helper()
		first, code, done := h.openWith(agent, project, nil)
		if code != 200 {
			t.Fatalf("%s: HTTP %d %v", agent, code, first)
		}
		done()
		<-f.stopped
		f.mu.Lock()
		sp := f.specs[len(f.specs)-1]
		f.mu.Unlock()
		for _, fo := range sp.Folders {
			if fo.Target == sandbox.SharedTarget {
				return &fo, first
			}
		}
		return nil, first
	}
	fo, first := sharedOf("claude-dev", h.proj)
	if fo == nil || fo.ReadOnly || fo.Host != shared {
		t.Fatalf("claude-dev: %+v", fo)
	}
	if st, err := os.Stat(shared); err != nil || !st.IsDir() {
		t.Fatal("the shared folder was not created")
	}
	if env, _ := first["env"].(map[string]any); env["SLUSS_SHARED"] != "/shared" {
		t.Errorf("env: %v", env)
	}
	if args := strings.Join(sandbox.DockerArgs("n", f.specs[0]), " "); !strings.Contains(args, "src="+shared+",dst=/shared") {
		t.Errorf("docker args: %s", args)
	}
	if fo, _ := sharedOf("ro", h.proj); fo == nil || !fo.ReadOnly {
		t.Errorf("ro: %+v", fo)
	}
	if fo, _ := sharedOf("off", h.proj); fo != nil {
		t.Errorf("off: %+v", fo)
	}
	inShared := filepath.Join(shared, "p")
	_ = os.MkdirAll(inShared, 0o700)
	fo, first = sharedOf("claude-dev", inShared)
	if fo != nil {
		t.Errorf("a project inside the shared folder got /shared too: %+v", fo)
	}
	if w, _ := first["with"].([]any); len(w) != 2 || !strings.Contains(w[0].(string), "not in this box") {
		t.Errorf("not told: %v", first["with"])
	}
}
