package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/joakimeriksson/sluss/internal/audit"
	"github.com/joakimeriksson/sluss/internal/sandbox"
)

// The project folder is shared with the host, and some files in it are run or obeyed by tools on the host: git's
// config (core.fsmonitor, core.hooksPath run commands on a plain `git status`) and hooks, Claude Code's and Codex's
// project settings (hooks, MCP servers), editor tasks, direnv, pre-commit. An agent that could write them would
// get out of its box the next time the person uses the folder. So in a box they are read-only:
//
//   - one that exists is mounted again, read-only, on top of /work; it is then a mount point, so it can be neither
//     written, removed nor renamed. .git itself is mounted again read-write, so it cannot be renamed away and
//     replaced by a .git of the agent's own (git works as usual inside: objects, index, refs, branches).
//   - one that does not exist cannot be mounted without creating it on the host, so it is watched instead: if the
//     agent creates it, sluss moves it out of the project (to <data>/quarantine) within protectEvery, and logs it.
//
// A symbolic link at any of these paths (or on the way to one) refuses the box: mounting it would expose its
// target, which may be outside the project (a link an earlier box left).

var protectedInProject = []string{
	".git/config", ".git/hooks", ".git/modules",
	".claude", ".codex", ".mcp.json",
	".vscode", ".idea", ".envrc", ".pre-commit-config.yaml",
}

var protectEvery = 2 * time.Second

type protectPlan struct {
	mounts  []sandbox.Mount
	missing []string // watched while the box runs
}

// errLink is returned when a protected path is, or goes through, a symbolic link.
var errLink = errors.New("symbolic link")

// lstatInside stats proj/rel without following any symbolic link on the way.
func lstatInside(proj, rel string) (fs.FileInfo, error) {
	cur := proj
	var fi fs.FileInfo
	for _, part := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, part)
		var err error
		if fi, err = os.Lstat(cur); err != nil {
			return nil, err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil, errLink
		}
	}
	return fi, nil
}

// hooksPathInside returns git's core.hooksPath when it is a path inside the project (e.g. .husky), else "".
func hooksPathInside(proj string) string {
	f, err := os.Open(filepath.Join(proj, ".git", "config"))
	if err != nil {
		return ""
	}
	defer f.Close()
	section := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(strings.Fields(line + " ")[0], "[]"))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section != "core" || !strings.EqualFold(strings.TrimSpace(k), "hookspath") {
			continue
		}
		v = strings.TrimSpace(v)
		if u, err := strconv.Unquote(v); err == nil {
			v = u
		}
		if v == "" || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~") {
			return ""
		}
		v = path.Clean(filepath.ToSlash(v))
		if v == "." || v == ".." || strings.HasPrefix(v, "../") {
			return ""
		}
		return v
	}
	return ""
}

// planProtection decides the read-only mounts and the watched paths for a project.
func planProtection(proj string, extra []string) (protectPlan, error) {
	var p protectPlan
	rels := append(append([]string{}, protectedInProject...), extra...)
	if h := hooksPathInside(proj); h != "" {
		rels = append(rels, h)
	}
	gitDir := false
	switch fi, err := lstatInside(proj, ".git"); {
	case errors.Is(err, errLink):
		return p, errors.New(".git in the project is a symbolic link; sluss will not mount it (remove it, or open the folder it points to)")
	case err == nil && fi.IsDir():
		gitDir = true
		p.mounts = append(p.mounts, sandbox.Mount{Rel: ".git"})
	}
	seen := map[string]bool{}
	for _, rel := range rels {
		rel = path.Clean(rel)
		if seen[rel] || rel == "." || strings.HasPrefix(rel, "../") || path.IsAbs(rel) {
			continue
		}
		seen[rel] = true
		if strings.HasPrefix(rel, ".git/") && !gitDir {
			continue // no .git folder (none, or a worktree's .git file): git's own files are not in the project
		}
		_, err := lstatInside(proj, rel)
		switch {
		case errors.Is(err, errLink):
			return p, fmt.Errorf("%s in the project is (or goes through) a symbolic link; sluss will not start a box with it "+
				"(it may have been left by an earlier box): remove it", rel)
		case errors.Is(err, fs.ErrNotExist):
			p.missing = append(p.missing, rel)
		case err != nil:
			return p, fmt.Errorf("%s in the project: %v", rel, err)
		default:
			p.mounts = append(p.mounts, sandbox.Mount{Rel: rel, ReadOnly: true})
		}
	}
	// parents before what is inside them (.git before .git/config)
	sort.SliceStable(p.mounts, func(i, j int) bool {
		return strings.Count(p.mounts[i].Rel, "/") < strings.Count(p.mounts[j].Rel, "/")
	})
	return p, nil
}

// watchProtected moves any watched path the box creates out of the project, until ctx ends, then looks once more.
func (s *Server) watchProtected(ctx context.Context, id, proj string, missing []string) {
	if len(missing) == 0 {
		return
	}
	t := time.NewTicker(protectEvery)
	defer t.Stop()
	for {
		s.sweepProtected(id, proj, missing)
		select {
		case <-ctx.Done():
			s.sweepProtected(id, proj, missing)
			return
		case <-t.C:
		}
	}
}

func (s *Server) sweepProtected(id, proj string, missing []string) {
	for _, rel := range missing {
		src := filepath.Join(proj, filepath.FromSlash(rel))
		if _, err := os.Lstat(src); err != nil {
			continue
		}
		dir := filepath.Join(s.cfg.DataDir, "quarantine", id)
		dst := filepath.Join(dir, strings.ReplaceAll(rel, "/", "_")+"."+strconv.FormatInt(time.Now().UnixNano(), 10))
		err := os.MkdirAll(dir, 0o700)
		if err == nil {
			err = os.Rename(src, dst)
		}
		e := audit.Entry{"event": "cc_protect", "cc_session": id, "path": rel, "cwd": proj, "allowed": false,
			"why": "created in a box: host tools would run or obey it"}
		if err != nil {
			e["what"], e["error"] = "could not move it out of the project", clip(err.Error(), 200)
		} else {
			e["what"], e["moved_to"] = "moved out of the project", dst
		}
		_ = s.log.Write(e)
		s.noteProtect(id, rel, err == nil)
	}
}

// noteProtect shows a quarantine in the session's trace in the dashboard.
func (s *Server) noteProtect(id, rel string, moved bool) {
	s.ccMu.Lock()
	defer s.ccMu.Unlock()
	se, ok := s.cc[id]
	if !ok {
		return
	}
	why := "created in the box: moved to sluss's quarantine"
	if !moved {
		why = "created in the box: could NOT be moved, remove it before using the folder"
	}
	se.Recent = append(se.Recent, ccEvent{TS: time.Now().UTC().Format(time.RFC3339), Hook: "protect", Target: rel,
		Refused: true, Why: why})
	if len(se.Recent) > ccRecent {
		se.Recent = se.Recent[len(se.Recent)-ccRecent:]
	}
}
