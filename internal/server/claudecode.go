package server

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/joakimeriksson/sluss/gate"
	"github.com/joakimeriksson/sluss/internal/audit"
	"github.com/joakimeriksson/sluss/internal/procs"
	"github.com/joakimeriksson/sluss/internal/sandbox"
)

// Claude Code on this computer. Every session's hooks call `sluss hook`, which forwards the event here over the
// agent socket: session start and end, and every tool call before it runs. The gate keeps a registry of the sessions
// (which project, which herdr pane, what tools they used) and may refuse a tool call:
//   - when the session is frozen, or everything is stopped, from the dashboard;
//   - when the call reads or writes a denied path (sensitive data, keys, the gate's own data and policy);
//   - when it writes a protected path (Claude Code's settings files, so an agent cannot switch its own hooks off).
//
// The gate never answers "allow": a call it does not refuse goes on to the session's own permission rules and
// sandbox. Refusals and session starts and ends go to the audit log (paths and tool names, never content); allowed
// calls are only counted in memory.

const (
	ccMaxSessions = 500
	ccRecent      = 100
)

type ccEvent struct {
	TS      string `json:"ts"`
	Hook    string `json:"hook"`
	Tool    string `json:"tool,omitempty"`
	Target  string `json:"target,omitempty"`
	Refused bool   `json:"refused,omitempty"`
	Rule    string `json:"rule,omitempty"`
	Why     string `json:"why,omitempty"`
}

type ccSession struct {
	ID        string         `json:"id"`
	Cwd       string         `json:"cwd"`
	Pane      string         `json:"pane,omitempty"`
	Workspace string         `json:"herdr_workspace,omitempty"`
	Started   time.Time      `json:"started"`
	Last      time.Time      `json:"last"`
	Ended     bool           `json:"ended,omitempty"`
	Frozen    bool           `json:"frozen,omitempty"`
	Allowed   int            `json:"allowed"`
	Refused   int            `json:"refused"`
	Tools     map[string]int `json:"tools"`
	Recent    []ccEvent      `json:"recent,omitempty"`
	// Kind is which agent this is: "claude-code" (a host session reporting through its hooks, or a box), "codex",
	// "shell" (boxes, from the agent's kind in the config).
	Kind string `json:"kind"`
	// a session in a container (`sluss claude`, `sluss codex`): its container, agent and connections
	Box        string   `json:"box,omitempty"`
	Agent      string   `json:"agent,omitempty"`
	NetAllowed int      `json:"net_allowed,omitempty"`
	NetRefused int      `json:"net_refused,omitempty"`
	Grants     []string `json:"grants,omitempty"` // what the person allowed this session beyond the agent's list
	// a free box (the agent is root and may install): the image it started from, whether that was what an earlier
	// session saved, and, once it has ended, what it changed and whether that was saved
	With    []string            `json:"with,omitempty"` // the other folders in the box: "/projects/x (read-write) = /Users/…/x"
	Free    bool                `json:"free,omitempty"`
	Git     []string            `json:"git,omitempty"`   // the repository lists: "read github.com/contiki-ng/*", "write …"
	Given   []givenFile         `json:"given,omitempty"` // files in its /inbox now
	User    string              `json:"user,omitempty"`
	Image   string              `json:"image,omitempty"`
	Resumed bool                `json:"resumed,omitempty"`
	Saving  bool                `json:"saving,omitempty"`
	Save    *sandbox.SaveReport `json:"save,omitempty"`
	// what runs in the box and what it uses (usage.go); Usage is the brief view the session list is sent
	usage *procs.Tracker
	Usage *procs.View `json:"usage,omitempty"`
}

// ccHookReq is what `sluss hook` sends: the hook's input as Claude Code gave it (minus large fields) and the
// herdr pane the session runs in, if any.
type ccHookReq struct {
	Input struct {
		SessionID string         `json:"session_id"`
		Cwd       string         `json:"cwd"`
		Event     string         `json:"hook_event_name"`
		Tool      string         `json:"tool_name"`
		ToolInput map[string]any `json:"tool_input"`
		Source    string         `json:"source"`
		Reason    string         `json:"reason"`
	} `json:"input"`
	Pane      string `json:"pane"`
	Workspace string `json:"herdr_workspace"`
}

// ccPaths is the gate's path rules for Claude Code, resolved once.
type ccPaths struct {
	deny, protect []string
}

func (s *Server) ccRules() ccPaths {
	s.ccOnce.Do(func() {
		home, _ := os.UserHomeDir()
		deny := append(append([]string{s.cfg.DataDir}, s.extDenied()...), s.cfg.ClaudeCode.DenyPaths...)
		protect := append([]string{
			filepath.Join(home, ".claude", "settings.json"),
			filepath.Join(home, ".claude", "settings.local.json"),
			filepath.Join(home, ".claude", "hooks"),
			"/Library/Application Support/ClaudeCode",
		}, s.cfg.ClaudeCode.ProtectPaths...)
		for _, p := range deny {
			if p != "" {
				s.ccPaths.deny = append(s.ccPaths.deny, resolve(p))
			}
		}
		for _, p := range protect {
			s.ccPaths.protect = append(s.ccPaths.protect, resolve(p))
		}
	})
	return s.ccPaths
}

// resolve makes p absolute, clean and free of symbolic links as far as it exists (a file that does not exist yet is
// resolved through its nearest existing parent), so a link cannot lead a tool into a denied folder.
func resolve(p string) string {
	p = filepath.Clean(p)
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	dir, base := filepath.Split(p)
	if dir == "" || filepath.Clean(dir) == p {
		return p
	}
	return filepath.Join(resolve(filepath.Clean(dir)), base)
}

func inside(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// projectSettings: a project's own Claude Code settings may also switch hooks off or allow tools.
func projectSettings(p string) bool {
	dir, base := filepath.Split(p)
	return filepath.Base(filepath.Clean(dir)) == ".claude" && (base == "settings.json" || base == "settings.local.json")
}

var writeTools = map[string]bool{"Write": true, "Edit": true, "MultiEdit": true, "NotebookEdit": true}

// ccCheck decides a tool call. It returns the refusal's rule and reason, or "" when the gate does not refuse it.
func (s *Server) ccCheck(tool string, in map[string]any, cwd string) (rule, why, target string) {
	str := func(k string) string { v, _ := in[k].(string); return v }
	rules := s.ccRules()
	var paths []string
	for _, k := range []string{"file_path", "notebook_path", "path"} {
		if v := str(k); v != "" {
			paths = append(paths, v)
		}
	}
	if tool == "Glob" && filepath.IsAbs(str("pattern")) {
		paths = append(paths, globRoot(str("pattern")))
	}
	home, _ := os.UserHomeDir()
	for _, raw := range paths {
		p := raw
		if strings.HasPrefix(p, "~/") {
			p = filepath.Join(home, p[2:])
		} else if !filepath.IsAbs(p) {
			p = filepath.Join(cwd, p)
		}
		p = resolve(p)
		if target == "" {
			target = p
		}
		for _, d := range rules.deny {
			if inside(d, p) {
				return "claude_code.deny_paths", "the gate refuses every tool inside " + d, p
			}
		}
		if writeTools[tool] {
			for _, d := range rules.protect {
				if inside(d, p) {
					return "claude_code.protect_paths", "the gate refuses writes to " + d + " (it keeps Claude Code's hooks and settings in place)", p
				}
			}
			if projectSettings(p) {
				return "claude_code.protect_paths", "the gate refuses writes to a project's Claude Code settings", p
			}
		}
	}
	if cmd := str("command"); cmd != "" {
		target = program(cmd)
		// A shell command is sandboxed by the session; this only catches a denied folder written out in it.
		for _, d := range rules.deny {
			forms := []string{d}
			if rel, err := filepath.Rel(home, d); home != "" && err == nil && !strings.HasPrefix(rel, "..") && rel != "." {
				forms = append(forms, "~/"+rel, "$HOME/"+rel, "${HOME}/"+rel)
			}
			for _, f := range forms {
				if strings.Contains(cmd, f) {
					return "claude_code.deny_paths", "the command names " + d + ", where the gate refuses every tool", target
				}
			}
		}
	}
	if u := str("url"); u != "" && target == "" {
		if pu, err := url.Parse(u); err == nil {
			target = pu.Host
		}
	}
	return "", "", target
}

// globRoot is the folder part of an absolute glob pattern before its first wildcard.
func globRoot(pat string) string {
	i := strings.IndexAny(pat, "*?[{")
	if i < 0 {
		return pat
	}
	return filepath.Dir(pat[:i] + "x")
}

// program is the first word of a shell command (what is shown and logged: never the rest, which may hold secrets).
func program(cmd string) string {
	f := strings.Fields(cmd)
	for len(f) > 0 && strings.Contains(f[0], "=") { // FOO=bar cmd
		f = f[1:]
	}
	if len(f) == 0 {
		return ""
	}
	return filepath.Base(f[0])
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// ccHook (agent socket): one hook event from a Claude Code session.
func (s *Server) ccHook(w http.ResponseWriter, r *http.Request) {
	var req ccHookReq
	if err := decode(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	in := req.Input
	if in.SessionID == "" || in.Event == "" {
		writeJSON(w, 400, map[string]string{"error": "session_id and hook_event_name are required"})
		return
	}
	id := clip(in.SessionID, 80)
	now := time.Now()
	s.ccMu.Lock()
	se := s.cc[id]
	if se == nil {
		s.ccEvict()
		se = &ccSession{ID: id, Kind: "claude-code", Cwd: clip(in.Cwd, 400), Pane: clip(req.Pane, 80), Workspace: clip(req.Workspace, 80),
			Started: now, Tools: map[string]int{}}
		s.cc[id] = se
	}
	se.Last = now
	if req.Pane != "" {
		se.Pane = clip(req.Pane, 80)
	}
	halted, frozen, cwd, pane := s.ccHalt, se.Frozen, se.Cwd, se.Pane
	s.ccMu.Unlock()

	ev := ccEvent{TS: now.UTC().Format(time.RFC3339), Hook: clip(in.Event, 40), Tool: clip(in.Tool, 120)}
	var entry audit.Entry
	switch in.Event {
	case "SessionStart", "SessionEnd":
		entry = audit.Entry{"event": "cc_session", "cc_session": id, "what": strings.ToLower(strings.TrimPrefix(in.Event, "Session")),
			"cwd": cwd, "pane": pane, "source": clip(in.Source+in.Reason, 40)}
	case "PreToolUse":
		switch {
		case halted:
			ev.Refused, ev.Rule, ev.Why = true, "dashboard.halt", "every Claude Code session is stopped in the sluss dashboard"
		case frozen:
			ev.Refused, ev.Rule, ev.Why = true, "dashboard.freeze", "this session is frozen in the sluss dashboard"
		}
		rule, why, target := s.ccCheck(in.Tool, in.ToolInput, in.Cwd)
		ev.Target = clip(target, 400)
		if !ev.Refused && rule != "" {
			ev.Refused, ev.Rule, ev.Why = true, rule, why
		}
		if !ev.Refused {
			hev := gate.HookEvent{Session: id, Tool: in.Tool, Cwd: cwd, Pane: pane, Target: target, Input: in.ToolInput}
			if name, err := s.extCheck(func(e gate.Extension) error {
				if c, ok := e.(gate.HookChecker); ok {
					return c.CheckHook(hev)
				}
				return nil
			}); err != nil {
				ev.Refused, ev.Rule, ev.Why = true, "ext."+name, err.Error()
			}
		}
		if ev.Refused {
			entry = audit.Entry{"event": "cc_tool", "cc_session": id, "tool": ev.Tool, "target": ev.Target, "allowed": false,
				"rule": ev.Rule, "why": clip(ev.Why, 300), "pane": pane}
		}
	}
	if entry != nil && !s.audit(w, entry) {
		return
	}

	s.ccMu.Lock()
	if in.Event == "SessionEnd" {
		se.Ended = true
	}
	if in.Event == "PreToolUse" {
		se.Tools[ev.Tool]++
		if ev.Refused {
			se.Refused++
		} else {
			se.Allowed++
		}
	}
	se.Recent = append(se.Recent, ev)
	if len(se.Recent) > ccRecent {
		se.Recent = se.Recent[len(se.Recent)-ccRecent:]
	}
	s.ccMu.Unlock()

	if ev.Refused {
		writeJSON(w, 200, map[string]string{"decision": "deny", "rule": ev.Rule, "reason": "sluss: " + ev.Why})
		return
	}
	writeJSON(w, 200, map[string]string{"decision": ""})
}

// ccEvict drops the oldest ended sessions (then the oldest ones) beyond ccMaxSessions. Called with ccMu held.
func (s *Server) ccEvict() {
	if len(s.cc) < ccMaxSessions {
		return
	}
	all := make([]*ccSession, 0, len(s.cc))
	for _, x := range s.cc {
		all = append(all, x)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Ended != all[j].Ended {
			return all[i].Ended
		}
		return all[i].Last.Before(all[j].Last)
	})
	for _, x := range all[:len(all)-ccMaxSessions+1] {
		delete(s.cc, x.ID)
	}
}

// ---------- dashboard ----------

func (s *Server) dashCC(w http.ResponseWriter, r *http.Request) {
	rules := s.ccRules()
	s.ccMu.Lock()
	out := make([]ccSession, 0, len(s.cc))
	for _, x := range s.cc {
		c := *x
		c.Tools = map[string]int{}
		for k, v := range x.Tools {
			c.Tools[k] = v
		}
		c.Recent = append([]ccEvent(nil), x.Recent...)
		c.Given = append([]givenFile(nil), x.Given...)
		if x.usage != nil {
			v := x.usage.Brief(brief)
			c.Usage = &v
		}
		if b := s.ccBoxes[x.ID]; b != nil {
			c.Grants = append(b.grants.List(), sortedTrue(b.repos)...)
		}
		out = append(out, c)
	}
	halt := s.ccHalt
	pkgs, asks := s.packageList(), s.pendingAsks()
	s.ccMu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	writeJSON(w, 200, map[string]any{"sessions": out, "halt": halt, "deny_paths": rules.deny, "protect_paths": rules.protect,
		"packages": pkgs, "asks": asks, "mail": map[string]any{"peers": s.mailHub().Peers(), "recent": s.mailHub().Recent()}})
}

func (s *Server) dashCCFreeze(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Frozen bool `json:"frozen"`
	}
	if err := decode(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	id := r.PathValue("id")
	s.ccMu.Lock()
	se := s.cc[id]
	s.ccMu.Unlock()
	if se == nil {
		writeJSON(w, 404, map[string]string{"error": "no such Claude Code session"})
		return
	}
	if !s.audit(w, audit.Entry{"event": "cc_freeze", "cc_session": id, "frozen": req.Frozen, "by": "dashboard"}) {
		return
	}
	s.ccMu.Lock()
	se.Frozen = req.Frozen
	b := s.ccBoxes[id]
	s.ccMu.Unlock()
	if b != nil && req.Frozen {
		b.conns.CloseAll() // a container's open connections too, not only new ones
	}
	writeJSON(w, 200, map[string]bool{"frozen": req.Frozen})
}

func (s *Server) dashCCHalt(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Halt bool `json:"halt"`
	}
	if err := decode(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if !s.audit(w, audit.Entry{"event": "cc_halt", "halt": req.Halt, "by": "dashboard"}) {
		return
	}
	s.ccMu.Lock()
	s.ccHalt = req.Halt
	var boxes []*ccBox
	for _, b := range s.ccBoxes {
		boxes = append(boxes, b)
	}
	s.ccMu.Unlock()
	if req.Halt {
		for _, b := range boxes {
			b.conns.CloseAll()
		}
	}
	writeJSON(w, 200, map[string]bool{"halt": req.Halt})
}
