package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/joakimeriksson/sluss/internal/audit"
	"github.com/joakimeriksson/sluss/internal/config"
	"github.com/joakimeriksson/sluss/internal/egress"
	"github.com/joakimeriksson/sluss/internal/gitrule"
)

// What a person allows a container session beyond its agent's egress list, made easy:
//
//   - packages: named sets of grants ("lab": the broker and the test board), from gate.json's allow_packages or made in
//     the dashboard (kept in the gate's data folder, which no agent can read or write), switched on per session;
//   - questions: when a session tries to reach something it may not, the gate holds that one connection and asks the
//     person (the dashboard, and a dialog): allow for this session, or refuse. No answer within askWait is a
//     refusal, and the gate does not ask about it again for askQuiet; a refusal holds for the rest of the session.
//
// Nothing here can reach what egress.Grantable refuses (this computer, link-local, multicast): those are never asked.

var (
	askWait     = 60 * time.Second // variables so the tests can shorten them
	askQuiet    = 2 * time.Minute
	askCooldown = 30 * time.Second // after the person refuses, every new question in that session is refused at once
)

const maxPending = 4 // questions waiting per session; beyond that, refuse at once

type allowPackage struct {
	Name    string   `json:"name"`
	Entries []string `json:"entries"`
	Source  string   `json:"source"` // "gate.json" or "dashboard"
}

type ccAsk struct {
	ID      string    `json:"id"`
	Session string    `json:"session"`
	Target  string    `json:"target"`
	Targets []string  `json:"targets,omitempty"` // a request from the agent itself (request_access): all of them
	Reason  string    `json:"reason,omitempty"`  // the agent's words, cleaned: shown as the agent's, never trusted
	Cwd     string    `json:"cwd"`
	Pane    string    `json:"pane,omitempty"`
	Since   time.Time `json:"since"`
	done    chan struct{}
	allow   bool
}

func (s *Server) pkgFile() string { return filepath.Join(s.cfg.DataDir, "allow-packages.json") }

// packages loads the packages once: gate.json's, then the dashboard's (which win on a name clash). Call under ccMu.
func (s *Server) packages() map[string]*allowPackage {
	s.pkgOnce.Do(func() {
		s.pkgs = map[string]*allowPackage{}
		for n, entries := range s.cfg.AllowPackages {
			p := &allowPackage{Name: n, Source: "gate.json"}
			for _, e := range entries { // as grant keys (host:port), like the dashboard's
				if k, err := egress.ParseGrant(e); err == nil {
					p.Entries = append(p.Entries, k)
				}
			}
			s.pkgs[n] = p
		}
		raw, err := os.ReadFile(s.pkgFile())
		if err != nil {
			return
		}
		var saved map[string][]string
		if json.Unmarshal(raw, &saved) != nil {
			return
		}
		for n, e := range saved {
			if checkPackage(n, e) == nil {
				s.pkgs[n] = &allowPackage{Name: n, Entries: e, Source: "dashboard"}
			}
		}
	})
	return s.pkgs
}

func checkPackage(name string, entries []string) error {
	if !config.PackageName(name) {
		return errors.New("a package name is 1–40 of a-z, 0-9 and -")
	}
	if len(entries) == 0 || len(entries) > 32 {
		return errors.New("a package has 1 to 32 entries")
	}
	for _, e := range entries {
		if _, err := egress.ParseGrant(e); err != nil {
			return errors.New(e + ": " + err.Error())
		}
	}
	return nil
}

// savePackages writes the dashboard's packages (0600, replaced atomically). Call under ccMu.
func (s *Server) savePackages() error {
	out := map[string][]string{}
	for n, p := range s.pkgs {
		if p.Source == "dashboard" {
			out[n] = p.Entries
		}
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	tmp := s.pkgFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.pkgFile())
}

func (s *Server) packageList() []allowPackage {
	var out []allowPackage
	for _, p := range s.packages() {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// dashCCPackage makes, changes or (with no entries) removes a dashboard package. gate.json's are changed there.
func (s *Server) dashCCPackage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string   `json:"name"`
		Entries []string `json:"entries"`
	}
	if err := decode(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.ccMu.Lock()
	defer s.ccMu.Unlock()
	cur := s.packages()[req.Name]
	if cur != nil && cur.Source != "dashboard" {
		writeJSON(w, 400, map[string]string{"error": "the package " + req.Name + " is in gate.json: change it there"})
		return
	}
	var keys []string
	if len(req.Entries) > 0 {
		if err := checkPackage(req.Name, req.Entries); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		for _, e := range req.Entries {
			k, _ := egress.ParseGrant(e)
			keys = append(keys, k)
		}
	} else if cur == nil {
		writeJSON(w, 404, map[string]string{"error": "no such package"})
		return
	}
	if !s.audit(w, audit.Entry{"event": "cc_package", "package": req.Name, "entries": keys, "by": "dashboard"}) {
		return
	}
	if keys == nil {
		delete(s.pkgs, req.Name)
	} else {
		s.pkgs[req.Name] = &allowPackage{Name: req.Name, Entries: keys, Source: "dashboard"}
	}
	if err := s.savePackages(); err != nil {
		writeJSON(w, 500, map[string]string{"error": "saving: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"packages": s.packageList()})
}

// packageEntries returns a package's entries (under ccMu).
func (s *Server) packageEntries(name string) ([]string, bool) {
	p := s.packages()[name]
	if p == nil {
		return nil, false
	}
	return append([]string(nil), p.Entries...), true
}

// asker returns the Ask function of one container session's grants.
func (s *Server) asker(id string) func(key string) bool {
	return func(key string) bool {
		s.ccMu.Lock()
		b, se := s.ccBoxes[id], s.cc[id]
		if b == nil || se == nil || se.Frozen || s.ccHalt {
			s.ccMu.Unlock()
			return false
		}
		if until, ok := b.quiet[key]; ok && time.Now().Before(until) || time.Since(b.denied) < askCooldown {
			s.ccMu.Unlock()
			return false
		}
		var a *ccAsk
		pending := 0
		for _, x := range s.asks {
			if x.Session == id {
				pending++
				if x.Target == key {
					a = x
				}
			}
		}
		first := a == nil
		if first {
			if pending >= maxPending {
				s.ccMu.Unlock()
				return false
			}
			a = &ccAsk{ID: newID()[:12], Session: id, Target: key, Cwd: se.Cwd, Pane: se.Pane, Since: time.Now(), done: make(chan struct{})}
			if s.asks == nil {
				s.asks = map[string]*ccAsk{}
			}
			s.asks[a.ID] = a
		}
		s.ccMu.Unlock()
		if first {
			_ = s.log.Write(audit.Entry{"event": "cc_ask", "cc_session": id, "target": key, "what": "asked"})
			if s.Prompt != nil {
				go s.prompt(a, askWait)
			}
		}
		t := time.NewTimer(askWait)
		defer t.Stop()
		select {
		case <-a.done:
			return a.allow && s.ccRunning(id)
		case <-b.kill:
			return false
		case <-t.C:
		}
		s.ccMu.Lock()
		if s.asks[a.ID] == a { // nobody answered: refuse, and do not ask again for a while
			delete(s.asks, a.ID)
			b.quiet[key] = time.Now().Add(askQuiet)
			close(a.done)
			s.ccMu.Unlock()
			_ = s.log.Write(audit.Entry{"event": "cc_ask", "cc_session": id, "target": key, "what": "no answer"})
			return false
		}
		s.ccMu.Unlock()
		<-a.done // answered just now
		return a.allow && s.ccRunning(id)
	}
}

// ccRunning: the session may still connect (not frozen, nothing halted, not ended) — checked again after a question,
// since the person may have frozen it while it waited.
func (s *Server) ccRunning(id string) bool {
	s.ccMu.Lock()
	defer s.ccMu.Unlock()
	se := s.cc[id]
	return se != nil && !se.Frozen && !se.Ended && !s.ccHalt
}

// dashCCAnswer answers a question: allow (a grant for the session) or refuse (for the rest of the session).
func (s *Server) dashCCAnswer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Allow bool `json:"allow"`
	}
	if err := decode(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	allowed, err := s.answer(r.PathValue("id"), req.Allow, "dashboard")
	if errors.Is(err, errAskGone) {
		writeJSON(w, 404, map[string]string{"error": err.Error()})
		return
	}
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "audit log: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]bool{"allowed": allowed})
}

var errAskGone = errors.New("the question is gone (answered, timed out or the session ended)")

// answer answers a question, in the audit log first; by is where the person answered (dashboard, dialog).
func (s *Server) answer(askID string, allow bool, by string) (bool, error) {
	s.ccMu.Lock()
	a := s.asks[askID]
	var b *ccBox
	if a != nil {
		b = s.ccBoxes[a.Session]
	}
	s.ccMu.Unlock()
	if a == nil || b == nil {
		return false, errAskGone
	}
	if err := s.log.Write(audit.Entry{"event": "cc_ask", "cc_session": a.Session, "target": a.Target, "what": "answered",
		"granted": allow, "by": by}); err != nil {
		return false, err
	}
	s.ccMu.Lock()
	defer s.ccMu.Unlock()
	if s.asks[a.ID] != a {
		return false, errAskGone
	}
	delete(s.asks, a.ID)
	targets := a.Targets
	if len(targets) == 0 {
		targets = []string{a.Target}
	}
	for _, t := range targets {
		if allow && gitrule.IsKey(t) {
			b.repos[t] = true
			delete(b.quiet, t)
		} else if allow {
			if _, err := b.grants.Add(t); err != nil {
				allow = false
			}
			delete(b.quiet, t)
		} else {
			b.quiet[t] = time.Now().Add(100 * 365 * 24 * time.Hour) // for the rest of the session
		}
	}
	if !allow {
		b.denied = time.Now()
	}
	a.allow = allow
	close(a.done)
	return allow, nil
}

// prompt asks the person about one question in a dialog of its own, closed when the question is answered elsewhere
// or times out. "open" shows the dashboard's Claude Code view and leaves the question there.
func (s *Server) prompt(a *ccAsk, wait time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	go func() {
		select {
		case <-a.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	where := filepath.Base(a.Cwd)
	if a.Pane != "" {
		where += " (herdr " + a.Pane + ")"
	}
	text := "The agent in " + where + " wants to reach\n\n" + a.Target
	if gitrule.IsKey(a.Target) {
		kind, repo, _ := strings.Cut(a.Target, " ")
		verb := "read (clone, fetch)"
		if kind == "git-write" {
			verb = "PUSH TO"
		}
		text = "The agent in " + where + " wants to " + verb + " the git repository\n\n" + repo
	}
	if a.Reason != "" {
		text += "\n\nIts reason (the agent's own words): " + a.Reason
	}
	text += "\n\nAllow lasts until the session ends. No answer within a minute means no."
	switch s.Prompt(ctx, "sluss", text) {
	case "allow":
		_, _ = s.answer(a.ID, true, "dialog")
	case "deny":
		_, _ = s.answer(a.ID, false, "dialog")
	case "open":
		if link, err := s.mintDashboardLink("claude"); err == nil && s.Open != nil {
			s.Open(link)
		}
	}
}

// pendingAsks lists the open questions, oldest first (under ccMu).
func (s *Server) pendingAsks() []ccAsk {
	out := make([]ccAsk, 0, len(s.asks))
	for _, a := range s.asks {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Since.Before(out[j].Since) })
	return out
}

// cleanReason keeps an agent's reason printable: no control or escape characters, no line breaks, at most 300
// characters.
func cleanReason(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			b.WriteRune(' ')
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError:
		default:
			b.WriteRune(r)
		}
	}
	return clip(strings.Join(strings.Fields(b.String()), " "), 300)
}

// requestAccess is the agent asking for targets itself (the request_access tool), with a reason: one question for
// all of them, answered like any other. It returns the targets granted.
func (s *Server) requestAccess(id string, entries []string, reason string) ([]string, error) {
	if len(entries) == 0 || len(entries) > 8 {
		return nil, errors.New("ask for 1 to 8 targets")
	}
	var keys []string
	for _, e := range entries {
		k, err := parseGrantKey(e)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", clip(e, 100), err)
		}
		keys = append(keys, k)
	}
	s.ccMu.Lock()
	b, se := s.ccBoxes[id], s.cc[id]
	if b == nil || se == nil || se.Frozen || s.ccHalt {
		s.ccMu.Unlock()
		return nil, errors.New("this session cannot ask now")
	}
	if time.Since(b.denied) < askCooldown {
		s.ccMu.Unlock()
		return nil, errors.New("refused: the person said no a moment ago; ask again later")
	}
	pending := 0
	for _, x := range s.asks {
		if x.Session == id {
			pending++
		}
	}
	if pending >= maxPending {
		s.ccMu.Unlock()
		return nil, errors.New("refused: too many questions waiting")
	}
	a := &ccAsk{ID: newID()[:12], Session: id, Target: strings.Join(keys, ", "), Targets: keys, Reason: cleanReason(reason),
		Cwd: se.Cwd, Pane: se.Pane, Since: time.Now(), done: make(chan struct{})}
	if s.asks == nil {
		s.asks = map[string]*ccAsk{}
	}
	s.asks[a.ID] = a
	s.ccMu.Unlock()
	if err := s.log.Write(audit.Entry{"event": "cc_ask", "cc_session": id, "target": a.Target, "what": "requested"}); err != nil {
		s.ccMu.Lock()
		delete(s.asks, a.ID)
		s.ccMu.Unlock()
		return nil, err
	}
	if s.Prompt != nil {
		go s.prompt(a, askWait)
	}
	t := time.NewTimer(askWait)
	defer t.Stop()
	select {
	case <-a.done:
	case <-b.kill:
		return nil, errors.New("the session ended")
	case <-t.C:
		s.ccMu.Lock()
		if s.asks[a.ID] == a {
			delete(s.asks, a.ID)
			close(a.done)
			s.ccMu.Unlock()
			_ = s.log.Write(audit.Entry{"event": "cc_ask", "cc_session": id, "target": a.Target, "what": "no answer"})
			return nil, errors.New("refused: no answer")
		}
		s.ccMu.Unlock()
		<-a.done
	}
	if !a.allow || !s.ccRunning(id) {
		return nil, errors.New("refused by the person")
	}
	return keys, nil
}

// listAsks (socket: this user only) lists the open questions, for `sluss monitor`.
func (s *Server) listAsks(w http.ResponseWriter, r *http.Request) {
	s.ccMu.Lock()
	out := s.pendingAsks()
	s.ccMu.Unlock()
	writeJSON(w, 200, map[string]any{"asks": out})
}

// socketAnswer (socket: this user only) answers a question from `sluss monitor`.
func (s *Server) socketAnswer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Allow bool `json:"allow"`
	}
	if err := decode(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	allowed, err := s.answer(r.PathValue("id"), req.Allow, "monitor")
	if errors.Is(err, errAskGone) {
		writeJSON(w, 404, map[string]string{"error": err.Error()})
		return
	}
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "audit log: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]bool{"allowed": allowed})
}
