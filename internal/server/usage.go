package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/joakimeriksson/sluss/internal/agents"
	"github.com/joakimeriksson/sluss/internal/audit"
	"github.com/joakimeriksson/sluss/internal/procs"
	"github.com/joakimeriksson/sluss/internal/sandbox"
)

// What runs in every box and what it uses. Every few seconds sluss runs `sluss-tunnel ps` in the box, as the agent's
// user, and keeps the result per session (procs.Tracker): the box's CPU and memory over the last hours, the
// processes running now, the ones that started and ended, warnings near a limit. The dashboard shows all of it,
// command lines included, from memory; the audit log gets warnings, stops and a summary when the box ends:
// program names and numbers, never command lines.

var (
	usageEvery   = 3 * time.Second
	usageBackoff = 15 * time.Second // after failures in a row
	usageTimeout = 10 * time.Second
)

// brief is how fine the history is in the session list (the session's own view has every 15 s).
const brief = time.Minute

// exec runs argv in a box as user and returns its standard output (s.BoxExec in tests).
func (s *Server) exec(ctx context.Context, driver, box, user string, argv []string) ([]byte, error) {
	if s.BoxExec != nil {
		return s.BoxExec(ctx, driver, box, user, argv)
	}
	bin, args, err := sandbox.ExecArgs(driver, box, user, argv, nil, false)
	if err != nil {
		return nil, err
	}
	var out, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			err = fmt.Errorf("%v: %s", err, clip(msg, 300))
		}
		return out.Bytes(), err
	}
	return out.Bytes(), nil
}

// boxUser is who the agent's commands run as in a box of agent a.
func boxUser(free bool) string {
	if free {
		return sandbox.Root
	}
	return sandbox.User
}

// startUsage starts watching a box; the returned function stops it (and waits).
func (s *Server) startUsage(id string, se *ccSession, driver, box, user string) func() {
	t := procs.NewTracker()
	s.ccMu.Lock()
	se.usage = t
	s.ccMu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		wait := time.Duration(0)
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = usageEvery
			snap, err := s.snapshot(ctx, driver, box, user)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				if t.Failed(err) >= 3 {
					wait = usageBackoff
				}
				continue
			}
			for _, w := range t.Add(time.Now(), snap) {
				_ = s.log.Write(audit.Entry{"event": "cc_usage_warning", "cc_session": id, "what": w.What, "why": w.Text})
				s.noteUsage(id, w.What, w.Text)
			}
		}
	}()
	return func() { cancel(); <-done }
}

func (s *Server) snapshot(ctx context.Context, driver, box, user string) (*procs.Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, usageTimeout)
	defer cancel()
	out, err := s.exec(ctx, driver, box, user, []string{agents.TunnelBin, "ps"})
	if err != nil {
		return nil, fmt.Errorf("sluss-tunnel ps: %w", err)
	}
	var snap procs.Snapshot
	if err := json.Unmarshal(out, &snap); err != nil {
		return nil, fmt.Errorf("sluss-tunnel ps: %w (an image older than this sluss? scripts/build-sandbox.sh)", err)
	}
	return &snap, nil
}

// noteUsage shows a warning in the session's trace.
func (s *Server) noteUsage(id, what, text string) {
	s.ccMu.Lock()
	defer s.ccMu.Unlock()
	se, ok := s.cc[id]
	if !ok {
		return
	}
	se.Recent = append(se.Recent, ccEvent{TS: time.Now().UTC().Format(time.RFC3339), Hook: "usage", Target: what, Why: clip(text, 300)})
	if len(se.Recent) > ccRecent {
		se.Recent = se.Recent[len(se.Recent)-ccRecent:]
	}
}

// usageSummary goes to the audit log when the box ends.
func (s *Server) usageSummary(id string, t *procs.Tracker) {
	if t == nil {
		return
	}
	sum := t.Summary()
	_ = s.log.Write(audit.Entry{"event": "cc_usage", "cc_session": id, "cpu_seconds": round1(sum.CPUSecs),
		"peak_cpu_pct": round1(sum.PeakCPU), "peak_mem": sum.PeakMem, "mem_max": sum.MemMax, "processes": sum.Seen,
		"top": sum.Top})
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }

// dashUsage is one session's full view: history every 15 s, the processes running now, the latest events.
func (s *Server) dashUsage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.ccMu.Lock()
	se := s.cc[id]
	var t *procs.Tracker
	if se != nil {
		t = se.usage
	}
	running := s.ccBoxes[id] != nil
	s.ccMu.Unlock()
	if t == nil {
		writeJSON(w, 404, map[string]string{"error": "no box for this session"})
		return
	}
	v := t.Full()
	if !running {
		v.Procs = nil // what ran when sluss last looked; the box is gone
	}
	writeJSON(w, 200, map[string]any{"usage": v, "running": running})
}

// dashKill stops a process in a box, and everything it started: SIGTERM, then SIGKILL after a few seconds. Never
// the box's own processes (init, sluss-tunnel), and only what the agent's user may stop.
func (s *Server) dashKill(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PID int `json:"pid"`
	}
	if err := decode(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	id := r.PathValue("id")
	s.ccMu.Lock()
	b := s.ccBoxes[id]
	var t *procs.Tracker
	if se := s.cc[id]; se != nil {
		t = se.usage
	}
	s.ccMu.Unlock()
	if b == nil || t == nil {
		writeJSON(w, 404, map[string]string{"error": "no running box for this session"})
		return
	}
	p, ok := t.Find(req.PID)
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "no such process now (it may have ended)"})
		return
	}
	if p.Own {
		writeJSON(w, 400, map[string]string{"error": "that is the box's own machinery (init or sluss-tunnel): stop the box instead"})
		return
	}
	if !s.audit(w, audit.Entry{"event": "cc_kill", "cc_session": id, "pid": p.PID, "program": p.Name, "by": "dashboard"}) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	out, err := s.exec(ctx, b.driver, b.name, b.user, []string{agents.TunnelBin, "kill", strconv.Itoa(p.PID), strconv.FormatUint(p.Start, 10)})
	var res struct {
		Stopped int    `json:"stopped"`
		Killed  int    `json:"killed"`
		Left    int    `json:"left"`
		Error   string `json:"error"`
	}
	if jerr := json.Unmarshal(bytes.TrimSpace(out), &res); jerr != nil {
		if err == nil {
			err = jerr
		}
		writeJSON(w, 502, map[string]string{"error": "sluss-tunnel kill: " + err.Error()})
		return
	}
	if res.Error != "" {
		writeJSON(w, 400, map[string]string{"error": res.Error})
		return
	}
	s.noteUsage(id, "stopped", fmt.Sprintf("stopped from the dashboard: %s (pid %d) and what it started: %d ended, %d had to be killed, %d left",
		p.Name, p.PID, res.Stopped, res.Killed, res.Left))
	writeJSON(w, 200, res)
}
