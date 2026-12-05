package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/joakimeriksson/sluss/internal/audit"
	"github.com/joakimeriksson/sluss/internal/sandbox"
)

// Giving a box single files, for a while, without giving it their folder: `sluss give plan.md` (or the dashboard)
// puts a copy of each file in the session's inbox, which the box has read-only at /inbox. The agent is told (a
// message from sluss) and the file is removed when its time is up, when the person takes it back, or when the session
// ends. A copy, not a link: the box never sees where the file came from, and changing the original changes nothing.
//
// `sluss give` hands sluss the file's path, and sluss makes the copy as an APFS clone (cp -c, clonefile(2)): it
// shares the original's blocks, so it takes no disk until one of the two is changed, and is still a file of its own.
// Where cloning cannot work (another disk, not APFS) it is copied. The dashboard uploads the file's content, which
// is always a copy.
//
// The inbox lives in sluss's data folder (<data>/inbox/<session>), which no box can write: only sluss puts files
// there, so nothing in it can be a link planted by an agent.

const (
	maxGiveBytes = 1 << 30 // one file sent as content (dashboard), or copied because it could not be cloned
	maxHashBytes = 1 << 30 // larger clones are logged without their SHA-256 (reading them all would take a while)
	maxGiven     = 64      // files in one inbox
	defaultGive  = time.Hour
	maxGiveFor   = 7 * 24 * time.Hour
)

// InboxTarget is where a box has its inbox.
const InboxTarget = sandbox.InboxTarget

type givenFile struct {
	Name  string    `json:"name"`
	Bytes int64     `json:"bytes"`
	Until time.Time `json:"until"` // zero: until the session ends
	By    string    `json:"by"`
	How   string    `json:"how"` // "clone" (APFS: no disk used until changed) or "copy"
	timer *time.Timer
}

func (s *Server) inboxDir(id string) string { return filepath.Join(s.cfg.DataDir, "inbox", id) }

// CleanInboxes removes every inbox left from an earlier run of sluss (its boxes are gone).
func (s *Server) CleanInboxes() {
	_ = os.RemoveAll(filepath.Join(s.cfg.DataDir, "inbox"))
}

// giveName checks a file name for the inbox: a plain name, no folders, nothing hidden or odd.
func giveName(n string) (string, error) {
	n = strings.TrimSpace(filepath.Base(n))
	switch {
	case n == "" || n == "." || n == ".." || n == "/":
		return "", errors.New("no file name")
	case strings.HasPrefix(n, "."):
		return "", errors.New("a hidden file name (starting with a dot) is not given: rename it")
	case len(n) > 128 || !utf8.ValidString(n):
		return "", errors.New("the file name is too long or not UTF-8")
	}
	for _, r := range n {
		if r == '/' || r == '\\' || unicode.IsControl(r) {
			return "", errors.New("the file name has a character that is not allowed")
		}
	}
	return n, nil
}

// give copies body into session id's inbox as name, for d (0: until the session ends).
// filler writes the file to give at dst (which does not exist yet) and returns its size, SHA-256 ("" if not
// computed) and how it was made ("clone" or "copy").
type filler func(dst string) (size int64, sum, how string, err error)

// fromBody fills from content sent to sluss (the dashboard).
func fromBody(body io.Reader) filler {
	return func(dst string) (int64, string, string, error) {
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return 0, "", "", err
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, maxGiveBytes+1))
		if err == nil && n > maxGiveBytes {
			err = fmt.Errorf("larger than %d MB: put it in /shared or a -with folder instead", maxGiveBytes>>20)
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return n, hex.EncodeToString(h.Sum(nil)), "copy", err
	}
}

// fromPath fills from a file on this computer: a clone where it can (no disk used), a copy otherwise.
func fromPath(src string) filler {
	return func(dst string) (int64, string, string, error) {
		if !filepath.IsAbs(src) {
			return 0, "", "", errors.New("the path must be absolute")
		}
		fi, err := os.Lstat(src)
		if err != nil {
			return 0, "", "", err
		}
		if !fi.Mode().IsRegular() {
			return 0, "", "", errors.New("not a plain file (a folder or a link is not given)")
		}
		how := "copy"
		if err := exec.Command("/bin/cp", "-c", "--", src, dst).Run(); err == nil && sameDisk(src, filepath.Dir(dst)) {
			how = "clone"
		} else {
			_ = os.Remove(dst) // a failed or partial clone; copy instead
			if fi.Size() > maxGiveBytes {
				return 0, "", "", fmt.Errorf("larger than %d MB and on another disk than sluss's data (it cannot be cloned): "+
					"put it in /shared or a -with folder instead", maxGiveBytes>>20)
			}
			in, err := os.Open(src)
			if err != nil {
				return 0, "", "", err
			}
			defer in.Close()
			n, sum, _, err := fromBody(in)(dst)
			return n, sum, "copy", err
		}
		if err := os.Chmod(dst, 0o644); err != nil { // the clone's own mode; the original's is untouched
			return 0, "", "", err
		}
		st, err := os.Lstat(dst)
		if err != nil {
			return 0, "", "", err
		}
		sum := ""
		if st.Size() <= maxHashBytes {
			f, err := os.Open(dst)
			if err != nil {
				return 0, "", "", err
			}
			h := sha256.New()
			_, err = io.Copy(h, f)
			f.Close()
			if err != nil {
				return 0, "", "", err
			}
			sum = hex.EncodeToString(h.Sum(nil))
		}
		return st.Size(), sum, how, nil
	}
}

// sameDisk reports whether two paths are on one file system (where a clone can share blocks).
func sameDisk(a, b string) bool {
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	if err1 != nil || err2 != nil {
		return false
	}
	sa, ok1 := fa.Sys().(*syscall.Stat_t)
	sb, ok2 := fb.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && sa.Dev == sb.Dev
}

func (s *Server) give(id, name string, fill filler, d time.Duration, by string) (givenFile, error) {
	name, err := giveName(name)
	if err != nil {
		return givenFile{}, err
	}
	if d < 0 || d > maxGiveFor {
		return givenFile{}, fmt.Errorf("give it for at most %s", maxGiveFor)
	}
	s.ccMu.Lock()
	se, b := s.cc[id], s.ccBoxes[id]
	n := 0
	if se != nil {
		n = len(se.Given)
	}
	s.ccMu.Unlock()
	if se == nil || b == nil || se.Ended {
		return givenFile{}, errors.New("no running box for this session")
	}
	if n >= maxGiven {
		return givenFile{}, fmt.Errorf("the inbox has %d files: take some back first", n)
	}
	dir := s.inboxDir(id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return givenFile{}, err
	}
	tmp := filepath.Join(dir, ".give-"+newID()[:12])
	defer os.Remove(tmp)
	written, sum, how, err := fill(tmp)
	if err != nil {
		return givenFile{}, err
	}
	g := givenFile{Name: name, Bytes: written, By: by, How: how}
	if d > 0 {
		g.Until = time.Now().Add(d).UTC().Truncate(time.Second)
	}
	e := audit.Entry{"event": "cc_give", "cc_session": id, "what": "given", "name": name, "bytes": written, "how": how, "by": by}
	if sum != "" {
		e["sha256"] = sum
	}
	if d > 0 {
		e["until"] = g.Until.Format(time.RFC3339)
	}
	if err := s.log.Write(e); err != nil {
		return givenFile{}, err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return givenFile{}, err
	}
	if d > 0 {
		g.timer = time.AfterFunc(d, func() { _ = s.takeBack(id, name, "expired") })
	}
	s.ccMu.Lock()
	if se := s.cc[id]; se != nil {
		kept := se.Given[:0]
		for _, x := range se.Given {
			if x.Name == name {
				if x.timer != nil {
					x.timer.Stop()
				}
				continue
			}
			kept = append(kept, x)
		}
		se.Given = append(kept, g)
		sort.Slice(se.Given, func(i, j int) bool { return se.Given[i].Name < se.Given[j].Name })
		se.Recent = append(se.Recent, ccEvent{TS: time.Now().UTC().Format(time.RFC3339), Hook: "give", Target: InboxTarget + "/" + name,
			Why: "given (" + humanBytes(written) + ")" + untilText(g.Until)})
		if len(se.Recent) > ccRecent {
			se.Recent = se.Recent[len(se.Recent)-ccRecent:]
		}
	}
	s.ccMu.Unlock()
	_ = s.mailHub().Notice(id, fmt.Sprintf("Your person gave you a file: %s/%s (%s, read-only)%s. Read it there; it is "+
		"a copy, and it is removed when its time is up.", InboxTarget, name, humanBytes(written), untilText(g.Until)))
	return g, nil
}

// takeBack removes a given file (why: "taken back", "expired").
func (s *Server) takeBack(id, name, why string) error {
	name, err := giveName(name)
	if err != nil {
		return err
	}
	s.ccMu.Lock()
	se := s.cc[id]
	found := false
	if se != nil {
		kept := se.Given[:0]
		for _, x := range se.Given {
			if x.Name == name {
				found = true
				if x.timer != nil {
					x.timer.Stop()
				}
				continue
			}
			kept = append(kept, x)
		}
		se.Given = kept
		if found {
			se.Recent = append(se.Recent, ccEvent{TS: time.Now().UTC().Format(time.RFC3339), Hook: "give", Target: InboxTarget + "/" + name, Why: why})
			if len(se.Recent) > ccRecent {
				se.Recent = se.Recent[len(se.Recent)-ccRecent:]
			}
		}
	}
	s.ccMu.Unlock()
	if !found {
		return errors.New("no such file in the inbox")
	}
	err = os.Remove(filepath.Join(s.inboxDir(id), name))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	_ = s.log.Write(audit.Entry{"event": "cc_give", "cc_session": id, "what": why, "name": name})
	return err
}

// endInbox removes a session's inbox when it ends.
func (s *Server) endInbox(id string) {
	s.ccMu.Lock()
	if se := s.cc[id]; se != nil {
		for _, x := range se.Given {
			if x.timer != nil {
				x.timer.Stop()
			}
		}
		se.Given = nil
	}
	s.ccMu.Unlock()
	_ = os.RemoveAll(s.inboxDir(id))
}

func untilText(t time.Time) string {
	if t.IsZero() {
		return ", until the session ends"
	}
	return ", until " + t.Local().Format("15:04")
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}

// parseFor reads a duration for give: "" is the default (an hour), "0" or "session" until the session ends.
func parseFor(v string) (time.Duration, error) {
	switch v {
	case "":
		return defaultGive, nil
	case "0", "session":
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("bad duration %q (e.g. 30m, 2h, or session)", v)
	}
	return d, nil
}

// pickSession finds the running box session a give is for: the one named, else the only one for the folder the
// person is in, else the only one running.
func (s *Server) pickSession(id, cwd string) (string, error) {
	s.ccMu.Lock()
	defer s.ccMu.Unlock()
	if id != "" {
		for sid := range s.ccBoxes {
			if sid == id || strings.HasPrefix(sid, id) && len(id) >= 6 {
				return sid, nil
			}
		}
		return "", errors.New("no running box session " + clip(id, 40))
	}
	var all, here []string
	for sid := range s.ccBoxes {
		se := s.cc[sid]
		if se == nil || se.Ended {
			continue
		}
		all = append(all, sid)
		if cwd != "" && (se.Cwd == cwd || strings.HasPrefix(cwd, se.Cwd+string(filepath.Separator))) {
			here = append(here, sid)
		}
	}
	switch {
	case len(here) == 1:
		return here[0], nil
	case len(here) == 0 && len(all) == 1:
		return all[0], nil
	case len(all) == 0:
		return "", errors.New("no box is running")
	}
	var lines []string
	for _, sid := range all {
		se := s.cc[sid]
		lines = append(lines, fmt.Sprintf("  -s %s   %s in %s", sid[:min(8, len(sid))], se.Agent, se.Cwd))
	}
	sort.Strings(lines)
	return "", errors.New("several boxes are running; name one:\n" + strings.Join(lines, "\n"))
}

// socketGive (socket: this user only): POST /v1/cc/give?session=&cwd=&name=&for= with the file as the body.
func (s *Server) socketGive(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id, err := s.pickSession(q.Get("session"), q.Get("cwd"))
	if err != nil {
		writeJSON(w, 404, map[string]string{"error": err.Error()})
		return
	}
	s.serveGive(w, r, id, "sluss give")
}

// dashGive: POST /dash/api/cc/{id}/give?name=&for= with the file as the body.
func (s *Server) dashGive(w http.ResponseWriter, r *http.Request) {
	s.serveGive(w, r, r.PathValue("id"), "dashboard")
}

func (s *Server) serveGive(w http.ResponseWriter, r *http.Request, id, by string) {
	q := r.URL.Query()
	d, err := parseFor(q.Get("for"))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	fill := fromBody(http.MaxBytesReader(w, r.Body, maxGiveBytes+1))
	name := q.Get("name")
	if p := q.Get("path"); p != "" && by == "sluss give" { // the socket only: a file on this computer, cloned
		fill = fromPath(p)
		if name == "" {
			name = filepath.Base(p)
		}
	}
	g, err := s.give(id, name, fill, d, by)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"session": id, "path": InboxTarget + "/" + g.Name, "bytes": g.Bytes, "until": g.Until, "how": g.How})
}

// takeReq takes a given file back: {"name": "plan.md"} (socket: also "session", "cwd").
type takeReq struct {
	Session string `json:"session"`
	Cwd     string `json:"cwd"`
	Name    string `json:"name"`
}

func (s *Server) socketTake(w http.ResponseWriter, r *http.Request) {
	var req takeReq
	if err := decode(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	id, err := s.pickSession(req.Session, req.Cwd)
	if err == nil {
		err = s.takeBack(id, req.Name, "taken back")
	}
	if err != nil {
		writeJSON(w, 404, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]string{"session": id})
}

func (s *Server) dashTake(w http.ResponseWriter, r *http.Request) {
	var req takeReq
	if err := decode(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if err := s.takeBack(r.PathValue("id"), req.Name, "taken back"); err != nil {
		writeJSON(w, 404, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]string{"ok": "taken back"})
}
