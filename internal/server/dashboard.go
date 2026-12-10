package server

import (
	"bufio"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/joakimeriksson/sluss/internal/audit"
)

// The dashboard: a local web page for the person running sluss. It shows the agent sessions on this computer and
// their boxes, questions, grants and packages, refusals, the network log and the audit log. It is served only on a
// loopback address, checks the Host header (no DNS rebinding), logs in with a one-time link that is exchanged for an
// HttpOnly, SameSite=Strict cookie, and requires a CSRF token for anything that changes state. It shows metadata only.

//go:embed dashboard
var dashboardFiles embed.FS

type dashboard struct {
	addr      string // host:port it listens on (the only Host accepted)
	auditPath string

	mu      sync.Mutex
	tokens  map[string]time.Time // one-time login tokens → expiry
	cookies map[string]string    // session cookie → CSRF token
}

// EnableDashboard returns the dashboard's handler; links are minted through the agent socket (dashboardLink).
func (s *Server) EnableDashboard(addr, auditPath string) http.Handler {
	s.dash = &dashboard{addr: addr, auditPath: auditPath, tokens: map[string]time.Time{}, cookies: map[string]string{}}
	return s.dash.handler(s)
}

// dashboardLink (agent socket, 0600: only this user) mints a one-time login link.
func (s *Server) dashboardLink(w http.ResponseWriter, r *http.Request) {
	if s.dash == nil {
		writeJSON(w, 404, map[string]string{"error": "the dashboard is not enabled in this gate's config"})
		return
	}
	link, _ := s.mintDashboardLink("")
	writeJSON(w, 200, map[string]string{"link": link})
}

// mintDashboardLink makes a one-time login link (valid 5 minutes), opening view if one is given.
func (s *Server) mintDashboardLink(view string) (string, error) {
	if s.dash == nil {
		return "", errors.New("the dashboard is not enabled in this gate's config")
	}
	tok := newID()
	s.dash.mu.Lock()
	s.dash.tokens[tok] = time.Now().Add(5 * time.Minute)
	s.dash.mu.Unlock()
	_ = s.log.Write(audit.Entry{"event": "dashboard_link"})
	link := "http://" + s.dash.addr + "/#t=" + tok
	if view != "" {
		link += "&v=" + view
	}
	return link, nil
}

func (d *dashboard) handler(s *Server) http.Handler {
	static, _ := fs.Sub(dashboardFiles, "dashboard")
	files := http.FileServer(http.FS(static))
	mux := http.NewServeMux()
	mux.Handle("GET /", files)
	mux.HandleFunc("POST /dash/login", d.login(s))
	api := func(h func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie("sluss_dash")
			d.mu.Lock()
			csrf, ok := "", false
			if err == nil {
				csrf, ok = d.cookies[c.Value]
			}
			d.mu.Unlock()
			if !ok {
				writeJSON(w, 401, map[string]string{"error": "log in with a link from `sluss dashboard`"})
				return
			}
			if r.Method != http.MethodGet && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF")), []byte(csrf)) != 1 {
				writeJSON(w, 403, map[string]string{"error": "missing CSRF token"})
				return
			}
			h(w, r)
		}
	}
	// session gives a page of an already logged-in browser (a new tab, or a link used before) its CSRF token. Other
	// sites cannot read it: no CORS headers, SameSite=Strict cookie, exact Host only.
	mux.HandleFunc("GET /dash/api/session", api(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("sluss_dash")
		d.mu.Lock()
		csrf := d.cookies[c.Value]
		d.mu.Unlock()
		writeJSON(w, 200, map[string]string{"csrf": csrf})
	}))
	mux.HandleFunc("GET /dash/api/overview", api(s.dashOverview))
	mux.HandleFunc("GET /dash/api/audit", api(s.dashAudit))
	mux.HandleFunc("GET /dash/api/risks", api(s.dashRisks))
	mux.HandleFunc("GET /dash/api/cc", api(s.dashCC))
	mux.HandleFunc("GET /dash/api/cc/{id}/usage", api(s.dashUsage))
	mux.HandleFunc("POST /dash/api/cc/halt", api(s.dashCCHalt))
	mux.HandleFunc("POST /dash/api/cc/{id}/freeze", api(s.dashCCFreeze))
	mux.HandleFunc("POST /dash/api/cc/{id}/stop", api(s.dashCCStop))
	mux.HandleFunc("POST /dash/api/cc/{id}/grant", api(s.dashCCGrant))
	mux.HandleFunc("POST /dash/api/cc/{id}/give", api(s.dashGive))
	mux.HandleFunc("POST /dash/api/cc/{id}/take", api(s.dashTake))
	mux.HandleFunc("POST /dash/api/cc/{id}/kill", api(s.dashKill))
	mux.HandleFunc("POST /dash/api/cc/packages", api(s.dashCCPackage))
	mux.HandleFunc("POST /dash/api/cc/asks/{id}/answer", api(s.dashCCAnswer))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != d.addr { // DNS rebinding: only the exact loopback address it listens on
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func (d *dashboard) login(s *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Token string `json:"token"`
		}
		if err := decode(r, &req); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		d.mu.Lock()
		exp, ok := d.tokens[req.Token]
		delete(d.tokens, req.Token) // one time, whatever happens
		var cookie, csrf string
		if ok && time.Now().Before(exp) {
			cookie, csrf = newID(), newID()
			d.cookies[cookie] = csrf
		}
		d.mu.Unlock()
		if cookie == "" {
			_ = s.log.Write(audit.Entry{"event": "dashboard_login", "allowed": false})
			writeJSON(w, 401, map[string]string{"error": "the link has been used or has expired; get a new one"})
			return
		}
		_ = s.log.Write(audit.Entry{"event": "dashboard_login", "allowed": true})
		http.SetCookie(w, &http.Cookie{Name: "sluss_dash", Value: cookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
		writeJSON(w, 200, map[string]string{"csrf": csrf})
	}
}

// ---------- read-only views ----------

func (s *Server) dashOverview(w http.ResponseWriter, r *http.Request) {
	n, verr := audit.Verify(s.dash.auditPath)
	chain := map[string]any{"entries": n, "intact": verr == nil}
	if verr != nil {
		chain["error"] = verr.Error()
	}
	var agents []map[string]any
	for _, id := range sortedKeys(s.cfg.Agents) {
		a := s.cfg.Agents[id]
		agents = append(agents, map[string]any{"id": id, "kind": a.Kind, "driver": a.Driver, "image": a.Image,
			"egress": a.Egress, "services": a.Services, "secrets": a.Secrets, "transparent": a.IsTransparent()})
	}
	type rule struct {
		Name    string   `json:"name"`
		Allow   []string `json:"allow"`
		Deny    []string `json:"deny"`
		Inject  []string `json:"inject"`
		Enabled bool     `json:"enabled"`
	}
	var rules []rule
	for _, name := range sortedKeys(s.cfg.Network.Rules) {
		x := s.cfg.Network.Rules[name]
		rules = append(rules, rule{name, x.Allow, x.Deny, x.Inject, x.On()})
	}
	policy := s.cfg.Network.Policy
	if policy == "" {
		policy = "deny-by-default"
	}
	writeJSON(w, 200, map[string]any{"audit": chain, "agents": agents, "policy": policy, "rules": rules,
		"secrets": sortedKeys(s.cfg.Secrets)})
}

// readAudit returns the audit entries matching keep, the last max of them.
func readAudit(path string, keep func(map[string]any) bool, max int) ([]map[string]any, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var e map[string]any
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		delete(e, "prev")
		if keep == nil || keep(e) {
			out = append(out, e)
			if len(out) > max*2 {
				out = append([]map[string]any(nil), out[len(out)-max:]...)
			}
		}
	}
	if len(out) > max {
		out = out[len(out)-max:]
	}
	return out, sc.Err()
}

func (s *Server) dashAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	max, _ := strconv.Atoi(q.Get("limit"))
	if max <= 0 || max > 5000 {
		max = 500
	}
	ev, sess, denied := q.Get("event"), q.Get("session"), q.Get("denied") == "1"
	out, err := readAudit(s.dash.auditPath, func(e map[string]any) bool {
		if ev != "" && e["event"] != ev {
			return false
		}
		if sess != "" && e["session"] != sess {
			return false
		}
		if denied && !isDenied(e) {
			return false
		}
		return true
	}, max)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"entries": out})
}

func isDenied(e map[string]any) bool {
	if a, ok := e["allowed"].(bool); ok && !a {
		return true
	}
	if g, ok := e["given"].(bool); ok && !g {
		return true
	}
	if sh, ok := e["shown"].(bool); ok && !sh {
		return true
	}
	return false
}

// dashRisks summarises what the gate stopped or held back, from the audit log.
func (s *Server) dashRisks(w http.ResponseWriter, r *http.Request) {
	all, err := readAudit(s.dash.auditPath, nil, 100000)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	counts := map[string]int{}
	var denied, egress []map[string]any
	cost := 0.0
	for _, e := range all {
		ev, _ := e["event"].(string)
		switch {
		case ev == "egress" && e["ended"] != true:
			egress = append(egress, e)
			if e["allowed"] == false {
				counts["egress_refused"]++
			} else {
				counts["egress_allowed"]++
			}
		case ev == "intercept":
			counts["intercepted"]++
		case ev == "service":
			counts["service"]++
		}
		if ev != "egress" && isDenied(e) {
			denied = append(denied, e)
			switch ev {
			case "cc_tool":
				counts["cc_refused"]++
			default:
				counts["withheld"]++
			}
		}
	}
	if len(denied) > 300 {
		denied = denied[len(denied)-300:]
	}
	if len(egress) > 300 {
		egress = egress[len(egress)-300:]
	}
	writeJSON(w, 200, map[string]any{"counts": counts, "cost_usd": cost, "denied": denied, "egress": egress})
}
