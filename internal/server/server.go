// Package server is sluss's control plane: HTTP over a Unix socket (mode 0600, this user only). Claude Code sessions
// on this computer report their tool calls through hooks (claudecode.go); boxes are started and held here
// (claudebox.go), with their network decisions, grants, packages and questions (ccallow.go); agents send each other
// messages (mail.go); a dashboard on a loopback address shows it all (dashboard.go). Every decision goes to the
// hash-chained audit log; if logging fails, the action is refused.
package server

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"sync"

	"github.com/joakimeriksson/sluss/gate"
	"github.com/joakimeriksson/sluss/internal/audit"
	"github.com/joakimeriksson/sluss/internal/config"
	"github.com/joakimeriksson/sluss/internal/egress"
	"github.com/joakimeriksson/sluss/internal/mail"
	"github.com/joakimeriksson/sluss/internal/secrets"
)

// Name is how sluss calls itself in refusals and dialogs.
const Name = "sluss"

type Server struct {
	dash *dashboard
	cfg  *config.Config
	log  *audit.Log

	// Claude Code sessions on this computer (claudecode.go), some in boxes (claudebox.go)
	StartBox BoxStarter
	ccMu     sync.Mutex
	cc       map[string]*ccSession
	ccBoxes  map[string]*ccBox
	ccHalt   bool
	ccOnce   sync.Once
	ccPaths  ccPaths
	// allow packages and questions (ccallow.go), under ccMu
	pkgOnce sync.Once
	pkgs    map[string]*allowPackage
	asks    map[string]*ccAsk
	// Prompt asks the person about a connection sluss holds (a macOS dialog in production): "allow", "deny",
	// "open" (show the dashboard) or "" (closed, no answer, or ctx done); nil: the dashboard only.
	Prompt func(ctx context.Context, title, text string) string
	// Open opens a link for the person (the dashboard after "open"); nil: nothing.
	Open func(url string)
	// mail between agents (mail.go)
	mailOnce sync.Once
	hub      *mail.Hub
	// extensions built in (ext.go): their checks can only add refusals
	exts []gate.Extension

	// Secrets is where the real values come from (the macOS keychain in production); ClaudeLogin is Claude Code's
	// own login on this computer, used for the anthropic service when no anthropic secret is set.
	Secrets     secrets.Store
	ClaudeLogin secrets.Store
	// CodexLogin reads Codex's ChatGPT sign-in on this computer, for the chatgpt service.
	CodexLogin func() (secrets.CodexLogin, error)
	// DialService and UpstreamRoots replace the network and the system roots in tests; Firewall adjusts each box's
	// firewall (tests: a fake resolver and dialer).
	DialService   func(ctx context.Context, addr string) (net.Conn, error)
	UpstreamRoots *x509.CertPool
	Firewall      func(*egress.Firewall)
	// BoxExec runs a command in a box and returns its output (tests; nil: the box's runtime, docker or container exec).
	BoxExec func(ctx context.Context, driver, box, user string, argv []string) ([]byte, error)
}

func New(cfg *config.Config, log *audit.Log) *Server {
	return &Server{cfg: cfg, log: log, cc: map[string]*ccSession{}, ccBoxes: map[string]*ccBox{}}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.status)
	mux.HandleFunc("POST /v1/dashboard/link", s.dashboardLink)
	mux.HandleFunc("POST /v1/cc/hook", s.ccHook)
	mux.HandleFunc("POST /v1/cc/box", s.ccBoxStart)
	mux.HandleFunc("POST /v1/cc/give", s.socketGive)
	mux.HandleFunc("POST /v1/cc/take", s.socketTake)
	mux.HandleFunc("GET /v1/mail/connect", s.mailConnect)
	mux.HandleFunc("GET /v1/asks", s.listAsks)
	mux.HandleFunc("POST /v1/asks/{id}/answer", s.socketAnswer)
	return mux
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) audit(w http.ResponseWriter, e audit.Entry) bool {
	if err := s.log.Write(e); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log failed; refused: " + err.Error()})
		return false
	}
	return true
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// status: what this sluss runs (for `sluss status`).
func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	var agents []map[string]any
	for _, id := range sortedKeys(s.cfg.Agents) {
		a := s.cfg.Agents[id]
		agents = append(agents, map[string]any{"id": id, "kind": a.Kind, "driver": a.Driver, "image": a.Image,
			"egress": a.Egress, "services": a.Services, "secrets": a.Secrets, "transparent": a.IsTransparent()})
	}
	s.ccMu.Lock()
	boxes := len(s.ccBoxes)
	sessions := len(s.cc)
	halted := s.ccHalt
	s.ccMu.Unlock()
	policy := s.cfg.Network.Policy
	if policy == "" {
		policy = "deny-by-default"
	}
	writeJSON(w, 200, map[string]any{"agents": agents, "boxes": boxes, "sessions": sessions, "halted": halted,
		"network_policy": policy, "rules": sortedKeys(s.cfg.Network.Rules), "dashboard": s.cfg.Dashboard.Addr != ""})
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
