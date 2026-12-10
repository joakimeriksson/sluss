package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/joakimeriksson/sluss/gate"
	"github.com/joakimeriksson/sluss/internal/agents"
	"github.com/joakimeriksson/sluss/internal/audit"
	"github.com/joakimeriksson/sluss/internal/config"
	"github.com/joakimeriksson/sluss/internal/egress"
	"github.com/joakimeriksson/sluss/internal/gitrule"
	"github.com/joakimeriksson/sluss/internal/intercept"
	"github.com/joakimeriksson/sluss/internal/sandbox"
	"github.com/joakimeriksson/sluss/internal/secrets"
	"github.com/joakimeriksson/sluss/internal/services"
)

// An agent in a box (`sluss claude`): the person runs Claude Code as usual, but inside a box sluss starts, with only
// the project folder mounted at /work and the project's own state volume at /home/node, no network except the tunnel
// to sluss (every connection decided on the host and logged), and nothing else from this computer: no home folder,
// no keys, no Docker socket, no credentials (the model API and the secrets are swapped in on the host). sluss
// registers it as a Claude Code session: the dashboard shows its connections, a freeze cuts its network (open
// connections too), and a stop removes the box.
//
// The request stays open while the person works: when `sluss claude` ends (or sluss stops), the box goes.

// BoxStarter starts an interactive agent's box and its tunnel (agents.StartBox in production); route decides every
// stream from the box.
type BoxStarter func(ctx context.Context, a config.Agent, spec sandbox.Spec, route func(string) (net.Conn, error),
	onEgress func(egress.Event), guard func() error, conns *agents.ConnSet) (name string, stop func(), err error)

type ccBox struct {
	stop   func()
	conns  *agents.ConnSet
	kill   chan struct{}
	grants *egress.Grants
	quiet  map[string]time.Time // targets not to ask about again before then (refused, or no answer); under ccMu
	denied time.Time            // the last refusal by the person: questions are refused at once for askCooldown after it
	repos  map[string]bool      // repository grants for this session ("git-read github.com/o/r"); under ccMu
	told   map[string]bool      // refusals the agent has been told about (once each); under ccMu
	// the box itself, for commands sluss runs in it (the process list, stopping a process)
	driver, name, user string
}

type ccBoxReq struct {
	Agent     string   `json:"agent"`   // empty: the config's default for Command
	Command   string   `json:"command"` // claude, codex or run: what `sluss` was asked for
	Project   string   `json:"project"`
	Pane      string   `json:"pane"`
	Workspace string   `json:"herdr_workspace"`
	Allow     []string `json:"allow"`    // `sluss claude -allow`: granted for this session
	Packages  []string `json:"packages"` // `sluss claude -pkg`: allow packages switched on for this session
	Fresh     bool     `json:"fresh"`    // `sluss claude -fresh`: a free agent starts from its image, not what it saved
	With      []string `json:"with"`     // `sluss claude -with`: more folders for this session (path, or path:ro)
}

// maxFolders is the most folders a box gets besides its project.
const maxFolders = 16

// watchDir is a folder whose missing protected paths are watched while a box runs.
type watchDir struct {
	dir     string
	missing []string
}

// extraFolders checks the folders a box gets besides its project (the project's "with" in the config, and -with):
// the same rules as a project folder, none inside another or the project, at most maxFolders; a read-write one gets
// the same protection as the project. It returns them, their watches, and a line each for the dashboard and log.
func (s *Server) extraFolders(proj string, with []string, shared string) ([]sandbox.Folder, []watchDir, []string, error) {
	type want struct {
		dir    string
		ro     bool
		shared bool
	}
	var list []want
	for _, w := range with {
		d, ro := config.SplitWith(strings.TrimSpace(w))
		if d == "" {
			continue
		}
		dir, err := s.projectOK(d)
		if err != nil {
			return nil, nil, nil, err
		}
		if dir == proj {
			continue // the project itself is /work already
		}
		if inside(dir, proj) || inside(proj, dir) {
			return nil, nil, nil, fmt.Errorf("%s and the project %s are inside one another: give folders side by side", dir, proj)
		}
		dup := false
		for i, g := range list {
			if g.dir == dir {
				list[i].ro = list[i].ro && ro // read-write wins
				dup = true
				break
			}
			if inside(g.dir, dir) || inside(dir, g.dir) {
				return nil, nil, nil, fmt.Errorf("%s and %s are inside one another: give one of them", g.dir, dir)
			}
		}
		if !dup {
			list = append(list, want{dir: dir, ro: ro})
		}
	}
	if len(list) > maxFolders {
		return nil, nil, nil, fmt.Errorf("%d folders: at most %d besides the project", len(list), maxFolders)
	}
	// The shared folder last: it is skipped, not refused, when it cannot be given (the project is in it, say).
	var notes []string
	if d, ro := config.SplitWith(shared); d != "" {
		dir, err := s.sharedDir(d)
		for _, g := range list {
			if err == nil && (inside(g.dir, dir) || inside(dir, g.dir)) {
				err = fmt.Errorf("it and %s are inside one another", g.dir)
			}
		}
		if err == nil && (inside(dir, proj) || inside(proj, dir)) {
			err = fmt.Errorf("it and the project are inside one another")
		}
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s: not in this box (%s: %v)", sandbox.SharedTarget, d, err))
		} else {
			list = append(list, want{dir, ro, true})
		}
	}
	var folders []sandbox.Folder
	var watches []watchDir
	var lines []string
	used := map[string]bool{}
	for _, g := range list {
		name := folderName(filepath.Base(g.dir))
		for i := 2; used[name]; i++ {
			name = fmt.Sprintf("%s-%d", folderName(filepath.Base(g.dir)), i)
		}
		used[name] = true
		f := sandbox.Folder{Host: g.dir, Name: name, ReadOnly: g.ro}
		target := sandbox.FolderTarget(name)
		if g.shared {
			f.Target, target = sandbox.SharedTarget, sandbox.SharedTarget
		}
		mode := "read-only"
		if !g.ro {
			mode = "read-write"
			plan, err := planProtection(g.dir, s.cfg.ProtectInProject)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("%s: %w", g.dir, err)
			}
			f.Mounts = plan.mounts
			watches = append(watches, watchDir{g.dir, plan.missing})
		}
		folders = append(folders, f)
		line := fmt.Sprintf("%s (%s) = %s", target, mode, g.dir)
		if g.shared {
			line += ": shared by every box on this computer, for files between agents (every other agent can read what is put here)"
		}
		lines = append(lines, line)
	}
	return folders, watches, append(lines, notes...), nil
}

// sharedDir is the shared folder, created if it is not there yet, checked like a project folder.
func (s *Server) sharedDir(d string) (string, error) {
	if _, err := os.Lstat(d); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return "", err
		}
	}
	return s.projectOK(d)
}

// folderName makes a folder's name usable as /projects/<name>.
func folderName(base string) string {
	var b strings.Builder
	for _, r := range base {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	n := strings.TrimLeft(b.String(), ".-")
	if len(n) > 64 {
		n = n[:64]
	}
	if n == "" {
		n = "folder"
	}
	return n
}

// foldersPrompt tells the agent about the other folders in its box.
func foldersPrompt(lines []string) string {
	return "sluss: besides the project at /work, this box has these folders from the person's computer (the left " +
		"path is where they are in the box):\n- " + strings.Join(lines, "\n- ") +
		"\nThe same protections apply as in /work. Paths relative to /work (../name) do not reach them: use the paths above." +
		" Never put secrets or personal data in /shared."
}

const maxGrants = 64

// projectOK refuses a project folder sluss will not mount: the workspace rules (inside the home folder, not hidden,
// not ~/Library, not sluss's own data), and nothing that is, or holds, a folder sluss denies Claude Code.
func (s *Server) projectOK(p string) (string, error) {
	p = resolve(p)
	if err := config.WorkspaceOK(p, s.cfg.DataDir); err != nil {
		return p, err
	}
	for _, d := range s.ccRules().deny {
		if inside(d, p) {
			return p, errors.New(p + " is inside " + d + ", which sluss denies Claude Code")
		}
		if inside(p, d) {
			return p, errors.New(p + " holds " + d + ", which sluss denies Claude Code; open a folder inside it instead")
		}
	}
	return p, nil
}

// projectHash names a project's own volumes and CA.
func projectHash(proj string) string {
	h := sha256.Sum256([]byte(proj))
	return hex.EncodeToString(h[:6])
}

// savedImage is where a free agent's box is saved for a project: sluss-saved/<agent>-<project hash>:latest.
func savedImage(agent, hash string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(agent) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-_.")
	if name == "" {
		name = "agent"
	}
	return "sluss-saved/" + name + "-" + hash + ":latest"
}

// boxCreds is what a box gets instead of credentials: the surrogates in its environment, and on the host the
// services and swaps that put the real values in on the way out.
type boxCreds struct {
	env      map[string]string
	services map[string]func(net.Conn)
	swaps    map[string]intercept.Swap // secret name → swap
	// tls are services the box reaches at their real name ("chatgpt.com:443"): sluss ends the box's TLS with the
	// project's CA and serves the plain HTTP inside, never the firewall.
	tls map[string]func(net.Conn)
}

func (s *Server) credsFor(id string, a config.Agent) (*boxCreds, error) {
	bc := &boxCreds{env: map[string]string{}, services: map[string]func(net.Conn){}, swaps: map[string]intercept.Swap{},
		tls: map[string]func(net.Conn){}}
	if s.Secrets == nil && (len(a.Secrets) > 0 || slices.ContainsFunc(a.Services, func(n string) bool { return n != "chatgpt" })) {
		return nil, errors.New("this sluss has no secret store")
	}
	for _, name := range a.Services {
		upstream, ok := services.Known(name)
		if !ok {
			return nil, errors.New("unknown service " + name)
		}
		tok := s.serviceToken(name)
		if _, err := tok(); err != nil {
			return nil, fmt.Errorf("service %s: no credential on this computer (%v); %s", name, err, serviceHint[name])
		}
		svc := &services.Service{Name: name, Upstream: upstream, Token: tok, Dial: s.serviceDial, RootCAs: s.UpstreamRoots,
			OnRequest: func(method, path string, status int, note string) {
				_ = s.log.Write(audit.Entry{"event": "service", "cc_session": id, "service": name, "method": method,
					"path": clip(path, 200), "status": status, "note": clip(note, 200)})
			}}
		port := agents.ServicePort[name]
		switch name {
		case "anthropic":
			svc.Surrogate = secrets.NewSurrogate("sk-ant-oat01-sluss-", 64)
			bc.env["ANTHROPIC_BASE_URL"] = fmt.Sprintf("http://127.0.0.1:%d", port)
			bc.env["CLAUDE_CODE_OAUTH_TOKEN"] = svc.Surrogate
		case "openai":
			svc.Surrogate = secrets.NewSurrogate("sk-sluss-", 48)
			bc.env["OPENAI_BASE_URL"] = fmt.Sprintf("http://127.0.0.1:%d/v1", port)
			bc.env["OPENAI_API_KEY"] = svc.Surrogate
			if a.Kind == "codex" {
				auth, _ := json.Marshal(map[string]any{"auth_mode": "apikey", "OPENAI_API_KEY": svc.Surrogate})
				bc.env["SLUSS_CODEX_AUTH"] = string(auth)
				bc.env["SLUSS_CODEX_BASE_URL"] = bc.env["OPENAI_BASE_URL"]
			}
		case "chatgpt":
			if err := s.chatgptService(svc, bc, port); err != nil {
				return nil, fmt.Errorf("service chatgpt: %v; %s", err, serviceHint[name])
			}
		}
		bc.services[agents.ServiceTarget(name)] = svc.Serve
	}
	for _, name := range a.Secrets {
		sec := s.cfg.Secrets[name]
		real, err := s.secretValue(sec)
		if err != nil {
			hint := "run: sluss secret set " + sec.Keychain
			if sec.Env != "" {
				hint = "set " + sec.Env + " in sluss's environment"
			}
			return nil, fmt.Errorf("secret %s: %v; %s", name, err, hint)
		}
		sur := secrets.Surrogate(real)
		if sur == "" {
			return nil, fmt.Errorf("secret %s is too short to swap safely (8 characters at least)", name)
		}
		as := sec.EnvName
		if as == "" {
			as = name
		}
		bc.env[as] = sur
		bc.swaps[name] = intercept.Swap{Surrogate: sur, Real: real}
	}
	return bc, nil
}

var serviceHint = map[string]string{
	"anthropic": "log in to Claude Code on this computer (claude), or run `claude setup-token` and `sluss secret set anthropic`",
	"openai":    "run `sluss secret set openai` with an OpenAI API key",
	"chatgpt":   "sign in to Codex on this computer with ChatGPT (`codex login`), and run codex once if the token has expired",
}

func (s *Server) serviceToken(name string) func() (string, error) {
	switch name {
	case "anthropic":
		return func() (string, error) {
			if v, err := s.Secrets.Get("anthropic"); err == nil {
				return v, nil
			}
			if s.ClaudeLogin == nil {
				return "", errors.New("no anthropic secret")
			}
			return s.ClaudeLogin.Get("")
		}
	case "chatgpt":
		return func() (string, error) {
			if s.CodexLogin == nil {
				return "", errors.New("this sluss does not read Codex's sign-in")
			}
			l, err := s.CodexLogin()
			return l.AccessToken, err
		}
	default:
		return func() (string, error) { return s.Secrets.Get(name) }
	}
}

// codexPaths are the parts of chatgpt.com a box reaches with the person's ChatGPT sign-in: Codex's model API, and,
// for reading only, its usage limits and the account check Codex starts with (which workspace). Never the rest of
// the account: conversations, files, settings, cloud tasks, ChatGPT's apps and connectors (/backend-api/ps/plugins).
var (
	codexReadOnly = []string{"/backend-api/wham/usage", "/backend-api/wham/accounts/check"}
	codexPaths    = append([]string{"/backend-api/codex/"}, codexReadOnly...)
)

// codexRefreshPath is where Codex in the box refreshes its (surrogate) sign-in: sluss answers it with the same
// surrogates; the real sign-in is refreshed by Codex on the host.
const codexRefreshPath = "/sluss/oauth/token"

// chatgptService sets up Codex's ChatGPT sign-in for a box: the box gets an auth.json of surrogates (JWT-shaped
// access and id tokens with the real claims but a random signature, a random refresh token, the real account id),
// the host swaps in the real access token and account id towards chatgpt.com, for Codex's paths only.
func (s *Server) chatgptService(svc *services.Service, bc *boxCreds, port int) error {
	if s.CodexLogin == nil {
		return errors.New("this sluss does not read Codex's sign-in")
	}
	l, err := s.CodexLogin()
	if err != nil {
		return err
	}
	svc.Surrogate = secrets.SurrogateJWT(l.AccessToken, 365*24*time.Hour)
	idTok := secrets.SurrogateJWT(l.IDToken, 365*24*time.Hour)
	refresh := secrets.NewSurrogate("sluss-refresh-", 48)
	svc.Paths, svc.ReadOnly = codexPaths, codexReadOnly
	svc.Header = func(h http.Header) {
		h.Del("Chatgpt-Account-Id")
		if l, err := s.CodexLogin(); err == nil && l.AccountID != "" {
			h.Set("Chatgpt-Account-Id", l.AccountID)
		}
	}
	svc.Local = map[string]http.HandlerFunc{codexRefreshPath: func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RefreshToken string `json:"refresh_token"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req) != nil ||
			subtle.ConstantTimeCompare([]byte(req.RefreshToken), []byte(refresh)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_grant"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"id_token": idTok, "access_token": svc.Surrogate, "refresh_token": refresh})
	}}
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	auth, _ := json.Marshal(map[string]any{
		"auth_mode":      "chatgpt",
		"OPENAI_API_KEY": nil,
		"tokens": map[string]string{"id_token": idTok, "access_token": svc.Surrogate, "refresh_token": refresh,
			"account_id": l.AccountID},
		"last_refresh": time.Now().UTC().Format(time.RFC3339Nano),
	})
	bc.env["SLUSS_CODEX_AUTH"] = string(auth)
	bc.env["SLUSS_CODEX_BASE_URL"] = base + "/backend-api/codex"
	bc.env["SLUSS_CODEX_LOGIN"] = "chatgpt"
	bc.env["CODEX_REFRESH_TOKEN_URL_OVERRIDE"] = base + codexRefreshPath
	// Codex's workspace backend must be https: the box reaches chatgpt.com itself, and sluss answers it (the
	// project's CA, the same paths and swap), so chatgpt.com never goes through the firewall.
	bc.tls["chatgpt.com:443"] = svc.Serve
	return nil
}

func (s *Server) secretValue(sec config.Secret) (string, error) {
	if sec.Env != "" {
		if v := os.Getenv(sec.Env); v != "" {
			return v, nil
		}
		return "", errors.New(sec.Env + " is not set")
	}
	return s.Secrets.Get(sec.Keychain)
}

// serviceDial reaches a model API from the host (not through a box's firewall: the service is sluss's own).
func (s *Server) serviceDial(ctx context.Context, addr string) (net.Conn, error) {
	if s.DialService != nil {
		return s.DialService(ctx, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

func (s *Server) ccBoxStart(w http.ResponseWriter, r *http.Request) {
	var req ccBoxReq
	if err := decode(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if req.Agent == "" {
		req.Agent = s.cfg.DefaultAgent(req.Command)
	}
	a, ok := s.cfg.Agents[req.Agent]
	if !ok {
		writeJSON(w, 400, map[string]string{"error": "no agent " + clip(req.Agent, 60) + " in sluss's config"})
		return
	}
	if s.StartBox == nil {
		writeJSON(w, 501, map[string]string{"error": "this sluss runs no boxes"})
		return
	}
	proj, err := s.projectOK(req.Project)
	if err != nil {
		if !s.audit(w, audit.Entry{"event": "cc_box", "agent": req.Agent, "cwd": clip(proj, 400), "allowed": false,
			"rule": "claude_code.project", "why": clip(err.Error(), 300)}) {
			return
		}
		writeJSON(w, 403, map[string]any{"refused": map[string]string{"rule": "claude_code.project", "why": err.Error()}})
		return
	}
	plan, err := planProtection(proj, s.cfg.ProtectInProject)
	if err != nil {
		if !s.audit(w, audit.Entry{"event": "cc_box", "agent": req.Agent, "cwd": proj, "allowed": false,
			"rule": "project.protect", "why": clip(err.Error(), 300)}) {
			return
		}
		writeJSON(w, 403, map[string]any{"refused": map[string]string{"rule": "project.protect", "why": err.Error()}})
		return
	}
	shared := ""
	if d := s.cfg.Shared.Dir; d != "" && d != "off" && a.Shared != "off" {
		shared = d
		if a.Shared == "ro" {
			shared += ":ro"
		}
	}
	folders, watches, withLines, err := s.extraFolders(proj, append(append([]string{}, s.cfg.ProjectFor(proj, resolve).With...), req.With...), shared)
	if err != nil {
		if !s.audit(w, audit.Entry{"event": "cc_box", "agent": req.Agent, "cwd": proj, "allowed": false,
			"rule": "project.with", "why": clip(err.Error(), 300)}) {
			return
		}
		writeJSON(w, 403, map[string]any{"refused": map[string]string{"rule": "project.with", "why": err.Error()}})
		return
	}
	watches = append([]watchDir{{proj, plan.missing}}, watches...)
	bs := gate.BoxStart{Agent: req.Agent, Project: proj, Pane: clip(req.Pane, 80)}
	for _, f := range folders {
		e := f.Host
		if f.ReadOnly {
			e += ":ro"
		}
		bs.With = append(bs.With, e)
	}
	if name, err := s.extCheck(func(e gate.Extension) error {
		if c, ok := e.(gate.BoxChecker); ok {
			return c.CheckBox(bs)
		}
		return nil
	}); err != nil {
		if !s.audit(w, audit.Entry{"event": "cc_box", "agent": req.Agent, "cwd": proj, "allowed": false,
			"rule": "ext." + name, "why": clip(err.Error(), 300)}) {
			return
		}
		writeJSON(w, 403, map[string]any{"refused": map[string]string{"rule": "ext." + name, "why": err.Error()}})
		return
	}
	grants := egress.NewGrants()
	if len(req.Allow) > maxGrants || len(req.Packages) > maxGrants {
		writeJSON(w, 400, map[string]string{"error": "too many -allow or -pkg entries"})
		return
	}
	for _, e := range req.Allow {
		if _, err := grants.Add(e); err != nil {
			writeJSON(w, 400, map[string]string{"error": "-allow " + clip(e, 100) + ": " + err.Error()})
			return
		}
	}
	fromPkg := map[string]string{} // grant -> the package it came from, for the audit log
	for _, p := range req.Packages {
		s.ccMu.Lock()
		entries, ok := s.packageEntries(p)
		s.ccMu.Unlock()
		if !ok {
			writeJSON(w, 400, map[string]string{"error": "-pkg " + clip(p, 60) + ": no such allow package (sluss.json allow_packages, or the dashboard)"})
			return
		}
		for _, e := range entries {
			k, err := grants.Add(e)
			if err != nil {
				writeJSON(w, 400, map[string]string{"error": "-pkg " + p + ": " + err.Error()})
				return
			}
			fromPkg[k] = p
		}
	}
	id := "box-" + newID()[:12]
	creds, err := s.credsFor(id, a)
	if err != nil {
		_ = s.log.Write(audit.Entry{"event": "cc_box", "agent": req.Agent, "cwd": proj, "allowed": false, "why": clip(err.Error(), 300)})
		writeJSON(w, 412, map[string]string{"error": err.Error()})
		return
	}
	rules, err := s.cfg.Rules()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	grants.Ask = s.asker(id)
	now := time.Now()
	se := &ccSession{ID: id, Kind: a.Kind, Cwd: proj, Pane: clip(req.Pane, 80), Workspace: clip(req.Workspace, 80), Started: now, Last: now,
		Tools: map[string]int{}, Agent: req.Agent}
	guard := func() error {
		s.ccMu.Lock()
		defer s.ccMu.Unlock()
		switch {
		case s.ccHalt:
			return errors.New("refused: every agent session is stopped in the sluss dashboard")
		case se.Frozen:
			return errors.New("refused: this session is frozen in the sluss dashboard")
		}
		return nil
	}
	onEgress := func(e egress.Event) {
		_ = s.log.Write(audit.Entry{"event": "egress", "session": id, "agent": req.Agent, "host": e.Host, "port": e.Port,
			"allowed": e.Allowed, "why": e.Why, "ended": e.Ended, "up": e.Up, "down": e.Down})
		if e.Ended {
			return
		}
		s.ccMu.Lock()
		se.Last = time.Now()
		if e.Allowed {
			se.NetAllowed++
		} else {
			se.NetRefused++
		}
		target := e.Host
		if e.Port > 0 {
			target = net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
		}
		se.Recent = append(se.Recent, ccEvent{TS: time.Now().UTC().Format(time.RFC3339), Hook: "network", Target: clip(target, 200),
			Refused: !e.Allowed, Why: clip(e.Why, 200)})
		if len(se.Recent) > ccRecent {
			se.Recent = se.Recent[len(se.Recent)-ccRecent:]
		}
		s.ccMu.Unlock()
	}
	fw, err := egress.New(a.Egress)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	fw.Rules, fw.Granted, fw.OnEvent = rules, grants, onEgress
	if s.Firewall != nil {
		s.Firewall(fw)
	}
	hash := projectHash(proj)
	spec := sandbox.Spec{Image: a.Image, Workspace: proj, StateVolume: a.StateVolume + "-" + hash, CacheVolume: a.CacheVolume,
		CPUs: a.CPUs, Memory: a.Memory, Pids: a.Pids, Transparent: a.IsTransparent(), Network: a.Network, Env: map[string]string{},
		Mounts: plan.mounts, Folders: folders}
	inbox := s.inboxDir(id)
	if err := os.MkdirAll(inbox, 0o755); err != nil {
		writeJSON(w, 500, map[string]string{"error": "the session's inbox: " + err.Error()})
		return
	}
	spec.Folders = append(append([]sandbox.Folder{}, folders...), sandbox.Folder{Host: inbox, Name: "sluss-inbox",
		Target: sandbox.InboxTarget, ReadOnly: true})
	creds.env["SLUSS_INBOX"] = sandbox.InboxTarget
	withLines = append(withLines, sandbox.InboxTarget+" (read-only) = files your person gives you for a while (sluss give); "+
		"each is a file of its own (changes to the original do not reach it) and is removed when its time is up")
	if len(withLines) > 0 {
		var env []string
		for _, f := range folders {
			if f.Target == sandbox.SharedTarget {
				creds.env["SLUSS_SHARED"] = sandbox.SharedTarget
				continue
			}
			mode := "rw"
			if f.ReadOnly {
				mode = "ro"
			}
			env = append(env, f.Name+"="+sandbox.FolderTarget(f.Name)+":"+mode)
		}
		if len(env) > 0 {
			creds.env["SLUSS_PROJECTS"] = strings.Join(env, " ")
		}
		s.ccMu.Lock()
		se.With = withLines
		s.ccMu.Unlock()
	}
	if a.Free {
		spec.Free, spec.SaveAs, spec.Fresh = true, savedImage(req.Agent, hash), req.Fresh
		creds.env["IS_SANDBOX"] = "1" // Claude Code: root in a sandbox, not on someone's computer
		s.ccMu.Lock()
		se.Free = true
		s.ccMu.Unlock()
	}
	spec.OnStart = func(i sandbox.StartInfo) {
		s.ccMu.Lock()
		se.Image, se.Resumed, se.User = i.Image, i.Resumed, i.User
		s.ccMu.Unlock()
	}
	spec.OnSave = func(r sandbox.SaveReport) {
		e := audit.Entry{"event": "cc_save", "cc_session": id, "image": r.Image, "saved": r.Saved, "changed": r.Changed,
			"where": r.Where, "packages_added": r.Added, "packages_removed": r.Removed, "size": r.Size, "layers": r.Layers,
			"took": r.Duration}
		if r.Error != "" {
			e["error"] = clip(r.Error, 300)
		}
		_ = s.log.Write(e)
		why := fmt.Sprintf("saved for the next session: %d files changed", r.Changed)
		if r.Changed < 0 {
			why = "saved for the next session"
		}
		if len(r.Added) > 0 {
			why += ", installed " + strings.Join(r.Added, " ")
		}
		if !r.Saved {
			why = r.Error
		}
		s.ccMu.Lock()
		se.Saving, se.Save = false, &r
		se.Recent = append(se.Recent, ccEvent{TS: time.Now().UTC().Format(time.RFC3339), Hook: "save", Target: r.Image,
			Refused: !r.Saved, Why: clip(why, 400)})
		if len(se.Recent) > ccRecent {
			se.Recent = se.Recent[len(se.Recent)-ccRecent:]
		}
		s.ccMu.Unlock()
	}
	router := agents.Router{Firewall: fw, MCP: s.mailBoxDial(id, proj, se.Pane, a.Kind), Services: creds.services}
	if router.Services == nil {
		router.Services = map[string]func(net.Conn){}
	}
	router.Services[agents.MailHookTarget] = s.mailHookServe(id)
	inject := s.cfg.Inject()
	injecting := len(inject) > 0 && len(creds.swaps) > 0
	gitRules, err := s.cfg.GitRules(a, s.cfg.ProjectFor(proj, resolve))
	if err != nil { // Verify checked them; a refusal all the same
		writeJSON(w, 500, map[string]string{"error": "git rules: " + err.Error()})
		return
	}
	watching := !gitRules.Empty()
	{
		read, write := s.cfg.GitLists(a, s.cfg.ProjectFor(proj, resolve))
		var lines []string
		for _, r := range read {
			lines = append(lines, "read "+r)
		}
		for _, r := range write {
			lines = append(lines, "write "+r)
		}
		s.ccMu.Lock()
		se.Git = lines
		s.ccMu.Unlock()
	}
	var ca *intercept.CA
	if injecting || watching || len(creds.tls) > 0 {
		ca, err = intercept.LoadOrCreateCA(filepath.Join(s.cfg.DataDir, "ca", hash))
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": "the project's CA: " + err.Error()})
			return
		}
		spec.Env["SLUSS_CA_PEM"] = string(ca.CertPEM())
		for k, v := range caEnv {
			creds.env[k] = v
		}
		for target, serve := range creds.tls {
			host, _, _ := net.SplitHostPort(target)
			router.Services[target] = func(box net.Conn) {
				serve(tls.Server(box, &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
					GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return ca.Leaf(host) }}))
			}
		}
	}
	if injecting || watching {
		router.Intercept = func(host string, port int) func(net.Conn, func(context.Context, string) (net.Conn, error)) {
			var swaps []intercept.Swap
			if injecting {
				for _, rule := range rules.AllowedBy(host, port) {
					for _, name := range inject[rule] {
						if sw, ok := creds.swaps[name]; ok {
							swaps = append(swaps, sw)
						}
					}
				}
			}
			watch := gitRules.Watches(host)
			if len(swaps) == 0 && !watch {
				return nil
			}
			if watch && port != 443 {
				// git over another port (ssh on 22, git:// on 9418) cannot be looked into: refused here, whatever the
				// network rules say, so the repository lists cannot be gone round.
				return func(box net.Conn, _ func(context.Context, string) (net.Conn, error)) {
					_ = s.log.Write(audit.Entry{"event": "intercept", "session": id, "host": host, "status": 0,
						"note": fmt.Sprintf("port %d to a git host refused: only HTTPS (443) can be checked against the repository lists", port)})
					_ = box.Close()
				}
			}
			return func(box net.Conn, dial func(context.Context, string) (net.Conn, error)) {
				p := &intercept.Proxy{CA: ca, Dial: dial, Swaps: swaps, RootCAs: s.UpstreamRoots,
					OnRequest: func(h, method, path string, status int, note string) {
						_ = s.log.Write(audit.Entry{"event": "intercept", "session": id, "host": h, "method": method,
							"path": clip(path, 200), "status": status, "note": clip(note, 200)})
					}}
				if watch {
					p.Check = s.gitCheck(id, host, gitRules)
				}
				p.Serve(box, host, port)
			}
		}
	}
	conns := &agents.ConnSet{}
	for _, k := range grants.List() { // logged before the box (and so the grant) exists
		e := audit.Entry{"event": "cc_grant", "cc_session": id, "target": k, "granted": true, "by": "sluss claude -allow"}
		if p := fromPkg[k]; p != "" {
			e["by"], e["package"] = "sluss claude -pkg", p
		}
		if !s.audit(w, e) {
			return
		}
	}
	name, stop, err := s.StartBox(r.Context(), a, spec, router.Route, onEgress, guard, conns)
	if err != nil {
		_ = s.log.Write(audit.Entry{"event": "cc_box", "agent": req.Agent, "cwd": proj, "allowed": false, "why": clip(err.Error(), 300)})
		writeJSON(w, 500, map[string]string{"error": "starting the box: " + err.Error()})
		return
	}
	se.Box = name
	b := &ccBox{stop: stop, conns: conns, kill: make(chan struct{}), grants: grants, quiet: map[string]time.Time{},
		repos: map[string]bool{}, told: map[string]bool{}, driver: a.Driver, name: name, user: boxUser(a.Free)}
	s.ccMu.Lock()
	s.ccEvict()
	s.cc[id] = se
	s.ccBoxes[id] = b
	s.ccMu.Unlock()
	stopUsage := s.startUsage(id, se, a.Driver, name, b.user)
	wctx, wstop := context.WithCancel(context.Background())
	watched := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		for _, wd := range watches {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s.watchProtected(wctx, id, wd.dir, wd.missing)
			}()
		}
		wg.Wait()
		close(watched)
	}()
	end := func(why string) {
		stopUsage() // before the box goes: nothing is run in a box that is stopping
		if a.Free {
			s.ccMu.Lock()
			se.Saving = true
			s.ccMu.Unlock()
		}
		stop()
		wstop() // one last look, after the box is gone
		<-watched
		s.endInbox(id)
		s.ccMu.Lock()
		se.Ended = true
		delete(s.ccBoxes, id)
		for k, a := range s.asks { // its open questions go with it (their connections are refused)
			if a.Session == id {
				delete(s.asks, k)
				close(a.done)
			}
		}
		usage := se.usage
		s.ccMu.Unlock()
		s.usageSummary(id, usage)
		_ = s.log.Write(audit.Entry{"event": "cc_session", "cc_session": id, "what": "end", "box": name, "source": why})
	}
	if !s.audit(w, audit.Entry{"event": "cc_session", "cc_session": id, "what": "start", "box": name, "agent": req.Agent, "kind": a.Kind,
		"cwd": proj, "pane": se.Pane, "allowed": true, "services": a.Services, "secrets": a.Secrets, "free": a.Free,
		"fresh": req.Fresh, "image": se.Image, "resumed": se.Resumed, "with": withLines}) {
		end("audit failed")
		return
	}
	command := a.Command
	if len(command) == 0 {
		command = []string{"bash"}
		switch a.Kind {
		case "claude-code":
			command = []string{"claude", "--mcp-config", agents.MailMCPConfig, "--settings", agents.MailHookSettings}
			if len(withLines) > 0 {
				command = append(command, "--append-system-prompt", foldersPrompt(withLines))
			}
		case "codex":
			command = []string{agents.TunnelBin, "codex"}
		}
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(200)
	user := sandbox.User
	if a.Free {
		// root, but started through as-root: every capability a package manager does not need is gone for good,
		// network administration above all (a VM box still has its switched-off network card).
		user = sandbox.Root
		command = append([]string{agents.TunnelBin, "as-root", "--"}, command...)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"session": id, "box": name, "agent": req.Agent, "driver": a.Driver, "env": creds.env,
		"command": command, "user": user, "image": se.Image, "resumed": se.Resumed, "with": withLines})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	select {
	case <-r.Context().Done():
		end("the agent's terminal closed")
	case <-b.kill:
		end("stopped in the dashboard")
	}
}

// caEnv points the usual tools at the bundle init wrote (the system's roots plus the project's CA).
var caEnv = map[string]string{
	"CODEX_CA_CERTIFICATE": "/run/sluss/ca-bundle.crt",
	"SSL_CERT_FILE":        "/run/sluss/ca-bundle.crt",
	"NODE_EXTRA_CA_CERTS":  "/run/sluss/ca.crt",
	"REQUESTS_CA_BUNDLE":   "/run/sluss/ca-bundle.crt",
	"CURL_CA_BUNDLE":       "/run/sluss/ca-bundle.crt",
	"GIT_SSL_CAINFO":       "/run/sluss/ca-bundle.crt",
	"PIP_CERT":             "/run/sluss/ca-bundle.crt",
}

// StopBoxes removes every container still running (the gate is stopping).
func (s *Server) StopBoxes() {
	s.ccMu.Lock()
	var stops []func()
	for _, b := range s.ccBoxes {
		stops = append(stops, b.stop)
	}
	s.ccMu.Unlock()
	for _, f := range stops {
		f()
	}
}

// dashCCGrant adds to, or takes from, a running container session's own egress list: a host, host:port, IP or IP:port
// the person allows for this session only. Taking a grant back stops new connections; freezing cuts open ones.
func (s *Server) dashCCGrant(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Entry   string `json:"entry"`
		Package string `json:"package"` // instead of entry: every entry of an allow package
		Remove  bool   `json:"remove"`
	}
	if err := decode(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	id := r.PathValue("id")
	s.ccMu.Lock()
	b := s.ccBoxes[id]
	entries := []string{req.Entry}
	pkgOK := true
	if req.Package != "" {
		entries, pkgOK = s.packageEntries(req.Package)
	}
	s.ccMu.Unlock()
	if b == nil {
		writeJSON(w, 404, map[string]string{"error": "no running container for this session"})
		return
	}
	if !pkgOK {
		writeJSON(w, 404, map[string]string{"error": "no such allow package"})
		return
	}
	var keys []string
	for _, e := range entries {
		k, err := parseGrantKey(e)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		keys = append(keys, k)
	}
	if !req.Remove && len(s.sessionGrants(id, b))+len(keys) > maxGrants {
		writeJSON(w, 400, map[string]string{"error": "this session has too many grants"})
		return
	}
	for _, k := range keys {
		e := audit.Entry{"event": "cc_grant", "cc_session": id, "target": k, "granted": !req.Remove, "by": "dashboard"}
		if req.Package != "" {
			e["package"] = req.Package
		}
		if !s.audit(w, e) {
			return
		}
	}
	for _, k := range keys {
		if gitrule.IsKey(k) {
			s.ccMu.Lock()
			if req.Remove {
				delete(b.repos, k)
			} else {
				b.repos[k] = true
			}
			s.ccMu.Unlock()
			continue
		}
		if req.Remove {
			b.grants.Remove(k)
		} else if _, err := b.grants.Add(k); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
	}
	if !req.Remove { // allowed now: stop not asking about them
		s.ccMu.Lock()
		for _, k := range keys {
			delete(b.quiet, k)
		}
		s.ccMu.Unlock()
	}
	writeJSON(w, 200, map[string]any{"grants": s.sessionGrants(id, b)})
}

// dashCCStop removes a session's container (the person's Claude Code ends with it).
func (s *Server) dashCCStop(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.ccMu.Lock()
	b := s.ccBoxes[id]
	s.ccMu.Unlock()
	if b == nil {
		writeJSON(w, 404, map[string]string{"error": "no running container for this session"})
		return
	}
	if !s.audit(w, audit.Entry{"event": "cc_stop", "cc_session": id, "by": "dashboard"}) {
		return
	}
	select {
	case <-b.kill:
	default:
		close(b.kill)
	}
	writeJSON(w, 200, map[string]bool{"stopped": true})
}

// parseGrantKey checks a grant: a repository ("git-read github.com/o/r", "git-write …") or a network target.
func parseGrantKey(e string) (string, error) {
	if gitrule.IsKey(strings.TrimSpace(e)) {
		return gitrule.ParseKey(e)
	}
	return egress.ParseGrant(e)
}

// sessionGrants lists a session's network and repository grants.
func (s *Server) sessionGrants(id string, b *ccBox) []string {
	s.ccMu.Lock()
	defer s.ccMu.Unlock()
	return append(b.grants.List(), sortedTrue(b.repos)...)
}

func sortedTrue(m map[string]bool) []string {
	var out []string
	for k, v := range m {
		if v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// gitCheck decides each request to a watched git host: the repository lists, then the session's grants, then the
// person (asked like for a host). A refusal is also told to the agent once per repository, through its messages, so
// it knows why git said 403 and that it can ask with request_access.
func (s *Server) gitCheck(id, host string, rules *gitrule.Rules) func(r *http.Request) (bool, string) {
	ask := s.asker(id)
	return func(r *http.Request) (bool, string) {
		s.ccMu.Lock()
		var granted []string
		if b := s.ccBoxes[id]; b != nil {
			granted = sortedTrue(b.repos)
		}
		s.ccMu.Unlock()
		d := rules.CheckRaw(host, r.Method, r.URL.Path, r.URL.RawPath, r.URL.RawQuery, granted...)
		if d.Allowed {
			return true, d.Why
		}
		key := d.Key()
		if key == "" {
			return false, d.Why
		}
		if ask(key) {
			s.noteGit(id, key, false, "allowed by the person for this session")
			return true, "allowed by the person: " + key
		}
		s.noteGit(id, key, true, d.Why)
		s.tellRefused(id, key, d.Why)
		return false, d.Why
	}
}

// tellRefused puts a note from sluss in the session's messages (the mail hook shows it to Claude Code), once per key.
func (s *Server) tellRefused(id, key, why string) {
	s.ccMu.Lock()
	b := s.ccBoxes[id]
	first := b != nil && !b.told[key]
	if first {
		b.told[key] = true
	}
	s.ccMu.Unlock()
	if !first {
		return
	}
	_ = s.mailHub().Notice(id, "sluss refused "+key+": "+why+". If the task needs it, ask your person with the "+
		"request_access tool (target \""+key+"\") and a one-sentence reason; do not try to reach it another way.")
}

// noteGit shows a repository decision in the session's trace (refusals, and what the person allowed); requests the
// lists allow are only in the audit log.
func (s *Server) noteGit(id, key string, refused bool, why string) {
	s.ccMu.Lock()
	defer s.ccMu.Unlock()
	se, ok := s.cc[id]
	if !ok {
		return
	}
	if n := len(se.Recent); refused && n > 0 && se.Recent[n-1].Hook == "git" && se.Recent[n-1].Target == key && se.Recent[n-1].Refused {
		return // git retries: once is enough
	}
	se.Recent = append(se.Recent, ccEvent{TS: time.Now().UTC().Format(time.RFC3339), Hook: "git", Target: key, Refused: refused,
		Why: clip(why, 300)})
	if len(se.Recent) > ccRecent {
		se.Recent = se.Recent[len(se.Recent)-ccRecent:]
	}
}
