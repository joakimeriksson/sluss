// Package config is sluss's operator configuration (sluss.json): where its socket, data and dashboard are, which
// agents it can run in a box and how, the network rules for every box, the secrets it may swap in, and what Claude
// Code sessions on this computer may never touch. It is trusted input, written by the person who runs sluss, and it
// lives on the host only: never in a project folder, never anywhere a box can write.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/joakimeriksson/sluss/internal/egress"
	"github.com/joakimeriksson/sluss/internal/gitrule"
)

// PackageName reports a valid allow_packages name: 1–40 of a-z, 0-9 and -.
func PackageName(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// Agent is an agent sluss runs in a box when a person types `sluss claude` (or `sluss run <agent>`) in a project.
type Agent struct {
	Kind   string `json:"kind"`   // "claude-code", "codex" or "shell"
	Driver string `json:"driver"` // "docker" or "apple-container"
	Image  string `json:"image"`  // built locally (scripts/build-sandbox.sh); never pulled
	// Egress is the host names the box may reach ("host" = port 443, "host:port"), on top of the network rules.
	Egress []string `json:"egress"`
	// Services are the model APIs the host serves to the box with its own credential: "anthropic" (Claude Code's
	// login or a token), "openai" (an API key), "chatgpt" (Codex's ChatGPT sign-in; codex agents). The box holds
	// surrogates, never the token.
	Services []string `json:"services"`
	// Secrets are names from the top-level secrets given to this box as masked environment variables.
	Secrets []string `json:"secrets"`
	// StateVolume is the prefix of the per-project volume at /home/node (settings, history): <prefix>-<project hash>.
	StateVolume string `json:"state_volume"`
	CacheVolume string `json:"cache_volume"` // optional, shared by every project: /home/node/.cache
	CPUs        string `json:"cpus"`
	Memory      string `json:"memory"`
	Pids        int    `json:"pids"`
	// Transparent: every TCP connection is caught (init + iptables) and DNS answered inside the box, so programs
	// that ignore HTTPS_PROXY are covered too. Required for apple-container. Default true.
	Transparent *bool  `json:"transparent"`
	Network     string `json:"network"` // apple-container: the --internal network to attach
	// Command is what runs in the box (default: claude for claude-code, codex for codex, bash for shell).
	Command []string `json:"command"`
	// Shared: "rw" (default), "ro" or "off": the folder every box shares, at /shared.
	Shared string `json:"shared"`
	// Git: the repositories this agent's boxes may read and push to, on top of the config's own and the project's.
	Git Git `json:"git"`
	// Free (docker): the agent is root in its box and may change it (apt install, npm -g, …); what it installs is
	// saved per project and agent for the next session (`-fresh` starts from the image again). The network, the
	// credentials and the protected files stay as in every box.
	Free bool `json:"free"`
}

// IsTransparent is Transparent with its default (true).
func (a Agent) IsTransparent() bool { return a.Transparent == nil || *a.Transparent }

// Rule is a named network rule, airlock's syntax: patterns are "host", "*.host", "*", "IP", "CIDR", each with an
// optional ":port" or ":*" (no port = every port). Inject names secrets swapped into requests to the hosts this rule
// allows (TLS interception on the host for those hosts only).
type Rule struct {
	Allow   []string `json:"allow"`
	Deny    []string `json:"deny"`
	Inject  []string `json:"inject"`
	Enabled *bool    `json:"enabled"`
}

// On is Enabled with its default (true).
func (r Rule) On() bool { return r.Enabled == nil || *r.Enabled }

// Network is the rules every box follows.
type Network struct {
	Policy string          `json:"policy"` // deny-by-default (default), allow-by-default, allow-always, deny-always
	Rules  map[string]Rule `json:"rules"`
}

// Secret is where a secret's real value comes from, on the host. The box only ever sees a surrogate of the same
// length.
type Secret struct {
	Keychain string `json:"keychain"` // account name in the macOS keychain, service "sluss" (`sluss secret set <name>`)
	Env      string `json:"env"`      // or an environment variable of sluss itself
	EnvName  string `json:"as"`       // the variable name in the box (default: the secret's name)
}

type Config struct {
	Socket    string `json:"socket"`
	DataDir   string `json:"data_dir"`
	Dashboard struct {
		Addr string `json:"addr"` // e.g. "127.0.0.1:47840"; empty = no dashboard
	} `json:"dashboard"`
	Agents map[string]Agent `json:"agents"`
	// DefaultAgents picks the agent for `sluss claude`, `sluss codex` and `sluss run` when no -agent is given, e.g.
	// {"claude": "claude-vm", "codex": "codex-vm"}. Without an entry the agent is the command's own name (run: shell).
	DefaultAgents map[string]string `json:"default_agents"`
	Network       Network           `json:"network"`
	Secrets       map[string]Secret `json:"secrets"`
	// ClaudeCode: Claude Code sessions on this computer report every tool call to sluss through hooks (`sluss hook`),
	// and sluss may refuse it.
	ClaudeCode ClaudeCode `json:"claude_code"`
	// AllowPackages are named sets of grants ("lab": ["192.168.1.7:1883"]) a person can switch on for one box session
	// (`sluss claude -pkg lab`, or the dashboard). Each entry follows egress.ParseGrant.
	AllowPackages map[string][]string `json:"allow_packages"`
	// ProtectInProject are more paths in a project (relative, e.g. "Makefile.local") that are read-only in a box, on
	// top of sluss's own list (.git/config, .git/hooks, .claude, .codex, .mcp.json, .vscode, …).
	ProtectInProject []string `json:"protect_in_project"`
	// Projects are settings per project folder (keys: absolute or ~/ paths).
	Projects map[string]Project `json:"projects"`
	// Git: repositories every box may read and push to (see Git).
	Git Git `json:"git"`
	// Shared is the folder every box has at /shared, for files between agents: dir (default ~/sluss-shared; "off":
	// none). An agent can have it read-only or not at all (its "shared").
	Shared struct {
		Dir string `json:"dir"`
	} `json:"shared"`
	// Approvals: how questions are asked.
	Approvals struct {
		Dialogs string `json:"dialogs"` // "system" (default: a macOS dialog and the dashboard) or "dashboard"
	} `json:"approvals"`
	// Extensions' own configuration, by extension name.
	Extensions map[string]json.RawMessage `json:"extensions"`
}

// ClaudeCode is what sluss refuses Claude Code's tools on this computer, whatever the session's own settings say.
// Paths are absolute or start with ~/. sluss always adds its own data folder to DenyPaths, and Claude Code's settings
// files to ProtectPaths, so an agent cannot read sluss's log or switch its own hooks off.
type ClaudeCode struct {
	DenyPaths    []string `json:"deny_paths"`    // no tool may read or write here
	ProtectPaths []string `json:"protect_paths"` // no tool may write here
}

// Project is what a project's boxes get beyond the project folder.
type Project struct {
	// With are more folders in its boxes, each at /projects/<folder name>: other repositories it needs. "~/work/csim"
	// is read-write, "~/work/nrf-sdk:ro" read-only. `sluss claude -with` adds more for one session.
	With []string `json:"with"`
	// Git: the repositories boxes for this project may read and push to (e.g. the project's own for writing).
	Git Git `json:"git"`
}

// Git names repositories (gitrule patterns: "github.com/contiki-ng/*", "gitlab.com/group/proj"). Once a host is
// named, sluss looks into every request to it (TLS ended on the host) and lets through only these repositories;
// a host never named is decided by the network rules alone. Write (push) implies read.
type Git struct {
	Read  []string `json:"read"`
	Write []string `json:"write"`
}

// GitRules combines the config's, an agent's and a project's repository lists.
func (c *Config) GitRules(a Agent, p Project) (*gitrule.Rules, error) {
	read, write := c.GitLists(a, p)
	return gitrule.New(read, write)
}

// GitLists are the combined repository patterns, read and write.
func (c *Config) GitLists(a Agent, p Project) (read, write []string) {
	for _, g := range []Git{c.Git, a.Git, p.Git} {
		read, write = append(read, g.Read...), append(write, g.Write...)
	}
	return read, write
}

// SplitWith splits a -with / projects.with entry into its folder and whether it is read-only (":ro"; ":rw" or no
// suffix is read-write).
func SplitWith(w string) (dir string, readOnly bool) {
	switch {
	case strings.HasSuffix(w, ":ro"):
		return w[:len(w)-3], true
	case strings.HasSuffix(w, ":rw"):
		return w[:len(w)-3], false
	}
	return w, false
}

// ProjectFor returns the settings of the project folder proj (resolved: keys are compared after resolve).
func (c *Config) ProjectFor(proj string, resolve func(string) string) Project {
	for k, p := range c.Projects {
		if resolve(k) == proj {
			return p
		}
	}
	return Project{}
}

func expand(p string) string {
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[2:])
		}
	}
	return p
}

// Load reads the config file; relative paths are relative to the file's directory.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	base := filepath.Dir(path)
	abs := func(p string) string {
		p = expand(p)
		if p != "" && !filepath.IsAbs(p) {
			p = filepath.Join(base, p)
		}
		return p
	}
	c.Socket, c.DataDir = abs(c.Socket), abs(c.DataDir)
	for _, l := range []*[]string{&c.ClaudeCode.DenyPaths, &c.ClaudeCode.ProtectPaths} {
		for i, p := range *l {
			(*l)[i] = expand(p) // relative paths are refused in Verify: they would depend on where a session runs
		}
	}
	switch c.Shared.Dir {
	case "":
		c.Shared.Dir = expand("~/sluss-shared")
	case "off":
	default:
		c.Shared.Dir = abs(c.Shared.Dir)
	}
	if len(c.Projects) > 0 {
		projects := map[string]Project{}
		for k, p := range c.Projects {
			with := make([]string, len(p.With))
			for i, w := range p.With {
				with[i] = expand(w)
			}
			projects[expand(k)] = Project{With: with, Git: p.Git}
		}
		c.Projects = projects
	}
	return &c, nil
}

// Rules builds the network rules (only the enabled ones).
func (c *Config) Rules() (*egress.Rules, error) {
	var rules []egress.Rule
	for _, name := range sortedKeys(c.Network.Rules) {
		r := c.Network.Rules[name]
		if r.On() {
			rules = append(rules, egress.Rule{Name: name, Allow: r.Allow, Deny: r.Deny})
		}
	}
	return egress.NewRules(egress.Policy(c.Network.Policy), rules)
}

// Inject returns, for the enabled rules that inject secrets, rule name → secret names.
func (c *Config) Inject() map[string][]string {
	out := map[string][]string{}
	for name, r := range c.Network.Rules {
		if r.On() && len(r.Inject) > 0 {
			out[name] = r.Inject
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var knownServices = map[string]bool{"anthropic": true, "openai": true, "chatgpt": true}

// envName is a valid environment variable name for a secret in the box.
func envName(s string) bool {
	if s == "" || len(s) > 64 || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

// Verify checks the config. sluss does not start if this fails.
func (c *Config) Verify() error {
	var errs []string
	if c.Socket == "" || c.DataDir == "" {
		errs = append(errs, "socket and data_dir are required")
	}
	if c.Dashboard.Addr != "" {
		host, port, err := net.SplitHostPort(c.Dashboard.Addr)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() || port == "" || port == "0" {
			errs = append(errs, "dashboard.addr must be a loopback IP address with a port, e.g. 127.0.0.1:47840")
		}
	}
	for _, p := range c.ProtectInProject {
		if cl := path.Clean(p); p == "" || path.IsAbs(p) || cl != p || cl == "." || cl == ".." || strings.HasPrefix(cl, "../") ||
			strings.ContainsAny(p, ",\n") {
			errs = append(errs, fmt.Sprintf("protect_in_project: %q must be a clean relative path inside the project", p))
		}
	}
	if d := c.Shared.Dir; d != "" && d != "off" && (!filepath.IsAbs(d) || strings.ContainsAny(d, ",\n")) {
		errs = append(errs, fmt.Sprintf("shared.dir %q must be an absolute or ~/ path, or off", d))
	}
	for k, p := range c.Projects {
		if !filepath.IsAbs(k) {
			errs = append(errs, fmt.Sprintf("projects: %q must be an absolute or ~/ path", k))
		}
		for _, w := range p.With {
			if d, _ := SplitWith(w); !filepath.IsAbs(d) || strings.ContainsAny(d, ",\n") {
				errs = append(errs, fmt.Sprintf("projects %q: with %q must be an absolute or ~/ path (optionally :ro)", k, w))
			}
		}
	}
	if _, err := c.Rules(); err != nil {
		errs = append(errs, "network: "+err.Error())
	}
	for name, s := range c.Secrets {
		if !envName(name) {
			errs = append(errs, fmt.Sprintf("secret %q: names are A-Z, 0-9 and _ (an environment variable)", name))
		}
		if (s.Keychain == "") == (s.Env == "") {
			errs = append(errs, fmt.Sprintf("secret %q: give exactly one of keychain or env", name))
		}
		if s.EnvName != "" && !envName(s.EnvName) {
			errs = append(errs, fmt.Sprintf("secret %q: as %q is not a valid variable name", name, s.EnvName))
		}
	}
	for name, r := range c.Network.Rules {
		for _, sec := range r.Inject {
			if _, ok := c.Secrets[sec]; !ok {
				errs = append(errs, fmt.Sprintf("network rule %q: inject %q is not one of the secrets", name, sec))
			}
		}
		if len(r.Inject) > 0 {
			for _, p := range r.Allow {
				if strings.HasPrefix(p, "*") && !strings.HasPrefix(p, "*.") {
					errs = append(errs, fmt.Sprintf("network rule %q: a rule that injects secrets cannot allow every host (%q)", name, p))
				}
			}
		}
	}
	if _, err := gitrule.New(c.Git.Read, c.Git.Write); err != nil {
		errs = append(errs, err.Error())
	}
	for k, p := range c.Projects {
		if _, err := gitrule.New(p.Git.Read, p.Git.Write); err != nil {
			errs = append(errs, fmt.Sprintf("project %s: %v", k, err))
		}
	}
	for id, a := range c.Agents {
		if _, err := gitrule.New(a.Git.Read, a.Git.Write); err != nil {
			errs = append(errs, fmt.Sprintf("agent %q: %v", id, err))
		}
	}
	for cmd, id := range c.DefaultAgents {
		a, ok := c.Agents[id]
		want := map[string]string{"claude": "claude-code", "codex": "codex", "run": ""}
		kind, known := want[cmd]
		switch {
		case !known:
			errs = append(errs, fmt.Sprintf("default_agents: %q is not a command (claude, codex, run)", cmd))
		case !ok:
			errs = append(errs, fmt.Sprintf("default_agents: %s: no agent %q", cmd, id))
		case kind != "" && a.Kind != kind:
			errs = append(errs, fmt.Sprintf("default_agents: %s: agent %q is a %s agent, not %s", cmd, id, a.Kind, kind))
		}
	}
	for id, a := range c.Agents {
		switch {
		case a.Kind != "claude-code" && a.Kind != "codex" && a.Kind != "shell":
			errs = append(errs, fmt.Sprintf("agent %q: kind %q is not supported (claude-code, codex, shell)", id, a.Kind))
		case a.Driver != "docker" && a.Driver != "apple-container":
			errs = append(errs, fmt.Sprintf("agent %q: driver %q is not supported (docker, apple-container)", id, a.Driver))
		case a.Driver == "apple-container" && !a.IsTransparent():
			errs = append(errs, fmt.Sprintf("agent %q: apple-container needs transparent networking (its VM has a network card that init switches off)", id))
		case a.Shared != "" && a.Shared != "rw" && a.Shared != "ro" && a.Shared != "off":
			errs = append(errs, fmt.Sprintf("agent %q: shared is rw, ro or off, not %q", id, a.Shared))
		case a.Image == "" || a.StateVolume == "":
			errs = append(errs, fmt.Sprintf("agent %q: image and state_volume are required", id))
		}
		for _, sv := range a.Services {
			if sv == "chatgpt" && a.Kind != "codex" {
				errs = append(errs, fmt.Sprintf("agent %q: the chatgpt service is Codex's sign-in (kind codex)", id))
			}
			if !knownServices[sv] {
				errs = append(errs, fmt.Sprintf("agent %q: service %q is not supported (anthropic, openai, chatgpt)", id, sv))
			}
		}
		for _, sec := range a.Secrets {
			if _, ok := c.Secrets[sec]; !ok {
				errs = append(errs, fmt.Sprintf("agent %q: secret %q is not one of the secrets", id, sec))
			}
		}
		for _, e := range a.Egress {
			if _, err := egress.New([]string{e}); err != nil {
				errs = append(errs, fmt.Sprintf("agent %q: egress %q: %v", id, e, err))
			}
		}
	}
	for _, p := range append(append([]string{}, c.ClaudeCode.DenyPaths...), c.ClaudeCode.ProtectPaths...) {
		if !filepath.IsAbs(p) || filepath.Clean(p) == "/" {
			errs = append(errs, fmt.Sprintf("claude_code: %q must be an absolute path or start with ~/ (and not be /)", p))
		}
	}
	for name, entries := range c.AllowPackages {
		if !PackageName(name) {
			errs = append(errs, fmt.Sprintf("allow_packages: %q: names are a-z, 0-9 and -", name))
		}
		if len(entries) == 0 || len(entries) > 32 {
			errs = append(errs, fmt.Sprintf("allow_packages %q: 1 to 32 entries", name))
		}
		for _, e := range entries {
			if _, err := egress.ParseGrant(e); err != nil {
				errs = append(errs, fmt.Sprintf("allow_packages %q: %q: %v", name, e, err))
			}
		}
	}
	switch c.Approvals.Dialogs {
	case "", "system", "dashboard":
	default:
		errs = append(errs, "approvals.dialogs is system or dashboard")
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// WorkspaceOK refuses folders that must never be given to an agent: it must be an existing folder inside the home
// folder, not the home folder itself, not hidden or under a hidden folder (~/.ssh, ~/.aws, agent logins), not
// ~/Library, and not sluss's own data. Links are resolved first.
func WorkspaceOK(path string, own ...string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if home, err = filepath.EvalSymlinks(home); err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if st, err := os.Stat(real); err != nil || !st.IsDir() {
		return fmt.Errorf("%s is not a folder", path)
	}
	rel, err := filepath.Rel(home, real)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%s must be a folder inside the home folder (not the home folder itself)", path)
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if strings.HasPrefix(part, ".") {
			return fmt.Errorf("%s is or is inside a hidden folder", path)
		}
	}
	if rel == "Library" || strings.HasPrefix(rel, "Library"+string(filepath.Separator)) {
		return fmt.Errorf("%s is inside ~/Library", path)
	}
	for _, d := range own {
		if d == "" {
			continue
		}
		rd, err := filepath.EvalSymlinks(d)
		if err != nil {
			continue
		}
		if r, err := filepath.Rel(real, rd); err == nil && !strings.HasPrefix(r, "..") {
			return fmt.Errorf("%s contains sluss's own data", path)
		}
		if r, err := filepath.Rel(rd, real); err == nil && !strings.HasPrefix(r, "..") {
			return fmt.Errorf("%s is inside sluss's own data", path)
		}
	}
	return nil
}

// DefaultAgent returns the agent for a command (claude, codex, run) when none is named.
func (c *Config) DefaultAgent(cmd string) string {
	if id := c.DefaultAgents[cmd]; id != "" {
		return id
	}
	if cmd == "run" {
		return "shell"
	}
	return cmd
}
