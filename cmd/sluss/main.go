// Command sluss is a sandbox for AI coding agents on this computer, and the control plane for every agent session.
//
//	sluss serve [-config ~/.sluss/sluss.json]       run sluss (under launchd: scripts/install-launchd.sh)
//	sluss claude [-agent claude] [-C dir] [-allow target]... [-pkg name]... [claude args]
//	                                               Claude Code in a box: only dir, network only through sluss
//	sluss run -agent shell [-C dir] [-- cmd args]  any configured agent, or a command in its box
//	sluss hook [-fail-open]                        Claude Code's hook command (every session on this computer)
//	sluss give [-s session] [-for 1h] file...      copies files into a box's /inbox (read-only), for a while
//	sluss take [-s session] name...                takes given files back before their time is up
//	sluss mail [-as claude|codex]                  messages between agents: a stdio MCP server
//	sluss monitor                                  follow decisions live and answer questions in the terminal
//	sluss dashboard                                open the dashboard (a one-time login link)
//	sluss status                                   what sluss runs
//	sluss secret set|delete <name>                 a secret in the macOS keychain (service "sluss")
//	sluss verify-audit                             check the audit log's hash chain
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/joakimeriksson/sluss/internal/agents"
	"github.com/joakimeriksson/sluss/internal/audit"
	"github.com/joakimeriksson/sluss/internal/config"
	"github.com/joakimeriksson/sluss/internal/egress"
	"github.com/joakimeriksson/sluss/internal/sandbox"
	"github.com/joakimeriksson/sluss/internal/secrets"
	"github.com/joakimeriksson/sluss/internal/server"
)

const (
	defaultConfig = "~/.sluss/sluss.json"
	defaultSocket = "~/.sluss/sluss.sock"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	cfgFlag := func() *string { return fs.String("config", defaultConfig, "sluss configuration") }
	switch os.Args[1] {
	case "serve":
		cfg := cfgFlag()
		_ = fs.Parse(os.Args[2:])
		os.Exit(serve(expandHome(*cfg)))
	case "claude", "codex", "run":
		sock := fs.String("socket", defaultSocket, "sluss's socket")
		def := os.Args[1]
		if def == "run" {
			def = "shell"
		}
		agent := fs.String("agent", "", "agent id in sluss's config (default: default_agents."+os.Args[1]+" in the config, else "+def+")")
		dir := fs.String("C", ".", "project folder, mounted at /work")
		var allow, pkgs, with listFlag
		fs.Var(&allow, "allow", "also allow, for this session only: host, host:port, IP or IP:port (repeatable)")
		fs.Var(&pkgs, "pkg", "switch on an allow package for this session (repeatable)")
		fs.Var(&with, "with", "another folder in the box, at /projects/<name>: path, or path:ro for read-only (repeatable; a project's own list is in the config: projects.<folder>.with)")
		fresh := fs.Bool("fresh", false, "a free agent: start from its image, not from what it installed before")
		_ = fs.Parse(os.Args[2:])
		os.Exit(runBox(*sock, os.Args[1], *agent, *dir, allow, pkgs, with, fs.Args(), os.Args[1] == "run", *fresh))
	case "mail":
		sock := fs.String("socket", defaultSocket, "sluss's socket")
		as := fs.String("as", "claude", "who is connecting: claude or codex")
		_ = fs.Parse(os.Args[2:])
		os.Exit(mailBridge(*sock, *as))
	case "hook":
		sock := fs.String("socket", defaultSocket, "sluss's socket")
		failOpen := fs.Bool("fail-open", false, "let tool calls through when sluss cannot be reached (default: refuse them)")
		_ = fs.Parse(os.Args[2:])
		os.Exit(hook(*sock, *failOpen))
	case "monitor":
		cfg := cfgFlag()
		_ = fs.Parse(os.Args[2:])
		os.Exit(monitor(expandHome(*cfg)))
	case "dashboard":
		cfg := cfgFlag()
		_ = fs.Parse(os.Args[2:])
		os.Exit(openDashboard(expandHome(*cfg)))
	case "give", "take":
		sock := fs.String("socket", defaultSocket, "sluss's socket")
		session := fs.String("s", "", "the box session (its first characters do); default: the only box for this folder, or the only box")
		dur := "1h"
		if os.Args[1] == "give" {
			fs.StringVar(&dur, "for", "1h", "how long the box has the files: 30m, 2h, … or session (until it ends)")
		}
		_ = fs.Parse(os.Args[2:])
		if os.Args[1] == "give" {
			os.Exit(give(*sock, *session, dur, fs.Args()))
		}
		os.Exit(take(*sock, *session, fs.Args()))
	case "status":
		sock := fs.String("socket", defaultSocket, "sluss's socket")
		_ = fs.Parse(os.Args[2:])
		os.Exit(status(*sock))
	case "secret":
		_ = fs.Parse(os.Args[2:])
		os.Exit(secretCmd(fs.Args()))
	case "verify-audit":
		cfg := cfgFlag()
		_ = fs.Parse(os.Args[2:])
		c, err := config.Load(expandHome(*cfg))
		if err != nil {
			fail(err)
		}
		n, err := audit.Verify(filepath.Join(c.DataDir, "audit.jsonl"))
		if err != nil {
			fail(fmt.Errorf("audit log: %w (after %d entries)", err, n))
		}
		fmt.Printf("OK: %d entries, chain intact\n", n)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: sluss serve|claude|codex|run|give|take|hook|mail|monitor|dashboard|status|secret|verify-audit [flags]")
	os.Exit(2)
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[2:])
		}
	}
	return p
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "sluss:", err)
	os.Exit(1)
}

// socketClient talks to sluss over its socket; timeout 0 = none (a box session lasts as long as the person works).
func socketClient(sock string, timeout time.Duration) *http.Client {
	sock = expandHome(sock)
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}, Timeout: timeout}
}

// absWith makes -with folders absolute (from this terminal's folder), keeping a :ro / :rw suffix.
func absWith(with []string) []string {
	out := make([]string, 0, len(with))
	for _, w := range with {
		suffix := ""
		if strings.HasSuffix(w, ":ro") || strings.HasSuffix(w, ":rw") {
			w, suffix = w[:len(w)-3], w[len(w)-3:]
		}
		if abs, err := filepath.Abs(expandHome(w)); err == nil {
			w = abs
		}
		out = append(out, w+suffix)
	}
	return out
}

// listFlag is a repeatable string flag.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// runBox asks sluss for a box for this project folder and attaches this terminal to the agent in it. Arguments after
// the flags go to the agent (e.g. claude --continue), or with run replace its command. The box goes when the agent
// ends.
func runBox(sock, command, agent, dir string, allow, pkgs, with, args []string, replace, fresh bool) int {
	abs, err := filepath.Abs(expandHome(dir))
	if err != nil {
		fail(err)
	}
	body, _ := json.Marshal(map[string]any{"agent": agent, "command": command, "project": abs, "pane": os.Getenv("HERDR_PANE_ID"),
		"herdr_workspace": os.Getenv("HERDR_WORKSPACE_ID"), "allow": allow, "packages": pkgs, "fresh": fresh, "with": absWith(with)})
	fmt.Fprintf(os.Stderr, "sluss: starting a box for %s …\n", abs)
	resp, err := socketClient(sock, 0).Post("http://sluss/v1/cc/box", "application/json", strings.NewReader(string(body)))
	if err != nil {
		fail(fmt.Errorf("is sluss running? %w", err))
	}
	defer resp.Body.Close() // this ends the session: sluss removes the box
	var start struct {
		Session string            `json:"session"`
		Box     string            `json:"box"`
		Agent   string            `json:"agent"`
		Driver  string            `json:"driver"`
		Env     map[string]string `json:"env"`
		Command []string          `json:"command"`
		User    string            `json:"user"`
		Image   string            `json:"image"`
		Resumed bool              `json:"resumed"`
		With    []string          `json:"with"`
		Error   string            `json:"error"`
		Refused *struct {
			Why string `json:"why"`
		} `json:"refused"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&start); err != nil || start.Box == "" {
		switch {
		case start.Refused != nil:
			fail(fmt.Errorf("refused: %s", start.Refused.Why))
		case start.Error != "":
			fail(fmt.Errorf("%s", start.Error))
		default:
			fail(fmt.Errorf("sluss did not start a box: %v", err))
		}
	}
	fmt.Fprintf(os.Stderr, "sluss: session %s, agent %s, in box %s (%s): only %s is visible (as /work); every connection goes through sluss.\n",
		start.Session, start.Agent, start.Box, start.Driver, abs)
	if len(allow) > 0 || len(pkgs) > 0 {
		fmt.Fprintf(os.Stderr, "sluss: also allowed for this session: %s\n", strings.Join(append(append([]string{}, allow...), pkgs...), " "))
	}
	for _, w := range start.With {
		fmt.Fprintf(os.Stderr, "sluss: also in the box: %s\n", w)
	}
	fmt.Fprintln(os.Stderr, "sluss: anything else it tries to reach is asked about (dialog, dashboard, sluss monitor).")
	if start.User == sandbox.Root {
		from := "image " + start.Image
		if start.Resumed {
			from = "what it installed before (" + start.Image + "; -fresh starts from the image again)"
		}
		fmt.Fprintf(os.Stderr, "sluss: free box: the agent is root and may install anything in it; it starts from %s, and what it changes is saved when it ends.\n", from)
	}
	env := map[string]string{}
	for k, v := range start.Env {
		env[k] = v
	}
	for _, k := range []string{"TERM", "COLORTERM", "LANG"} {
		if v := os.Getenv(k); v != "" {
			env[k] = v
		}
	}
	argv := append(append([]string{}, start.Command...), args...)
	if replace && len(args) > 0 {
		argv = args
		// A free box's commands are started through as-root (root without network administration): so is this one.
		if c := start.Command; len(c) >= 3 && c[1] == "as-root" && c[2] == "--" {
			argv = append(append([]string{}, c[:3]...), args...)
		}
	}
	// A terminal only when there is one: a script, a pipe or a command run by another program has none, and docker
	// refuses -t then.
	bin, eargs, err := sandbox.ExecArgs(start.Driver, start.Box, start.User, argv, env, isTerminal(os.Stdin))
	if err != nil {
		fail(err)
	}
	cmd := exec.Command(bin, eargs...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	signal.Ignore(os.Interrupt) // Ctrl-C belongs to the agent in the box
	err = cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sluss:", err)
		return 1
	}
	return 0
}

// hook is Claude Code's hook command (SessionStart, SessionEnd, PreToolUse): it forwards the event to the gate and,
// for a tool call the gate refuses, tells Claude Code to deny it. It never allows anything itself: a call the gate
// does not refuse goes on to the session's own permission rules. Only what the gate needs is sent (paths, URL, the
// shell command), never file contents or edits. When the gate cannot be reached, tool calls are refused unless
// -fail-open is given; other events pass.
func hook(sock string, failOpen bool) int {
	if strings.HasPrefix(sock, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			sock = filepath.Join(h, sock[2:])
		}
	}
	dial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}
	return runHook(dial, failOpen, os.Stdin, os.Stdout)
}

func runHook(dial func(context.Context) (net.Conn, error), failOpen bool, stdin io.Reader, stdout io.Writer) int {
	raw, _ := io.ReadAll(io.LimitReader(stdin, 16<<20))
	var in map[string]any
	if err := json.Unmarshal(raw, &in); err != nil {
		fmt.Fprintln(os.Stderr, "sluss hook: input is not JSON:", err)
		return 0
	}
	event, _ := in["hook_event_name"].(string)
	pre := event == "PreToolUse"
	deny := func(reason string) int {
		out, _ := json.Marshal(map[string]any{"hookSpecificOutput": map[string]string{
			"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason}})
		fmt.Fprintln(stdout, string(out))
		return 0
	}
	keep := map[string]any{}
	for _, k := range []string{"session_id", "cwd", "hook_event_name", "tool_name", "source", "reason"} {
		if v, ok := in[k]; ok {
			keep[k] = v
		}
	}
	if ti, ok := in["tool_input"].(map[string]any); ok {
		small := map[string]any{}
		for _, k := range []string{"file_path", "notebook_path", "path", "pattern", "url", "command"} {
			if v, ok := ti[k].(string); ok {
				if len(v) > 8000 {
					v = v[:8000]
				}
				small[k] = v
			}
		}
		keep["tool_input"] = small
	}
	body, _ := json.Marshal(map[string]any{"input": keep, "pane": os.Getenv("HERDR_PANE_ID"),
		"herdr_workspace": os.Getenv("HERDR_WORKSPACE_ID")})
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dial(ctx)
	}}, Timeout: 5 * time.Second}
	unreachable := func(err error) int {
		if pre && !failOpen {
			return deny("sluss is not reachable (" + err.Error() + "), so this tool call is refused. Start it " +
				"(sluss serve, or launchctl kickstart), or take the sluss hooks out of Claude Code's settings.")
		}
		return 0
	}
	resp, err := c.Post("http://gate/v1/cc/hook", "application/json", strings.NewReader(string(body)))
	if err != nil {
		return unreachable(err)
	}
	defer resp.Body.Close()
	var out struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
		Error    string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != 200 {
		if err == nil {
			err = fmt.Errorf("HTTP %d: %s", resp.StatusCode, out.Error)
		}
		return unreachable(err)
	}
	if pre && out.Decision == "deny" {
		return deny(out.Reason)
	}
	return 0
}

// promptScript shows a dialog (not a notification: clicking one of osascript's opens Script Editor). No button is
// the default and there is no cancel button, so a stray Return or Escape answers nothing. The texts are arguments,
// never part of the script: a target name comes from the sandbox.
var promptScript = []string{
	"on run argv",
	"activate",
	"beep",
	"try",
	`set r to display dialog (item 2 of argv) with title (item 1 of argv) buttons {"Deny", "Open sluss", "Allow for the session"} with icon caution giving up after ((item 3 of argv) as integer)`,
	"on error",
	`return ""`,
	"end try",
	`if gave up of r then return ""`,
	"return button returned of r",
	"end run",
}

// prompt asks the person in a macOS dialog; the dialog closes when ctx is done (answered in the dashboard, timed out).
func prompt(ctx context.Context, title, text string) string {
	secs := 60
	if d, ok := ctx.Deadline(); ok {
		secs = max(1, int(time.Until(d).Seconds()))
	}
	args := []string{}
	for _, l := range promptScript {
		args = append(args, "-e", l)
	}
	out, err := exec.CommandContext(ctx, "/usr/bin/osascript", append(args, title, text, fmt.Sprint(secs))...).Output()
	if err != nil {
		return ""
	}
	switch strings.TrimSpace(string(out)) {
	case "Allow for the session":
		return "allow"
	case "Deny":
		return "deny"
	case "Open sluss":
		return "open"
	}
	return ""
}

// mailBridge is sluss-mail as a stdio MCP server for Claude Code or Codex on this computer: it connects to the
// gate's socket and copies stdin and stdout to it. The gate does the rest.
func mailBridge(sock, as string) int {
	cwd, _ := os.Getwd()
	c, err := net.Dial("unix", expandHome(sock))
	if err != nil {
		fmt.Fprintln(os.Stderr, "sluss mail: is sluss running?", err)
		return 1
	}
	defer c.Close()
	q := url.Values{"as": {as}, "cwd": {cwd}, "pane": {os.Getenv("HERDR_PANE_ID")}}
	if _, err := fmt.Fprintf(c, "GET /v1/mail/connect?%s HTTP/1.1\r\nHost: gate\r\n\r\n", q.Encode()); err != nil {
		fmt.Fprintln(os.Stderr, "sluss mail:", err)
		return 1
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		if resp != nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			err = fmt.Errorf("%s: %s", resp.Status, b)
		}
		fmt.Fprintln(os.Stderr, "sluss mail:", err)
		return 1
	}
	go func() {
		_, _ = io.Copy(c, os.Stdin)
		if uc, ok := c.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
	}()
	_, _ = io.Copy(os.Stdout, br)
	return 0
}

// openURL opens a link in the person's browser (macOS).
func openURL(u string) { _ = exec.Command("/usr/bin/open", u).Start() }

func lockDataDir(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "sluss.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		pid, _ := os.ReadFile(f.Name())
		f.Close()
		return nil, fmt.Errorf("another sluss is already running on %s (pid %s); stop it first", dir, strings.TrimSpace(string(pid)))
	}
	_ = f.Truncate(0)
	_, _ = f.WriteAt([]byte(fmt.Sprintf("%d\n", os.Getpid())), 0)
	return f, nil
}

func serve(path string) int {
	cfg, err := config.Load(path)
	if err != nil {
		fail(err)
	}
	if err := cfg.Verify(); err != nil {
		fail(fmt.Errorf("%s: %w", path, err))
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		fail(err)
	}
	// One sluss per data directory: a second one would replace the first one's socket and fork the audit chain.
	lock, err := lockDataDir(cfg.DataDir)
	if err != nil {
		fail(err)
	}
	defer lock.Close()
	log, err := audit.Open(filepath.Join(cfg.DataDir, "audit.jsonl"))
	if err != nil {
		fail(err)
	}
	defer log.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := server.New(cfg, log)
	srv.CleanInboxes() // files given to boxes of an earlier run: their boxes are gone
	srv.Secrets = secrets.Cached(secrets.Keychain{Service: "sluss"}, time.Minute)
	srv.ClaudeLogin = secrets.Cached(secrets.ClaudeCodeLogin{}, time.Minute)
	srv.CodexLogin = func() (secrets.CodexLogin, error) { return secrets.ReadCodexLogin(secrets.CodexAuthPath()) }
	if cfg.Approvals.Dialogs != "dashboard" {
		srv.Prompt = prompt
	}
	srv.Open = openURL
	srv.StartBox = func(ctx context.Context, a config.Agent, spec sandbox.Spec, route func(string) (net.Conn, error),
		onEgress func(egress.Event), guard func() error, conns *agents.ConnSet) (string, func(), error) {
		start := func(ctx context.Context, s sandbox.Spec) (sandbox.Box, error) { return sandbox.Start(ctx, a.Driver, s) }
		box, stop, err := agents.StartBox(ctx, start, spec, route, onEgress, guard, conns, os.Stderr)
		if err != nil {
			return "", nil, err
		}
		return box.Name(), stop, nil
	}
	for _, id := range sortedKeys(cfg.Agents) {
		a := cfg.Agents[id]
		fmt.Fprintf(os.Stderr, "sluss: agent %s (%s, %s, image %s, egress %s, services %s)\n", id, a.Kind, a.Driver, a.Image,
			strings.Join(a.Egress, " "), strings.Join(a.Services, " "))
	}

	if err := os.MkdirAll(filepath.Dir(cfg.Socket), 0o700); err != nil {
		fail(err)
	}
	_ = os.Remove(cfg.Socket)
	ln, err := net.Listen("unix", cfg.Socket)
	if err != nil {
		fail(err)
	}
	if err := os.Chmod(cfg.Socket, 0o600); err != nil {
		fail(err)
	}
	defer os.Remove(cfg.Socket)
	policy := cfg.Network.Policy
	if policy == "" {
		policy = "deny-by-default"
	}
	_ = log.Write(audit.Entry{"event": "start", "network_policy": policy})
	fmt.Fprintf(os.Stderr, "sluss: listening on %s (network policy %s)\n", cfg.Socket, policy)
	if cfg.Dashboard.Addr != "" {
		dl, err := net.Listen("tcp", cfg.Dashboard.Addr)
		if err != nil {
			fail(fmt.Errorf("dashboard: %w", err))
		}
		dash := &http.Server{Handler: srv.EnableDashboard(cfg.Dashboard.Addr, filepath.Join(cfg.DataDir, "audit.jsonl")),
			ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = dash.Serve(dl) }()
		go func() { <-ctx.Done(); _ = dash.Close() }()
		fmt.Fprintf(os.Stderr, "sluss: dashboard on http://%s (open it with: sluss dashboard)\n", cfg.Dashboard.Addr)
	}
	hs := &http.Server{Handler: srv.Handler()}
	go func() {
		<-ctx.Done()
		_ = hs.Close()
	}()
	if err := hs.Serve(ln); err != nil && err != http.ErrServerClosed {
		srv.StopBoxes()
		fail(err)
	}
	srv.StopBoxes() // no box outlives sluss
	_ = log.Write(audit.Entry{"event": "stop"})
	return 0
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// openDashboard asks the running sluss (over its socket) for a one-time login link and opens it.
func openDashboard(path string) int {
	cfg, err := config.Load(path)
	if err != nil {
		fail(err)
	}
	resp, err := socketClient(cfg.Socket, 10*time.Second).Post("http://sluss/v1/dashboard/link", "application/json", strings.NewReader("{}"))
	if err != nil {
		fail(fmt.Errorf("is sluss running? %w", err))
	}
	defer resp.Body.Close()
	var out struct {
		Link  string `json:"link"`
		Error string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out.Link == "" {
		fail(fmt.Errorf("%s", out.Error))
	}
	fmt.Println(out.Link)
	openURL(out.Link)
	return 0
}

func status(sock string) int {
	resp, err := socketClient(sock, 10*time.Second).Get("http://sluss/v1/status")
	if err != nil {
		fail(fmt.Errorf("is sluss running? %w", err))
	}
	defer resp.Body.Close()
	var v any
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		fail(err)
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
	return 0
}

// secretCmd keeps secrets in the macOS keychain (service "sluss"); `security` asks for the value itself, so it is
// never on a command line or in this program's memory longer than the keychain call.
func secretCmd(args []string) int {
	if len(args) != 2 || args[0] != "set" && args[0] != "delete" {
		fmt.Fprintln(os.Stderr, "usage: sluss secret set|delete <name>   (anthropic: a token from `claude setup-token`; openai: an API key)")
		return 2
	}
	k := secrets.Keychain{Service: "sluss"}
	var err error
	if args[0] == "set" {
		fmt.Fprintf(os.Stderr, "sluss: the keychain asks for the value of %q (it is not shown).\n", args[1])
		err = k.Set(args[1])
	} else {
		err = k.Delete(args[1])
	}
	if err != nil {
		fail(err)
	}
	fmt.Fprintf(os.Stderr, "sluss: %s %s\n", args[1], map[string]string{"set": "saved", "delete": "removed"}[args[0]])
	return 0
}
