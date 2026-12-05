// Package agents starts a box and the tunnel into it: the box (package sandbox) has no network of its own, and its
// only way out is sluss-tunnel's stdin/stdout, a byte pipe to the host carrying one stream per TCP connection
// (package tunnel). Router decides where each stream goes: the reserved names to the host's own services (mail, the
// model APIs), everything else to the firewall (package egress), through TLS interception for the hosts a rule
// injects secrets into. Which box, folder, hosts and limits is decided by the caller (the server, from its config),
// never by the agent.
package agents

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/joakimeriksson/sluss/internal/egress"
	"github.com/joakimeriksson/sluss/internal/sandbox"
	"github.com/joakimeriksson/sluss/internal/tunnel"
)

const (
	TunnelBin = "/opt/sluss/sluss-tunnel"
	// MCPTarget is the reserved name `sluss-tunnel mcp` connects to: sluss answers it itself (never the internet).
	MCPTarget = "mcp.sluss.internal:1"
)

// MailMCPConfig gives an interactive agent sluss-mail (messages between agents), through the tunnel.
const MailMCPConfig = `{"mcpServers":{"sluss":{"type":"stdio","command":"` + TunnelBin + `","args":["mcp"]}}}`

// MailHookTarget is the reserved name `sluss-tunnel mail-hook` connects to: sluss hands it the session's unread
// messages (never the internet).
const MailHookTarget = "mailhook.sluss.internal:80"

// MailHookSettings are Claude Code settings (--settings) that deliver sluss mail without the agent having to look:
// when the session starts, with each prompt, after each tool call, and before it stops (a message then keeps it
// going, to answer it).
const MailHookSettings = `{"hooks":{` +
	`"SessionStart":[{"hooks":[{"type":"command","command":"` + TunnelBin + ` mail-hook","timeout":10}]}],` +
	`"UserPromptSubmit":[{"hooks":[{"type":"command","command":"` + TunnelBin + ` mail-hook","timeout":10}]}],` +
	`"PostToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"` + TunnelBin + ` mail-hook","timeout":10}]}],` +
	`"Stop":[{"hooks":[{"type":"command","command":"` + TunnelBin + ` mail-hook","timeout":10}]}]}}`

// ServiceTarget is the reserved stream name of a model API served by the host ("anthropic" → anthropic.sluss.internal:80;
// inside the box, sluss-tunnel forwards 127.0.0.1:3130 / :3131 / :3132 there).
func ServiceTarget(name string) string { return name + ".sluss.internal:80" }

// ServicePort is the loopback port inside the box that reaches a service.
var ServicePort = map[string]int{"anthropic": 3130, "openai": 3131, "chatgpt": 3132}

type StartFunc func(ctx context.Context, s sandbox.Spec) (sandbox.Box, error)

// Router sends each stream from a box where it belongs.
type Router struct {
	Firewall *egress.Firewall
	// MCP answers MCPTarget (nil: refused).
	MCP func() (net.Conn, error)
	// Services serve the reserved service targets: the handler gets the box's side of the stream.
	Services map[string]func(box net.Conn)
	// Intercept, if it returns a handler for an allowed host:port, gets the box's stream instead of a plain
	// connection; dial reaches the upstream through the firewall (the first call returns the connection the
	// firewall already opened for this stream).
	Intercept func(host string, port int) func(box net.Conn, dial func(ctx context.Context, addr string) (net.Conn, error))
}

// Route is the tunnel's accept function.
func (r Router) Route(target string) (net.Conn, error) {
	if target == MCPTarget {
		if r.MCP == nil {
			return nil, errors.New("refused: no MCP service for this box")
		}
		return r.MCP()
	}
	if h, ok := r.Services[target]; ok {
		box, host := net.Pipe()
		go h(host)
		return box, nil
	}
	c, err := r.Firewall.Connect(target)
	if err != nil || r.Intercept == nil {
		return c, err
	}
	host, p, err := net.SplitHostPort(target)
	port, _ := strconv.Atoi(p)
	if err != nil {
		return c, nil
	}
	h := r.Intercept(host, port)
	if h == nil {
		return c, nil
	}
	var mu sync.Mutex
	first := c
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		mu.Lock()
		f := first
		first = nil
		mu.Unlock()
		if f != nil && addr == target {
			return f, nil
		}
		if f != nil {
			_ = f.Close()
		}
		return r.Firewall.Connect(addr)
	}
	box, side := net.Pipe()
	go func() {
		h(side, dial)
		mu.Lock()
		if first != nil {
			_ = first.Close()
			first = nil
		}
		mu.Unlock()
	}()
	return box, nil
}

// ConnSet is the open connections of one box, so they can all be cut at once (a session frozen in the dashboard).
type ConnSet struct {
	mu sync.Mutex
	m  map[*trackedConn]struct{}
}

type trackedConn struct {
	net.Conn
	set  *ConnSet
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.set.mu.Lock()
		delete(c.set.m, c)
		c.set.mu.Unlock()
	})
	return c.Conn.Close()
}

func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (s *ConnSet) add(c net.Conn) net.Conn {
	t := &trackedConn{Conn: c, set: s}
	s.mu.Lock()
	if s.m == nil {
		s.m = map[*trackedConn]struct{}{}
	}
	s.m[t] = struct{}{}
	s.mu.Unlock()
	return t
}

// CloseAll cuts every open connection; it returns how many there were.
func (s *ConnSet) CloseAll() int {
	s.mu.Lock()
	all := make([]*trackedConn, 0, len(s.m))
	for c := range s.m {
		all = append(all, c)
	}
	s.mu.Unlock()
	for _, c := range all {
		_ = c.Close()
	}
	return len(all)
}

// StartBox starts a box and its tunnel for an interactive agent that a person attaches to (`sluss claude`), and
// returns it running; stop removes it. guard is asked before every connection (a frozen session gets none); a refusal
// by guard is reported through onEgress like the firewall's own. Open connections are kept in conns.
func StartBox(ctx context.Context, start StartFunc, spec sandbox.Spec, route func(string) (net.Conn, error),
	onEgress func(egress.Event), guard func() error, conns *ConnSet, stderr io.Writer) (box sandbox.Box, stop func(), err error) {
	box, err = start(ctx, spec)
	if err != nil {
		return nil, nil, err
	}
	tctx, cancel := context.WithCancel(context.Background())
	tcmd := box.Command(tctx, []string{TunnelBin}, nil, false)
	in, err1 := tcmd.StdinPipe()
	out, err2 := tcmd.StdoutPipe()
	tcmd.Stderr = stderr
	if err = errors.Join(err1, err2); err == nil {
		err = tcmd.Start()
	}
	if err != nil {
		cancel()
		box.Stop()
		return nil, nil, fmt.Errorf("tunnel: %w", err)
	}
	tunnel.NewHost(out, in, func(target string) (net.Conn, error) {
		if gerr := guard(); gerr != nil {
			host, port, _ := net.SplitHostPort(target)
			p, _ := strconv.Atoi(port)
			if onEgress != nil {
				onEgress(egress.Event{Host: host, Port: p, Allowed: false, Why: gerr.Error()})
			}
			return nil, gerr
		}
		c, err := route(target)
		if err != nil || conns == nil {
			return c, err
		}
		return conns.add(c), nil
	})
	time.Sleep(300 * time.Millisecond) // let sluss-tunnel bind its ports before the agent starts
	var once sync.Once
	stop = func() {
		once.Do(func() { _ = in.Close(); cancel(); _ = tcmd.Wait(); box.Stop() })
	}
	return box, stop, nil
}
