// Command sluss-tunnel is the network side of a sluss box (a container or VM with no usable network).
//
// `sluss-tunnel init` (Linux, root with CAP_NET_ADMIN only) runs once when the box starts: it takes every interface
// but lo down, makes every destination local, and adds nat rules that send DNS (UDP 53) to 127.0.0.1:5353 and every
// other TCP connection to 127.0.0.1:3129; then it writes the gate's CA (SLUSS_CA_PEM) under /run/sluss, drops to
// nobody without capabilities and stays alive. Any failure exits 1, so the box never runs half-configured.
//
// `sluss-tunnel` (no arguments) is started by the gate through `docker exec -i` / `container exec -i`; its
// stdin/stdout are the box's only way out, a tunnel.Mux on which each connection becomes a stream the gate decides.
// It serves:
//
//	127.0.0.1:3128  HTTPS proxy (CONNECT only; plain HTTP gets 405), for tools pointed at it with HTTPS_PROXY
//	127.0.0.1:3129  transparent proxy: every TCP connection init redirected, to its original destination
//	127.0.0.1:5353  DNS stub (UDP): every name gets a synthetic address (package boxnet); no query leaves the box
//	127.0.0.1:3130  a plain stream to the gate's Anthropic service (anthropic.sluss.internal:80)
//	127.0.0.1:3131  a plain stream to the gate's OpenAI service (openai.sluss.internal:80)
//	127.0.0.1:3132  a plain stream to the gate's ChatGPT service for Codex (chatgpt.sluss.internal:80)
//
// A connection to a synthetic address opens a stream to "<name>:<port>", so the gate decides by name. Only 3128 is
// required; a listener that cannot be opened is reported on stderr and skipped. Nothing but tunnel frames is ever
// written to stdout.
//
// `sluss-tunnel mcp` is started by the agent as a stdio MCP server: it connects through the proxy to the gate's own
// MCP service (the reserved name mcp.sluss.internal) and copies stdin/stdout to it. The gate decides which tools the
// agent sees and what each call returns.
//
// `sluss-tunnel codex [args]` writes the surrogate sign-in sluss gave the box and starts Codex pointed at sluss
// (see codex.go).
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joakimeriksson/sluss/internal/boxnet"
	"github.com/joakimeriksson/sluss/internal/procs"
	"github.com/joakimeriksson/sluss/internal/tunnel"
)

const (
	proxyAddr       = "127.0.0.1:3128"
	anthropicAddr   = "127.0.0.1:3130"
	openaiAddr      = "127.0.0.1:3131"
	chatgptAddr     = "127.0.0.1:3132"
	mcpTarget       = "mcp.sluss.internal:1"
	anthropicTarget = "anthropic.sluss.internal:80"
	openaiTarget    = "openai.sluss.internal:80"
	chatgptTarget   = "chatgpt.sluss.internal:80"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "mcp":
			os.Exit(mcpBridge())
		case "mail-hook":
			os.Exit(mailHook())
		case "as-root":
			err := runAsRoot(os.Args[2:]) // returns only on failure
			fmt.Fprintln(os.Stderr, "sluss-tunnel as-root:", err)
			os.Exit(1)
		case "codex":
			err := runCodex(os.Args[2:]) // returns only on failure
			fmt.Fprintln(os.Stderr, "sluss-tunnel codex:", err)
			os.Exit(1)
		case "ps":
			os.Exit(psMode(procs.Box))
		case "kill":
			os.Exit(killMode(procs.Box, os.Args[2:]))
		case "init":
			if err := boxInit(); err != nil {
				fmt.Fprintln(os.Stderr, "sluss-tunnel init:", err)
				os.Exit(1)
			}
			return
		default:
			fmt.Fprintln(os.Stderr, "usage: sluss-tunnel [init | mcp | mail-hook | ps | kill <pid> <start> | codex [args] | as-root -- cmd [args]]")
			os.Exit(2)
		}
	}
	os.Exit(tunnelMode())
}

// dialer opens a stream through the tunnel (*tunnel.Mux).
type dialer interface {
	Dial(target string, conn net.Conn) (run func(), err error)
}

func tunnelMode() int {
	ln, err := net.Listen("tcp", proxyAddr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sluss-tunnel:", err)
		return 1
	}
	m := tunnel.NewSandbox(os.Stdin, os.Stdout)
	synth := &boxnet.Synth{}
	closers := []io.Closer{ln}

	optional := func(what, addr string, serve func(net.Listener)) {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sluss-tunnel: %s on %s not available: %v\n", what, addr, err)
			return
		}
		closers = append(closers, l)
		go serve(l)
	}
	ipv6, _ := hasIPv6("/proc/net/if_inet6")
	transparent := []string{"127.0.0.1:" + transparentPort}
	dns := []string{"127.0.0.1:" + dnsPort}
	if ipv6 {
		transparent = append(transparent, "[::1]:"+transparentPort)
		dns = append(dns, "[::1]:"+dnsPort)
	}
	if haveOrigDst {
		for _, addr := range transparent {
			optional("transparent proxy", addr, func(l net.Listener) { serveTransparent(l, m, synth) })
		}
	} else {
		fmt.Fprintln(os.Stderr, "sluss-tunnel: transparent proxy not available: needs Linux netfilter")
	}
	for _, addr := range dns {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sluss-tunnel: DNS on %s not available: %v\n", addr, err)
			continue
		}
		closers = append(closers, pc)
		go func() { _ = boxnet.ServeDNS(pc, synth) }()
	}
	optional("Anthropic service", anthropicAddr, func(l net.Listener) { serveFixed(l, m, anthropicTarget) })
	optional("OpenAI service", openaiAddr, func(l net.Listener) { serveFixed(l, m, openaiTarget) })
	optional("ChatGPT service", chatgptAddr, func(l net.Listener) { serveFixed(l, m, chatgptTarget) })

	go func() {
		<-m.Done() // the gate closed the pipe: nothing can go out any more
		for _, c := range closers {
			_ = c.Close()
		}
		os.Exit(0)
	}()
	serveProxy(ln, m, synth)
	<-m.Done()
	return 0
}

// acceptLoop hands every accepted connection to handle, in its own goroutine, until the listener is closed.
func acceptLoop(ln net.Listener, handle func(net.Conn)) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond) // out of file descriptors, say: try again
			continue
		}
		go handle(c)
	}
}

// splice opens a stream to target for c and runs it; c is closed when the gate refuses.
func splice(d dialer, target string, c net.Conn) {
	run, err := d.Dial(target, c)
	if err != nil {
		_ = c.Close()
		return
	}
	run()
}

// serveFixed: every connection is a plain stream to target.
func serveFixed(ln net.Listener, d dialer, target string) {
	acceptLoop(ln, func(c net.Conn) { splice(d, target, c) })
}

// serveTransparent: every connection is a stream to where it was going before the nat rule redirected it.
func serveTransparent(ln net.Listener, d dialer, s *boxnet.Synth) {
	acceptLoop(ln, func(c net.Conn) {
		tc, ok := c.(*net.TCPConn)
		if !ok {
			_ = c.Close()
			return
		}
		dst, err := origDst(tc)
		if err != nil {
			_ = c.Close()
			return
		}
		target, ok := targetFor(dst.Addr(), dst.Port(), s)
		if !ok {
			_ = c.Close()
			return
		}
		splice(d, target, c)
	})
}

// targetFor names the stream for a destination address: "<name>:<port>" for a synthetic address, "<ip>:<port>"
// (IPv6 in brackets) for any other. A synthetic address this process never handed out has no name and no target.
func targetFor(a netip.Addr, port uint16, s *boxnet.Synth) (string, bool) {
	a = a.Unmap().WithZone("")
	if boxnet.Prefix.Contains(a) {
		name, ok := s.Name(a)
		if !ok {
			return "", false
		}
		return net.JoinHostPort(name, strconv.Itoa(int(port))), true
	}
	return netip.AddrPortFrom(a, port).String(), true
}

// serveProxy: the HTTPS (CONNECT) proxy.
func serveProxy(ln net.Listener, d dialer, s *boxnet.Synth) {
	acceptLoop(ln, func(c net.Conn) { serveConnect(d, s, c) })
}

func serveConnect(d dialer, s *boxnet.Synth, c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(c, 8192)
	req, err := http.ReadRequest(br)
	if err != nil {
		_ = c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	if req.Method != http.MethodConnect || br.Buffered() > 0 {
		reply(c, "405 Method Not Allowed", "sluss-tunnel: only HTTPS (CONNECT) goes out of this sandbox")
		return
	}
	host, port, err := net.SplitHostPort(req.Host)
	if err != nil {
		host, port = strings.TrimSuffix(strings.TrimPrefix(req.Host, "["), "]"), "443"
	}
	target := net.JoinHostPort(host, port)
	if a, err := netip.ParseAddr(host); err == nil && boxnet.Prefix.Contains(a.Unmap()) {
		// A tool that resolved the name itself (through the stub) and connects by address: back to the name.
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			reply(c, "400 Bad Request", "sluss-tunnel: bad port")
			return
		}
		var ok bool
		if target, ok = targetFor(a, uint16(p), s); !ok {
			reply(c, "403 Forbidden", "sluss: unknown synthetic address "+host)
			return
		}
	}
	run, err := d.Dial(target, c)
	if err != nil {
		reply(c, "403 Forbidden", "sluss: "+err.Error())
		return
	}
	if _, err := c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		_ = c.Close()
		return
	}
	run()
}

func reply(c net.Conn, status, msg string) {
	msg = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, msg)
	fmt.Fprintf(c, "HTTP/1.1 %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\nX-Sluss: %s\r\n\r\n%s",
		status, len(msg), msg, msg)
	_ = c.Close()
}

// mcpBridge connects stdin/stdout to the gate's MCP service through the tunnel.
func mcpBridge() int {
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sluss-tunnel mcp: the tunnel is not running:", err)
		return 1
	}
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", mcpTarget, mcpTarget)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		fmt.Fprintln(os.Stderr, "sluss-tunnel mcp: the gate refused the MCP connection")
		return 1
	}
	go func() {
		_, _ = io.Copy(c, os.Stdin)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	_, _ = io.Copy(os.Stdout, br)
	return 0
}
