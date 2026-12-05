package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/boxnet"
	"github.com/joakimeriksson/sluss/internal/tunnel"
)

// fakeHost is the gate's end of a tunnel: it records every OPEN target, refuses those containing "refused", and
// connects the others to an echo server.
type fakeHost struct {
	mu      sync.Mutex
	targets []string
}

func (h *fakeHost) accept(target string) (net.Conn, error) {
	h.mu.Lock()
	h.targets = append(h.targets, target)
	h.mu.Unlock()
	if strings.Contains(target, "refused") {
		return nil, errors.New("policy says no")
	}
	a, b := net.Pipe()
	go func() {
		_, _ = io.Copy(b, b)
		_ = b.Close()
	}()
	return a, nil
}

func (h *fakeHost) opened() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.targets...)
}

// newTunnel connects a sandbox mux to a fake host through two io.Pipe pairs.
func newTunnel(t *testing.T) (*tunnel.Mux, *fakeHost) {
	t.Helper()
	h := &fakeHost{}
	hostR, sandboxW := io.Pipe()
	sandboxR, hostW := io.Pipe()
	tunnel.NewHost(hostR, hostW, h.accept)
	m := tunnel.NewSandbox(sandboxR, sandboxW)
	t.Cleanup(func() {
		_ = hostR.Close()
		_ = sandboxR.Close()
	})
	return m, h
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("cannot listen:", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func dial(t *testing.T, ln net.Listener) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func echo(t *testing.T, r io.Reader, w io.Writer) {
	t.Helper()
	if _, err := w.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(r, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q, %v", buf, err)
	}
}

func TestServiceListeners(t *testing.T) {
	for _, target := range []string{anthropicTarget, openaiTarget, chatgptTarget} {
		m, h := newTunnel(t)
		ln := listen(t)
		go serveFixed(ln, m, target)
		c := dial(t, ln)
		echo(t, c, c)
		if got := h.opened(); len(got) != 1 || got[0] != target {
			t.Errorf("opened %v, want [%s]", got, target)
		}
	}
}

func connect(t *testing.T, ln net.Listener, authority string) (*http.Response, *bufio.Reader, net.Conn) {
	t.Helper()
	c := dial(t, ln)
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT %s: %v", authority, err)
	}
	return resp, br, c
}

func TestConnect(t *testing.T) {
	m, h := newTunnel(t)
	s := &boxnet.Synth{}
	ln := listen(t)
	go serveProxy(ln, m, s)

	synthetic, _ := s.Addr("api.example.com")
	cases := []struct{ authority, target string }{
		{"example.com:443", "example.com:443"},
		{"example.com", "example.com:443"}, // the port defaults to 443
		{"[2001:db8::1]:8443", "[2001:db8::1]:8443"},
		{synthetic.String() + ":8443", "api.example.com:8443"}, // a synthetic address goes back to its name
	}
	for _, tc := range cases {
		resp, br, c := connect(t, ln, tc.authority)
		if resp.StatusCode != 200 {
			t.Fatalf("CONNECT %s: %s", tc.authority, resp.Status)
		}
		echo(t, br, c)
		got := h.opened()
		if len(got) == 0 || got[len(got)-1] != tc.target {
			t.Errorf("CONNECT %s opened %v, want %s", tc.authority, got, tc.target)
		}
	}

	n := len(h.opened())
	resp, _, _ := connect(t, ln, "refused.example:443")
	if resp.StatusCode != 403 || !strings.Contains(resp.Header.Get("X-Sluss"), "policy says no") {
		t.Errorf("refused: %s, X-Sluss %q", resp.Status, resp.Header.Get("X-Sluss"))
	}
	resp, _, _ = connect(t, ln, "198.19.1.1:443") // synthetic, never handed out
	if resp.StatusCode != 403 {
		t.Errorf("unknown synthetic: %s", resp.Status)
	}
	if got := h.opened(); len(got) != n+1 {
		t.Errorf("unknown synthetic address opened a stream: %v", got[n:])
	}

	c := dial(t, ln)
	fmt.Fprintf(c, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != 405 || resp.Header.Get("X-Sluss") == "" {
		t.Errorf("plain HTTP: %v, %v", resp, err)
	}
}

// Without a nat redirect (or off Linux) the original destination cannot be read: the connection is closed and no
// stream is opened.
func TestTransparentWithoutRedirect(t *testing.T) {
	m, h := newTunnel(t)
	ln := listen(t)
	go serveTransparent(ln, m, &boxnet.Synth{})
	c := dial(t, ln)
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection not closed")
	}
	if got := h.opened(); len(got) != 0 {
		t.Errorf("opened %v", got)
	}
}

func TestTargetFor(t *testing.T) {
	s := &boxnet.Synth{}
	a, _ := s.Addr("Pypi.org")
	cases := []struct {
		addr   string
		port   uint16
		target string
		ok     bool
	}{
		{a.String(), 443, "pypi.org:443", true},
		{"::ffff:" + a.String(), 80, "pypi.org:80", true},
		{"198.18.200.1", 443, "", false},
		{"93.184.215.14", 80, "93.184.215.14:80", true},
		{"2001:db8::7", 22, "[2001:db8::7]:22", true},
		{"fe80::1%eth0", 22, "[fe80::1]:22", true},
	}
	for _, tc := range cases {
		target, ok := targetFor(netip.MustParseAddr(tc.addr), tc.port, s)
		if target != tc.target || ok != tc.ok {
			t.Errorf("%s:%d → %q, %v; want %q, %v", tc.addr, tc.port, target, ok, tc.target, tc.ok)
		}
	}
}
