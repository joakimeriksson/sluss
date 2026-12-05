package tunnel_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/egress"
	"github.com/joakimeriksson/sluss/internal/tunnel"
)

// echoServer accepts connections on loopback and echoes everything back.
func echoServer(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

type pair struct {
	host, sandbox *tunnel.Mux
	events        []egress.Event
	mu            sync.Mutex
}

// newPair connects a sandbox mux and a host mux with a firewall that resolves *.test to loopback.
func newPair(t *testing.T, allow []string, private bool) *pair {
	f, err := egress.New(allow)
	if err != nil {
		t.Fatal(err)
	}
	f.AllowPrivate = private
	f.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if strings.HasSuffix(host, ".test") {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, errors.New("no such host")
	}
	p := &pair{}
	f.OnEvent = func(e egress.Event) { p.mu.Lock(); p.events = append(p.events, e); p.mu.Unlock() }
	hr, sw := io.Pipe() // sandbox → host
	sr, hw := io.Pipe() // host → sandbox
	p.host = tunnel.NewHost(hr, hw, f.Connect)
	p.sandbox = tunnel.NewSandbox(sr, sw)
	t.Cleanup(func() { sw.Close(); hw.Close() })
	return p
}

func (p *pair) dial(t *testing.T, target string) (net.Conn, error) {
	client, local := net.Pipe()
	run, err := p.sandbox.Dial(target, local)
	if err != nil {
		return nil, err
	}
	go run()
	return client, nil
}

func TestEchoThroughTheTunnelWithFlowControl(t *testing.T) {
	port := echoServer(t)
	p := newPair(t, []string{"echo.test:" + itoa(port)}, true)
	c, err := p.dial(t, "echo.test:"+itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 1<<20) // four windows: the sender must wait for credit
	rand.Read(want)
	go func() { c.Write(want) }()
	got := make([]byte, len(want))
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("echo: %v, equal %v", err, bytes.Equal(got, want))
	}
	c.Close()
	deadline := time.Now().Add(3 * time.Second)
	for p.host.Streams() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if p.host.Streams() != 0 {
		t.Fatalf("stream not cleaned up: %d", p.host.Streams())
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var allowed, ended bool
	for _, e := range p.events {
		allowed = allowed || e.Allowed && !e.Ended
		ended = ended || e.Ended && e.Up == int64(len(want))
	}
	if !allowed || !ended {
		t.Fatalf("events: %+v", p.events)
	}
}

func TestRefusals(t *testing.T) {
	port := echoServer(t)
	p := newPair(t, []string{"echo.test:" + itoa(port), "private.test"}, false)
	for target, want := range map[string]string{
		"other.test:" + itoa(port): "not on the allow list",
		"127.0.0.1:" + itoa(port):  "never reachable", // loopback: not even a grant could open it
		"10.9.9.9:" + itoa(port):   "only when granted",
		"echo.test:" + itoa(port):  "non-public address", // allowed name, but it resolves to loopback
		"echo.test":                "host:port",
		"localhost:443":            "single-label",
	} {
		if _, err := p.dial(t, target); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", target, err, want)
		}
	}
	// a refusal leaves the client's socket open, so the proxy can answer it
	client, local := net.Pipe()
	if _, err := p.sandbox.Dial("other.test:1", local); err == nil {
		t.Fatal("not refused")
	}
	go local.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
	buf := make([]byte, 12)
	client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("socket closed by the refusal: %v", err)
	}
	// refused streams do not break the pipe
	select {
	case <-p.host.Done():
		t.Fatal("pipe dropped after a refusal")
	default:
	}
}

func TestPublic(t *testing.T) {
	for s, want := range map[string]bool{"8.8.8.8": true, "2606:4700::1": true, "10.1.2.3": false, "192.168.1.1": false,
		"127.0.0.1": false, "169.254.169.254": false, "100.64.0.1": false, "::1": false, "fd00::1": false,
		"::ffff:10.0.0.1": false, "0.0.0.0": false} {
		if egress.Public(netip.MustParseAddr(s)) != want {
			t.Errorf("%s: want %v", s, want)
		}
	}
}

func frame(kind byte, id uint32, payload []byte) []byte {
	b := make([]byte, 9+len(payload))
	b[0] = kind
	binary.BigEndian.PutUint32(b[1:5], id)
	binary.BigEndian.PutUint32(b[5:9], uint32(len(payload)))
	copy(b[9:], payload)
	return b
}

// A hostile sandbox writing to the pipe: the host drops the pipe on any violation.
func TestProtocolViolationsDropThePipe(t *testing.T) {
	cases := map[string][][]byte{
		"unknown kind":    {frame(9, 1, nil)},
		"huge payload":    {append(frame(tunnel.Data, 1, nil)[:5], 0xff, 0xff, 0xff, 0xff)},
		"even id open":    {frame(tunnel.Open, 2, []byte("a.test:1"))},
		"reused id":       {frame(tunnel.Open, 1, []byte("x.test:1")), frame(tunnel.Open, 1, []byte("x.test:1"))},
		"bad credit":      {frame(tunnel.Open, 1, []byte("x.test:1")), frame(tunnel.Credit, 1, []byte{1})},
		"beyond window":   append([][]byte{frame(tunnel.Open, 1, []byte("x.test:1"))}, repeat(frame(tunnel.Data, 1, make([]byte, tunnel.MaxPayload)), 5)...),
		"credit overflow": {frame(tunnel.Open, 1, []byte("x.test:1")), frame(tunnel.Credit, 1, []byte{0, 0, 0, 1})},
	}
	for name, frames := range cases {
		t.Run(name, func(t *testing.T) {
			hr, sw := io.Pipe()
			sr, hw := io.Pipe()
			go io.Copy(io.Discard, sr)
			blocked := func(string) (net.Conn, error) { time.Sleep(time.Second); return nil, errors.New("no") }
			h := tunnel.NewHost(hr, hw, blocked)
			go func() {
				for _, f := range frames {
					if _, err := sw.Write(f); err != nil {
						return
					}
				}
			}()
			select {
			case <-h.Done():
				if !errors.Is(h.Err(), tunnel.ErrProtocol) {
					t.Fatalf("dropped, but not for a protocol violation: %v", h.Err())
				}
			case <-time.After(2 * time.Second):
				t.Fatal("pipe not dropped")
			}
			sw.Close()
			hw.Close()
		})
	}
}

func repeat(b []byte, n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func itoa(n int) string {
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
