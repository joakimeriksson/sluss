package egress

import (
	"bytes"
	"crypto/tls"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// hello returns the bytes a TLS client sends first for serverName.
func hello(t *testing.T, serverName string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	go func() {
		cl := tls.Client(c1, &tls.Config{ServerName: serverName, InsecureSkipVerify: serverName == ""})
		_ = cl.SetDeadline(time.Now().Add(2 * time.Second))
		_ = cl.Handshake()
	}()
	buf := make([]byte, 64<<10)
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	var got []byte
	for {
		n, err := c2.Read(buf)
		got = append(got, buf[:n]...)
		if _, done, _ := clientHelloSNI(got); done || err != nil {
			break
		}
	}
	c2.Close()
	c1.Close()
	return got
}

type sink struct {
	net.Conn
	mu     sync.Mutex
	b      bytes.Buffer
	closed bool
}

func (s *sink) Write(b []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(b) }
func (s *sink) Close() error                { s.mu.Lock(); s.closed = true; s.mu.Unlock(); return nil }

func TestSNIGuard(t *testing.T) {
	for _, c := range []struct {
		name, sni string
		pass      bool
	}{
		{"same name", "pypi.org", true},
		{"same name, other case", "PyPI.org", true},
		{"fronting", "attacker.example.net", false},
		{"no server name", "", true},
	} {
		h := hello(t, c.sni)
		if sni, done, err := clientHelloSNI(h); !done || err != nil || !strings.EqualFold(sni, c.sni) {
			t.Fatalf("%s: parsed %q %v %v", c.name, sni, done, err)
		}
		var events []Event
		fw := &Firewall{OnEvent: func(e Event) { events = append(events, e) }}
		s := &sink{}
		g := &sniGuard{Conn: s, f: fw, host: "pypi.org", port: 443}
		var err error
		for i := 0; i < len(h) && err == nil; i += 7 { // in small pieces, as a stream may come
			_, err = g.Write(h[i:min(i+7, len(h))])
		}
		if c.pass {
			if err != nil || !bytes.Equal(s.b.Bytes(), h) || len(events) != 0 {
				t.Errorf("%s: err %v, passed %d of %d bytes, events %v", c.name, err, s.b.Len(), len(h), events)
			}
			continue
		}
		if err == nil || s.b.Len() != 0 || !s.closed || len(events) != 1 || !strings.Contains(events[0].Why, "domain fronting") {
			t.Errorf("%s: err %v, passed %d bytes, closed %v, events %v", c.name, err, s.b.Len(), s.closed, events)
		}
	}
	// not TLS: passed on unchanged
	s := &sink{}
	g := &sniGuard{Conn: s, f: &Firewall{}, host: "example.com", port: 22}
	if _, err := g.Write([]byte("SSH-2.0-OpenSSH_9\r\n")); err != nil || s.b.String() != "SSH-2.0-OpenSSH_9\r\n" {
		t.Errorf("plain stream: %v %q", err, s.b.String())
	}
	// garbage that claims to be TLS is refused
	if _, _, err := clientHelloSNI([]byte{0x16, 3, 1, 0, 0}); err == nil {
		t.Error("an empty record accepted")
	}
}
