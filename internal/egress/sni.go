package egress

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
)

// A box reaches a host by name; sluss resolves that name and connects. Without a look at what the box then sends, a
// TLS connection could name another site in its ClientHello (SNI) and a shared front end (a CDN) would serve that one
// instead: an allowed host as a way to every site behind the same CDN ("domain fronting"). So for a connection by
// name, sluss reads the box's ClientHello before passing anything on, and refuses it when its server name is not the
// host that was allowed. A connection that does not start with TLS is passed on unchanged; one without a server name
// too (a server then picks its default site, which is the allowed host's address). Encrypted Client Hello hides the
// real name behind a provider's public one, so it is refused like any other mismatch.

const maxHello = 64 << 10

var errSNI = errors.New("refused: TLS server name differs from the allowed host")

type sniGuard struct {
	net.Conn
	f    *Firewall
	host string
	port int

	mu      sync.Mutex
	decided bool
	refused bool
	buf     []byte
}

func (g *sniGuard) Write(b []byte) (int, error) {
	g.mu.Lock()
	if g.decided {
		refused := g.refused
		g.mu.Unlock()
		if refused {
			return 0, errSNI
		}
		return g.Conn.Write(b)
	}
	g.buf = append(g.buf, b...)
	sni, done, err := clientHelloSNI(g.buf)
	if err == nil && !done && len(g.buf) > maxHello {
		err = errors.New("ClientHello too large")
	}
	if !done && err == nil {
		g.mu.Unlock()
		return len(b), nil // wait for the rest of the ClientHello
	}
	g.decided = true
	if err == nil && sni != "" && normName(sni) != normName(g.host) {
		err = fmt.Errorf("TLS server name %q is not %s (domain fronting)", clipName(sni), g.host)
	}
	if err != nil && !errors.Is(err, errNotTLS) {
		g.refused = true
		g.mu.Unlock()
		g.f.event(Event{Host: g.host, Port: g.port, Why: err.Error()})
		_ = g.Conn.Close()
		return 0, errSNI
	}
	buf := g.buf
	g.buf = nil
	g.mu.Unlock()
	if _, err := g.Conn.Write(buf); err != nil {
		return 0, err
	}
	return len(b), nil
}

// CloseWrite passes a half-close on (the tunnel uses it).
func (g *sniGuard) CloseWrite() error {
	if cw, ok := g.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return g.Conn.Close()
}

func normName(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }

func clipName(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}

var errNotTLS = errors.New("not TLS")

// clientHelloSNI reads the server name from the start of a TLS stream: done is false while more bytes are needed;
// errNotTLS if the stream does not start with a TLS handshake record.
func clientHelloSNI(b []byte) (sni string, done bool, err error) {
	if len(b) == 0 {
		return "", false, nil
	}
	if b[0] != 0x16 { // handshake record
		return "", true, errNotTLS
	}
	// Gather the handshake bytes from consecutive handshake records until the ClientHello is complete.
	var hs []byte
	for rest := b; ; {
		if len(rest) < 5 {
			return "", false, nil
		}
		if rest[0] != 0x16 {
			return "", true, errors.New("bad TLS record in the ClientHello")
		}
		n := int(binary.BigEndian.Uint16(rest[3:5]))
		if n == 0 || n > 1<<14+256 {
			return "", true, errors.New("bad TLS record length")
		}
		if len(rest) < 5+n {
			return "", false, nil
		}
		hs = append(hs, rest[5:5+n]...)
		rest = rest[5+n:]
		if len(hs) >= 4 {
			if hs[0] != 1 {
				return "", true, errors.New("the first TLS message is not a ClientHello")
			}
			need := 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]))
			if need > maxHello {
				return "", true, errors.New("ClientHello too large")
			}
			if len(hs) >= need {
				name, err := parseHello(hs[4:need])
				return name, true, err
			}
		}
	}
}

// parseHello finds the server_name extension in a ClientHello body.
func parseHello(h []byte) (string, error) {
	bad := errors.New("malformed ClientHello")
	skip := func(n int) bool {
		if len(h) < n {
			return false
		}
		h = h[n:]
		return true
	}
	vec := func(lenBytes int) ([]byte, bool) {
		if len(h) < lenBytes {
			return nil, false
		}
		n := 0
		for i := 0; i < lenBytes; i++ {
			n = n<<8 | int(h[i])
		}
		if len(h) < lenBytes+n {
			return nil, false
		}
		v := h[lenBytes : lenBytes+n]
		h = h[lenBytes+n:]
		return v, true
	}
	if !skip(2 + 32) { // version, random
		return "", bad
	}
	if _, ok := vec(1); !ok { // session id
		return "", bad
	}
	if _, ok := vec(2); !ok { // cipher suites
		return "", bad
	}
	if _, ok := vec(1); !ok { // compression methods
		return "", bad
	}
	if len(h) == 0 {
		return "", nil // no extensions
	}
	exts, ok := vec(2)
	if !ok {
		return "", bad
	}
	for len(exts) >= 4 {
		typ := binary.BigEndian.Uint16(exts[0:2])
		n := int(binary.BigEndian.Uint16(exts[2:4]))
		if len(exts) < 4+n {
			return "", bad
		}
		data := exts[4 : 4+n]
		exts = exts[4+n:]
		if typ != 0 { // server_name
			continue
		}
		if len(data) < 2 {
			return "", bad
		}
		list := data[2:]
		for len(list) >= 3 {
			kind := list[0]
			l := int(binary.BigEndian.Uint16(list[1:3]))
			if len(list) < 3+l {
				return "", bad
			}
			if kind == 0 {
				return string(list[3 : 3+l]), nil
			}
			list = list[3+l:]
		}
		return "", nil
	}
	return "", nil
}
