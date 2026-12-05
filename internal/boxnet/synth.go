// Package boxnet is the in-box half of the sandbox network: a DNS stub that answers every name locally with a
// synthetic address (so no query ever leaves the box), and the table that maps those addresses back to names, so the
// transparent proxy can open a stream to "<name>:<port>" and the host decides by name, not by an address the box
// made up.
package boxnet

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
)

// Prefix is the range synthetic addresses come from (RFC 2544 benchmarking space: never a real destination).
var Prefix = netip.MustParsePrefix("198.18.0.0/15")

// MaxNames is how many distinct names a Synth hands addresses to; after that Addr fails (the DNS stub answers
// SERVFAIL), so a process resolving random names cannot grow the table without bound.
const MaxNames = 65000

// Synth hands out stable synthetic IPv4 addresses for names: the same name always gets the same address for the
// life of the Synth, and Name maps the address back. The zero value is ready to use; it is safe for concurrent use.
type Synth struct {
	mu     sync.Mutex
	byName map[string]netip.Addr
	byAddr map[netip.Addr]string
}

// Addr returns the synthetic address for name (case-insensitive, a trailing dot ignored). It fails for a name that
// is not a valid host name (see ValidName) and once MaxNames names have addresses.
func (s *Synth) Addr(name string) (netip.Addr, bool) {
	name, ok := ValidName(name)
	if !ok {
		return netip.Addr{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.byName[name]; ok {
		return a, true
	}
	if len(s.byName) >= MaxNames {
		return netip.Addr{}, false
	}
	if s.byName == nil {
		s.byName = map[string]netip.Addr{}
		s.byAddr = map[netip.Addr]string{}
	}
	// Offsets start at 1, so 198.18.0.0 itself is never handed out.
	n := uint32(len(s.byName) + 1)
	base := Prefix.Addr().As4()
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(base[:])+n)
	a := netip.AddrFrom4(b)
	s.byName[name] = a
	s.byAddr[a] = name
	return a, true
}

// Name returns the name addr was handed out for.
func (s *Synth) Name(addr netip.Addr) (string, bool) {
	addr = addr.Unmap()
	s.mu.Lock()
	defer s.mu.Unlock()
	name, ok := s.byAddr[addr]
	return name, ok
}

// Len returns the number of names that have addresses.
func (s *Synth) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byName)
}

// ValidName lower-cases name and removes one trailing dot, and reports whether the result is a syntactically valid
// host name: 1 to 253 characters, dot-separated labels of 1 to 63 characters from [a-z0-9-_].
func ValidName(name string) (string, bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" || len(name) > 253 {
		return "", false
	}
	label := 0
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '.':
			if label == 0 {
				return "", false
			}
			label = 0
			continue
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return "", false
		}
		label++
		if label > 63 {
			return "", false
		}
	}
	if label == 0 {
		return "", false
	}
	return name, true
}
