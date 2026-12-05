package boxnet

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// buildQuery assembles a DNS query by hand: header with the given id and flags, one question.
func buildQuery(id, flags uint16, name string, qtype, qclass uint16) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], id)
	binary.BigEndian.PutUint16(b[2:4], flags)
	binary.BigEndian.PutUint16(b[4:6], 1)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l == "" {
			continue
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, qclass)
	return b
}

type reply struct {
	id, flags, qd, an, ns, ar uint16
	rcode                     int
	question                  []byte
	addr                      netip.Addr
	ttl                       uint32
}

func decode(t *testing.T, q, b []byte) reply {
	t.Helper()
	if len(b) < 12 {
		t.Fatalf("reply too short: %d", len(b))
	}
	r := reply{id: binary.BigEndian.Uint16(b[0:2]), flags: binary.BigEndian.Uint16(b[2:4]),
		qd: binary.BigEndian.Uint16(b[4:6]), an: binary.BigEndian.Uint16(b[6:8]),
		ns: binary.BigEndian.Uint16(b[8:10]), ar: binary.BigEndian.Uint16(b[10:12])}
	r.rcode = int(r.flags & 0xF)
	qlen := len(q) - 12
	if len(b) < 12+qlen {
		t.Fatalf("reply lacks the question")
	}
	r.question = b[12 : 12+qlen]
	rest := b[12+qlen:]
	switch r.an {
	case 0:
		if len(rest) != 0 {
			t.Fatalf("trailing bytes without answers: %x", rest)
		}
	case 1:
		if len(rest) != 16 || rest[0] != 0xC0 || rest[1] != 12 || binary.BigEndian.Uint16(rest[2:4]) != typeA ||
			binary.BigEndian.Uint16(rest[4:6]) != classIN || binary.BigEndian.Uint16(rest[10:12]) != 4 {
			t.Fatalf("bad answer record: %x", rest)
		}
		r.ttl = binary.BigEndian.Uint32(rest[6:10])
		r.addr = netip.AddrFrom4([4]byte(rest[12:16]))
	default:
		t.Fatalf("ANCOUNT %d", r.an)
	}
	return r
}

func ask(t *testing.T, s *Synth, id, flags uint16, name string, qtype uint16) reply {
	t.Helper()
	q := buildQuery(id, flags, name, qtype, classIN)
	b := Answer(q, s)
	if b == nil {
		t.Fatalf("%s: no reply", name)
	}
	r := decode(t, q, b)
	if r.id != id {
		t.Errorf("%s: id %#x, want %#x", name, r.id, id)
	}
	if r.qd != 1 || !bytes.Equal(r.question, q[12:]) {
		t.Errorf("%s: question not echoed", name)
	}
	if r.flags&0x8000 == 0 || r.flags&0x0080 == 0 || r.flags&0x0400 != 0 || r.flags&0x0200 != 0 {
		t.Errorf("%s: flags %#04x: want QR and RA, not AA or TC", name, r.flags)
	}
	if r.flags&0x0100 != flags&0x0100 {
		t.Errorf("%s: RD not copied", name)
	}
	if r.ns != 0 || r.ar != 0 {
		t.Errorf("%s: unexpected authority/additional records", name)
	}
	return r
}

func TestAnswerA(t *testing.T) {
	var s Synth
	r := ask(t, &s, 0x1234, 0x0100, "Example.COM.", typeA)
	if r.rcode != rcodeOK || r.an != 1 || r.ttl != 60 || !Prefix.Contains(r.addr) {
		t.Fatalf("got %+v", r)
	}
	// Stable, case-insensitive, with or without the trailing dot.
	for _, n := range []string{"example.com", "EXAMPLE.com.", "example.com"} {
		if r2 := ask(t, &s, 7, 0, n, typeA); r2.addr != r.addr {
			t.Errorf("%s: %v, want %v", n, r2.addr, r.addr)
		}
	}
	if name, ok := s.Name(r.addr); !ok || name != "example.com" {
		t.Errorf("Name(%v) = %q, %v", r.addr, name, ok)
	}
	if a, ok := s.Addr("example.com."); !ok || a != r.addr {
		t.Errorf("Addr = %v, %v", a, ok)
	}
	other := ask(t, &s, 8, 0, "other.example.com", typeA)
	if other.addr == r.addr || !Prefix.Contains(other.addr) {
		t.Errorf("other name got %v", other.addr)
	}
	// Reserved names are answered too; the host routes them.
	res := ask(t, &s, 9, 0x0100, "mcp.sluss.internal", typeA)
	if res.an != 1 || !Prefix.Contains(res.addr) {
		t.Errorf("reserved name: %+v", res)
	}
	if n, _ := s.Name(res.addr); n != "mcp.sluss.internal" {
		t.Errorf("reserved name maps back to %q", n)
	}
	// localhost never leaves the box.
	if lh := ask(t, &s, 10, 0, "localhost", typeA); lh.addr != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("localhost: %v", lh.addr)
	}
	if _, ok := s.Name(netip.MustParseAddr("198.19.255.255")); ok {
		t.Errorf("unknown address resolved")
	}
	if _, ok := s.Name(netip.MustParseAddr("1.2.3.4")); ok {
		t.Errorf("non-synthetic address resolved")
	}
}

func TestAnswerNoData(t *testing.T) {
	var s Synth
	for _, qt := range []uint16{28 /* AAAA */, 5 /* CNAME */, 15 /* MX */, 16 /* TXT */, 12 /* PTR */, 65 /* HTTPS */, 255} {
		r := ask(t, &s, 42, 0x0100, "example.com", qt)
		if r.rcode != rcodeOK || r.an != 0 {
			t.Errorf("type %d: rcode %d, %d answers; want NODATA", qt, r.rcode, r.an)
		}
	}
	// A in class CH: NODATA as well.
	q := buildQuery(1, 0, "version.bind", typeA, 3)
	if r := decode(t, q, Answer(q, &s)); r.rcode != rcodeOK || r.an != 0 {
		t.Errorf("class CH: %+v", r)
	}
	if s.Len() != 0 {
		t.Errorf("NODATA queries allocated %d addresses", s.Len())
	}
}

func TestAnswerNXDomain(t *testing.T) {
	var s Synth
	long := strings.Repeat(strings.Repeat("a", 63)+".", 4) + "com" // 259 characters
	for _, n := range []string{"bad!name.com", "sp ace.com", "ex\xc3\xa5mple.se", long, ""} {
		// (A label over 63 bytes cannot be encoded: its length byte is a reserved label type, dropped as malformed.)
		q := buildQuery(5, 0x0100, n, typeA, classIN)
		b := Answer(q, &s)
		if b == nil {
			t.Fatalf("%q: dropped", n)
		}
		if r := decode(t, q, b); r.rcode != rcodeNX || r.an != 0 || r.id != 5 {
			t.Errorf("%q: %+v, want NXDOMAIN", n, r)
		}
	}
	// A label containing a dot byte.
	q := []byte{0, 6, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'a', '.', 'b', 0, 0, 1, 0, 1}
	if r := decode(t, q, Answer(q, &s)); r.rcode != rcodeNX {
		t.Errorf("dot in label: rcode %d", r.rcode)
	}
	if s.Len() != 0 {
		t.Errorf("invalid names allocated %d addresses", s.Len())
	}
}

func TestAnswerNotImp(t *testing.T) {
	var s Synth
	q := buildQuery(3, 2<<11, "example.com", typeA, classIN) // opcode STATUS
	if r := decode(t, q, Answer(q, &s)); r.rcode != rcodeImpl || r.an != 0 {
		t.Errorf("opcode 2: %+v", r)
	}
}

func TestAnswerIgnoresEDNS(t *testing.T) {
	var s Synth
	q := buildQuery(77, 0x0100, "example.org", typeA, classIN)
	binary.BigEndian.PutUint16(q[10:12], 1)
	full := append(append([]byte{}, q...), 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0) // OPT record
	b := Answer(full, &s)
	if b == nil {
		t.Fatal("dropped")
	}
	if r := decode(t, q, b); r.an != 1 || r.id != 77 {
		t.Errorf("%+v", r)
	}
}

func TestMalformedDropped(t *testing.T) {
	var s Synth
	good := buildQuery(1, 0, "example.com", typeA, classIN)
	for i := 0; i < len(good); i++ {
		if b := Answer(good[:i], &s); b != nil {
			t.Errorf("truncated to %d bytes: answered", i)
		}
	}
	cases := map[string][]byte{
		"response":     append([]byte{0, 1, 0x80, 0}, good[4:]...),
		"two qs":       append([]byte{0, 1, 0, 0, 0, 2}, good[6:]...),
		"zero qs":      append([]byte{0, 1, 0, 0, 0, 0}, good[6:]...),
		"pointer":      {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1},
		"pointer loop": {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0xC0, 12, 0, 1, 0, 1},
		"ext label":    {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x41, 'a', 0, 0, 1, 0, 1},
		"label past":   {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 63, 'a', 'b', 0, 0, 1, 0, 1},
		"no name end":  {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a'},
	}
	for name, b := range cases {
		if Answer(b, &s) != nil {
			t.Errorf("%s: answered", name)
		}
	}
}

func TestSynthConcurrent(t *testing.T) {
	var s Synth
	const workers, names = 8, 500
	got := make([][]netip.Addr, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			got[w] = make([]netip.Addr, names)
			for i := 0; i < names; i++ {
				n := fmt.Sprintf("host%d.example", (i+w*37)%names)
				a, ok := s.Addr(n)
				if !ok {
					t.Errorf("Addr(%s) failed", n)
					return
				}
				if back, ok := s.Name(a); !ok || back != n {
					t.Errorf("Name(%v) = %q, want %q", a, back, n)
				}
				got[w][(i+w*37)%names] = a
			}
		}(w)
	}
	wg.Wait()
	seen := map[netip.Addr]bool{}
	for i := 0; i < names; i++ {
		for w := 1; w < workers; w++ {
			if got[w][i] != got[0][i] {
				t.Fatalf("name %d: workers disagree: %v vs %v", i, got[w][i], got[0][i])
			}
		}
		if seen[got[0][i]] {
			t.Fatalf("address %v handed out twice", got[0][i])
		}
		seen[got[0][i]] = true
	}
	if s.Len() != names {
		t.Errorf("Len = %d", s.Len())
	}
}

func TestSynthExhaustion(t *testing.T) {
	var s Synth
	var last netip.Addr
	for i := 0; i < MaxNames; i++ {
		a, ok := s.Addr(fmt.Sprintf("n%d", i))
		if !ok {
			t.Fatalf("Addr failed after %d names", i)
		}
		if !Prefix.Contains(a) || a == Prefix.Addr() {
			t.Fatalf("address %v outside the range", a)
		}
		last = a
	}
	if last != netip.MustParseAddr("198.18.253.232") { // 198.18.0.0 + 65000
		t.Errorf("last address %v", last)
	}
	if _, ok := s.Addr("one-more"); ok {
		t.Fatal("Addr succeeded beyond MaxNames")
	}
	// Known names still resolve.
	if a, ok := s.Addr("n0"); !ok || a != netip.MustParseAddr("198.18.0.1") {
		t.Errorf("known name: %v, %v", a, ok)
	}
	q := buildQuery(99, 0x0100, "one-more.example", typeA, classIN)
	if r := decode(t, q, Answer(q, &s)); r.rcode != rcodeFail || r.an != 0 || r.id != 99 {
		t.Errorf("full table: %+v, want SERVFAIL", r)
	}
	// NODATA and NXDOMAIN are unaffected.
	if r := ask(t, &s, 1, 0, "one-more.example", 28); r.rcode != rcodeOK {
		t.Errorf("AAAA on full table: rcode %d", r.rcode)
	}
}

func TestValidName(t *testing.T) {
	ok := []string{"a", "A.b.", "x_y-z.example", strings.Repeat("a", 63), strings.Repeat("a.", 126) + "b"}
	bad := []string{"", ".", "a..b", ".a", "a b", "a/b", strings.Repeat("a", 64), strings.Repeat("a.", 126) + "bc", "a..", "é.se"}
	for _, n := range ok {
		if _, v := ValidName(n); !v {
			t.Errorf("%q: invalid", n)
		}
	}
	for _, n := range bad {
		if _, v := ValidName(n); v {
			t.Errorf("%q: valid", n)
		}
	}
}

func TestServeDNS(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP:", err)
	}
	var s Synth
	done := make(chan error, 1)
	go func() { done <- ServeDNS(pc, &s) }()
	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte{1, 2, 3}) // malformed: dropped, the server keeps going
	q := buildQuery(0xBEEF, 0x0100, "api.example.net", typeA, classIN)
	if _, err := c.Write(q); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	r := decode(t, q, buf[:n])
	if r.id != 0xBEEF || r.an != 1 {
		t.Fatalf("%+v", r)
	}
	if name, _ := s.Name(r.addr); name != "api.example.net" {
		t.Errorf("reverse: %q", name)
	}
	_ = pc.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Error("ServeDNS returned nil after close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeDNS did not return after close")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(buildQuery(1, 0x0100, "example.com", typeA, classIN))
	f.Add(buildQuery(2, 0, "x.sluss.internal", 28, classIN))
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1})
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1})
	f.Add([]byte{})
	var s Synth
	f.Fuzz(func(t *testing.T, b []byte) {
		q, err := parse(b)
		r := Answer(b, &s)
		if err != nil {
			if r != nil {
				t.Fatal("malformed query answered")
			}
			return
		}
		if r == nil {
			t.Fatal("well-formed query dropped")
		}
		if len(r) < 12+len(q.question) || !bytes.Equal(r[:2], b[:2]) || r[2]&0x80 == 0 ||
			!bytes.Equal(r[12:12+len(q.question)], q.question) {
			t.Fatalf("bad reply %x to %x", r, b)
		}
		if an := binary.BigEndian.Uint16(r[6:8]); an == 1 {
			if q.qtype != typeA || q.qclass != classIN || len(r) != 12+len(q.question)+16 {
				t.Fatalf("answer to type %d class %d", q.qtype, q.qclass)
			}
		} else if an != 0 || len(r) != 12+len(q.question) {
			t.Fatalf("bad answer count/length %x", r)
		}
	})
}
