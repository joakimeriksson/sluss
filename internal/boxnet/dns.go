package boxnet

import (
	"encoding/binary"
	"errors"
	"net"
	"strings"
)

// DNS constants (RFC 1035).
const (
	typeA     = 1
	classIN   = 1
	ttl       = 60
	rcodeOK   = 0
	rcodeFail = 2 // SERVFAIL
	rcodeNX   = 3 // NXDOMAIN
	rcodeImpl = 4 // NOTIMP

	maxPacket = 4096
)

// query is a parsed DNS query: the header fields the reply needs and its one question.
type query struct {
	id       uint16
	flags    uint16
	question []byte // the question section as received (name, type, class), echoed in the reply
	labels   []string
	qtype    uint16
	qclass   uint16
}

var errMalformed = errors.New("boxnet: malformed DNS query")

// parse reads a DNS query: a 12-byte header with QR clear and exactly one question whose name is a plain label
// sequence (no compression pointers). Everything after the question (EDNS and the like) is ignored. Every read is
// bounds-checked; anything else is errMalformed.
func parse(b []byte) (query, error) {
	if len(b) < 12 {
		return query{}, errMalformed
	}
	q := query{id: binary.BigEndian.Uint16(b[0:2]), flags: binary.BigEndian.Uint16(b[2:4])}
	if q.flags&0x8000 != 0 || binary.BigEndian.Uint16(b[4:6]) != 1 {
		return query{}, errMalformed // a response, or not exactly one question
	}
	i := 12
	for {
		if i >= len(b) {
			return query{}, errMalformed
		}
		l := int(b[i])
		i++
		if l == 0 {
			break
		}
		if l&0xC0 != 0 || l > len(b)-i {
			return query{}, errMalformed // compression pointer, reserved label type, or past the end
		}
		q.labels = append(q.labels, string(b[i:i+l]))
		i += l
	}
	if len(b)-i < 4 {
		return query{}, errMalformed
	}
	q.qtype = binary.BigEndian.Uint16(b[i : i+2])
	q.qclass = binary.BigEndian.Uint16(b[i+2 : i+4])
	q.question = b[12 : i+4]
	return q, nil
}

// name returns the question's name, or false when it is not a valid host name.
func (q query) name() (string, bool) {
	for _, l := range q.labels {
		if strings.Contains(l, ".") {
			return "", false // a dot inside a label cannot be told apart from a separator
		}
	}
	return ValidName(strings.Join(q.labels, "."))
}

// Answer returns the reply to the DNS query in msg, or nil when msg is malformed and must be dropped.
//
//   - A (class IN) for a valid name: a synthetic address from s (TTL 60); "localhost" and names under it get
//     127.0.0.1, since they never leave the box. SERVFAIL once s is full.
//   - Every other type and class (AAAA included): NOERROR without answers (NODATA), so programs fall back to IPv4.
//   - A syntactically invalid name: NXDOMAIN.
//   - An opcode other than QUERY: NOTIMP.
//
// The reply copies the ID and RD, sets RA, never AA, and echoes the question.
func Answer(msg []byte, s *Synth) []byte {
	q, err := parse(msg)
	if err != nil {
		return nil
	}
	rcode := rcodeOK
	var addr []byte
	name, valid := q.name()
	switch {
	case (q.flags>>11)&0xF != 0:
		rcode = rcodeImpl
	case !valid:
		rcode = rcodeNX
	case q.qtype != typeA || q.qclass != classIN:
		// NODATA
	case name == "localhost" || strings.HasSuffix(name, ".localhost"):
		addr = []byte{127, 0, 0, 1}
	default:
		// Everything else, names under .sluss.internal included (the host routes those itself), gets a synthetic
		// address; the transparent proxy turns it back into the name.
		a, ok := s.Addr(name)
		if !ok {
			rcode = rcodeFail
			break
		}
		a4 := a.As4()
		addr = a4[:]
	}

	out := make([]byte, 12, 12+len(q.question)+16)
	binary.BigEndian.PutUint16(out[0:2], q.id)
	flags := uint16(0x8000) | q.flags&0x7800 | q.flags&0x0100 | 0x0080 | uint16(rcode) // QR, opcode, RD, RA, RCODE
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1)
	out = append(out, q.question...)
	if addr != nil {
		binary.BigEndian.PutUint16(out[6:8], 1)
		out = append(out, 0xC0, 12) // the name: a pointer to the question's
		out = binary.BigEndian.AppendUint16(out, typeA)
		out = binary.BigEndian.AppendUint16(out, classIN)
		out = binary.BigEndian.AppendUint32(out, ttl)
		out = binary.BigEndian.AppendUint16(out, uint16(len(addr)))
		out = append(out, addr...)
	}
	return out
}

// ServeDNS answers DNS queries arriving on pc (see Answer) until reading from pc fails, and returns that error.
// Malformed packets are dropped without a reply.
func ServeDNS(pc net.PacketConn, s *Synth) error {
	buf := make([]byte, maxPacket)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		if reply := Answer(buf[:n], s); reply != nil {
			_, _ = pc.WriteTo(reply, from)
		}
	}
}
