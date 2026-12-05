package secrets

import (
	"io"
	"net/http"
	"strings"
	"sync"
)

// Replacer swaps strings in header values and streamed bodies. At each
// position the earliest match wins; among matches at the same position the
// longest wins. Replacement output is never rescanned.
type Replacer struct {
	olds, news []string
	max        int
	sr         *strings.Replacer
}

// NewReplacer takes old, new pairs. Pairs with an empty old are ignored.
func NewReplacer(oldnew ...string) *Replacer {
	if len(oldnew)%2 == 1 {
		panic("secrets.NewReplacer: odd argument count")
	}
	r := &Replacer{}
	var args []string
	for i := 0; i < len(oldnew); i += 2 {
		o, n := oldnew[i], oldnew[i+1]
		if o == "" {
			continue
		}
		r.olds = append(r.olds, o)
		r.news = append(r.news, n)
		r.max = max(r.max, len(o))
	}
	// strings.Replacer prefers earlier pairs at the same position; order
	// by length so the longest match wins, as in the streaming reader.
	idx := make([]int, len(r.olds))
	for i := range idx {
		idx[i] = i
	}
	for i := 1; i < len(idx); i++ {
		for j := i; j > 0 && len(r.olds[idx[j]]) > len(r.olds[idx[j-1]]); j-- {
			idx[j], idx[j-1] = idx[j-1], idx[j]
		}
	}
	for _, i := range idx {
		args = append(args, r.olds[i], r.news[i])
	}
	r.sr = strings.NewReplacer(args...)
	return r
}

// Empty reports whether the replacer has nothing to replace.
func (r *Replacer) Empty() bool { return len(r.olds) == 0 }

// SameLength reports whether every replacement keeps the length, so a
// Content-Length stays valid.
func (r *Replacer) SameLength() bool {
	for i := range r.olds {
		if len(r.olds[i]) != len(r.news[i]) {
			return false
		}
	}
	return true
}

// Contains reports whether s contains any old string.
func (r *Replacer) Contains(s string) bool {
	for _, o := range r.olds {
		if strings.Contains(s, o) {
			return true
		}
	}
	return false
}

// String returns s with all replacements made, and whether any was made.
func (r *Replacer) String(s string) (string, bool) {
	if r.Empty() || !r.Contains(s) {
		return s, false
	}
	return r.sr.Replace(s), true
}

// Header replaces in every value of h, in place (never in names). It
// reports whether anything was replaced.
func (r *Replacer) Header(h http.Header) bool {
	hit := false
	for k, vs := range h {
		for i, v := range vs {
			if nv, ok := r.String(v); ok {
				vs[i] = nv
				hit = true
			}
		}
		h[k] = vs
	}
	return hit
}

// Reader returns a ReadCloser that streams rc with replacements made. It
// holds back only a tail that could be the start of an old string (at most
// longest-1 bytes), so data that cannot match is passed on at once. onHit,
// if not nil, is called after each replacement.
func (r *Replacer) Reader(rc io.ReadCloser, onHit func()) io.ReadCloser {
	if r.Empty() {
		return rc
	}
	return &replacingReader{r: r, src: rc, onHit: onHit}
}

type replacingReader struct {
	r     *Replacer
	src   io.ReadCloser
	onHit func()

	mu  sync.Mutex
	in  []byte // read, not yet scanned past the held-back tail
	out []byte // ready to hand out
	err error  // sticky error from src (io.EOF at the end)
	buf [32 << 10]byte
}

func (rr *replacingReader) Read(p []byte) (int, error) {
	rr.mu.Lock()
	defer rr.mu.Unlock()
	for len(rr.out) == 0 {
		if rr.err != nil {
			rr.process(true)
			if len(rr.out) == 0 {
				return 0, rr.err
			}
			break
		}
		n, err := rr.src.Read(rr.buf[:])
		rr.in = append(rr.in, rr.buf[:n]...)
		if err != nil {
			rr.err = err
			continue
		}
		rr.process(false)
	}
	n := copy(p, rr.out)
	rr.out = rr.out[n:]
	if len(rr.out) == 0 {
		rr.out = nil
	}
	return n, nil
}

// process moves everything that is settled from in to out. At the end
// (final) nothing is held back.
func (rr *replacingReader) process(final bool) {
	r := rr.r
	in := rr.in
	for len(in) > 0 {
		// Leftmost, then longest, complete match.
		pos, which := -1, -1
		for i, o := range r.olds {
			j := indexBytes(in, o)
			if j < 0 {
				continue
			}
			if pos < 0 || j < pos || (j == pos && len(o) > len(r.olds[which])) {
				pos, which = j, i
			}
		}
		safe := len(in)
		if !final {
			safe -= rr.heldTail(in)
		}
		// A match starting before safe cannot be preceded by a longer,
		// incomplete one: any match starting earlier would lie inside in.
		if pos >= 0 && pos < safe {
			rr.out = append(rr.out, in[:pos]...)
			rr.out = append(rr.out, r.news[which]...)
			in = in[pos+len(r.olds[which]):]
			if rr.onHit != nil {
				rr.onHit()
			}
			continue
		}
		rr.out = append(rr.out, in[:safe]...)
		in = in[safe:]
		break
	}
	rr.in = append(rr.in[:0], in...)
}

// heldTail is the length of the longest suffix of in that is a proper
// prefix of some old string.
func (rr *replacingReader) heldTail(in []byte) int {
	k := min(rr.r.max-1, len(in))
	for ; k > 0; k-- {
		tail := in[len(in)-k:]
		for _, o := range rr.r.olds {
			if len(o) > k && o[:k] == string(tail) {
				return k
			}
		}
	}
	return 0
}

func indexBytes(b []byte, s string) int {
	return strings.Index(string(b), s) // no copy: the conversion is optimised away
}

func (rr *replacingReader) Close() error { return rr.src.Close() }
