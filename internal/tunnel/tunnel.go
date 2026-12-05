// Package tunnel carries a sandbox's only network path: many TCP connections multiplexed over one byte pipe, the
// stdin/stdout of `docker exec -i <sandbox> sluss-tunnel`. The sandbox runs with no network (--network none);
// inside it, sluss-tunnel listens on 127.0.0.1:3128 (the HTTPS proxy every tool is pointed at) and sends each
// CONNECT through the pipe to the gate, which decides (package egress) and connects out from the host.
//
// The design follows DeviceDock's tunnel (github.com/joakimeriksson/devicedock, server-rs/src/tunnel.rs).
//
// Frames: kind u8, stream id u32 BE, payload length u32 BE, payload. Only the sandbox opens streams (odd ids).
//
//	OPEN   sandbox → host   payload "host:port"
//	CREDIT either way        payload u32 BE: bytes the other side may send more. The host's first CREDIT on a
//	                         stream accepts it; until then the sandbox sends nothing on it.
//	DATA   either way        at most MaxPayload bytes, never more than the credit the receiver has given
//	FIN    either way        no more data in this direction (half close)
//	RESET  either way        the stream is gone; payload: a short reason
//
// Flow control is per stream and credit based: a sender may have at most Window bytes in flight per stream and
// direction, and the receiver returns credit as its local socket accepts the bytes, so one slow socket never holds
// up the pipe, and memory per stream is bounded by the window.
//
// Everything arriving from the sandbox is untrusted: any process in it can write to the pipe. The host side accepts
// only OPEN for new odd ids, checks every limit, and drops the whole pipe on any protocol violation.
package tunnel

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

const (
	Open   byte = 1
	Data   byte = 2
	Credit byte = 3
	Fin    byte = 4
	Reset  byte = 5

	Window     = 256 * 1024 // bytes in flight per stream and direction
	MaxPayload = 64 * 1024
	MaxStreams = 256
	MaxTarget  = 256
	chunk      = 16 * 1024
)

// ErrProtocol is returned (and the pipe dropped) when the peer breaks the protocol.
var ErrProtocol = errors.New("tunnel: protocol violation")

type frame struct {
	kind    byte
	id      uint32
	payload []byte
}

func readFrame(r *bufio.Reader) (frame, error) {
	var h [9]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return frame{}, err
	}
	f := frame{kind: h[0], id: binary.BigEndian.Uint32(h[1:5])}
	n := binary.BigEndian.Uint32(h[5:9])
	if f.kind < Open || f.kind > Reset || n > MaxPayload {
		return frame{}, fmt.Errorf("%w: kind %d, length %d", ErrProtocol, f.kind, n)
	}
	f.payload = make([]byte, n)
	if _, err := io.ReadFull(r, f.payload); err != nil {
		return frame{}, err
	}
	return f, nil
}

func u32(n uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, n)
	return b
}

// Mux is one end of the pipe.
type Mux struct {
	host   bool
	accept func(target string) (net.Conn, error)
	r      *bufio.Reader
	w      *bufio.Writer
	wmu    sync.Mutex

	mu      sync.Mutex
	streams map[uint32]*stream
	seen    map[uint32]bool // ids ever opened (the host refuses reuse)
	nextID  uint32
	err     error
	done    chan struct{}
}

type stream struct {
	id   uint32
	mu   sync.Mutex
	cond *sync.Cond
	conn net.Conn

	credit   int64        // bytes we may still send
	in       bytes.Buffer // received, not yet written to conn: never more than Window bytes
	finIn    bool         // the peer has finished sending
	accepted bool         // sandbox side: the host accepted the stream
	closed   bool
	opened   chan error // sandbox side: the host's decision (nil = accepted)
}

// NewHost is the gate's end. accept is called for each OPEN, in its own goroutine, and returns the connection to
// splice the stream to, or an error whose text goes back to the sandbox in the RESET.
func NewHost(r io.Reader, w io.Writer, accept func(target string) (net.Conn, error)) *Mux {
	return newMux(r, w, true, accept)
}

// NewSandbox is sluss-tunnel's end: it opens streams with Dial.
func NewSandbox(r io.Reader, w io.Writer) *Mux { return newMux(r, w, false, nil) }

func newMux(r io.Reader, w io.Writer, host bool, accept func(string) (net.Conn, error)) *Mux {
	m := &Mux{host: host, accept: accept, r: bufio.NewReaderSize(r, 128*1024), w: bufio.NewWriterSize(w, 128*1024),
		streams: map[uint32]*stream{}, seen: map[uint32]bool{}, nextID: 1, done: make(chan struct{})}
	go m.readLoop()
	return m
}

// Done is closed when the pipe ends; Err says why.
func (m *Mux) Done() <-chan struct{} { return m.done }

func (m *Mux) Err() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

// Streams returns the number of open streams.
func (m *Mux) Streams() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.streams)
}

func (m *Mux) send(kind byte, id uint32, payload []byte) error {
	m.wmu.Lock()
	defer m.wmu.Unlock()
	var h [9]byte
	h[0] = kind
	binary.BigEndian.PutUint32(h[1:5], id)
	binary.BigEndian.PutUint32(h[5:9], uint32(len(payload)))
	if _, err := m.w.Write(h[:]); err != nil {
		return err
	}
	if _, err := m.w.Write(payload); err != nil {
		return err
	}
	return m.w.Flush()
}

func (m *Mux) fail(err error) {
	m.mu.Lock()
	if m.err != nil {
		m.mu.Unlock()
		return
	}
	m.err = err
	ss := m.streams
	m.streams = map[uint32]*stream{}
	m.mu.Unlock()
	for _, s := range ss {
		s.shut(err)
	}
	close(m.done)
}

func (m *Mux) readLoop() {
	for {
		f, err := readFrame(m.r)
		if err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				err = io.EOF
			}
			m.fail(err)
			return
		}
		if err := m.handle(f); err != nil {
			m.fail(err)
			return
		}
	}
}

func (m *Mux) handle(f frame) error {
	m.mu.Lock()
	s := m.streams[f.id]
	m.mu.Unlock()
	switch f.kind {
	case Open:
		if !m.host || f.id%2 == 0 || len(f.payload) == 0 || len(f.payload) > MaxTarget {
			return fmt.Errorf("%w: bad OPEN %d", ErrProtocol, f.id)
		}
		m.mu.Lock()
		if m.seen[f.id] {
			m.mu.Unlock()
			return fmt.Errorf("%w: stream id %d reused", ErrProtocol, f.id)
		}
		m.seen[f.id] = true
		if len(m.streams) >= MaxStreams {
			m.mu.Unlock()
			return m.send(Reset, f.id, []byte("too many streams"))
		}
		s := newStream(f.id, nil)
		s.credit = Window // the sandbox can receive as soon as it has opened
		m.streams[f.id] = s
		m.mu.Unlock()
		go m.acceptStream(s, string(f.payload))
	case Data:
		if s == nil {
			return nil // late data for a stream already reset
		}
		s.mu.Lock()
		if s.finIn || s.in.Len()+len(f.payload) > Window {
			s.mu.Unlock()
			return fmt.Errorf("%w: stream %d sent beyond its window or after FIN", ErrProtocol, f.id)
		}
		s.in.Write(f.payload)
		s.cond.Broadcast()
		s.mu.Unlock()
	case Credit:
		if len(f.payload) != 4 {
			return fmt.Errorf("%w: bad CREDIT", ErrProtocol)
		}
		if s == nil {
			return nil
		}
		s.mu.Lock()
		s.credit += int64(binary.BigEndian.Uint32(f.payload))
		over := s.credit > Window
		first := !m.host && !s.accepted
		s.accepted = true
		s.cond.Broadcast()
		s.mu.Unlock()
		if over {
			return fmt.Errorf("%w: stream %d credit beyond the window", ErrProtocol, f.id)
		}
		if first {
			s.opened <- nil
		}
	case Fin:
		if s != nil {
			s.mu.Lock()
			s.finIn = true
			s.cond.Broadcast()
			s.mu.Unlock()
		}
	case Reset:
		if s != nil {
			m.forget(s.id)
			s.shut(errors.New(string(f.payload)))
		}
	}
	return nil
}

func newStream(id uint32, conn net.Conn) *stream {
	s := &stream{id: id, conn: conn}
	s.cond = sync.NewCond(&s.mu)
	return s
}

// shut ends the stream locally: closes its socket and wakes everything waiting on it.
func (s *stream) shut(reason error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.cond.Broadcast()
	conn, accepted := s.conn, s.accepted
	s.mu.Unlock()
	if s.opened != nil && !accepted {
		if reason == nil {
			reason = errors.New("closed")
		}
		select {
		case s.opened <- reason:
		default:
		}
	}
	if conn != nil {
		_ = conn.Close()
	}
}

func (m *Mux) forget(id uint32) {
	m.mu.Lock()
	delete(m.streams, id)
	m.mu.Unlock()
}

func (m *Mux) reset(s *stream, why string) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return
	}
	m.forget(s.id)
	_ = m.send(Reset, s.id, []byte(why))
	s.shut(errors.New(why))
}

// acceptStream (host): ask accept for a connection, then splice.
func (m *Mux) acceptStream(s *stream, target string) {
	conn, err := m.accept(target)
	if err != nil {
		m.reset(s, err.Error())
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	s.conn = conn
	s.mu.Unlock()
	if err := m.send(Credit, s.id, u32(Window)); err != nil { // accepts the stream
		m.reset(s, "pipe")
		return
	}
	m.splice(s)
}

// Dial (sandbox): open a stream to target and wait for the host's decision. On success, run splices the stream to
// conn until both directions are done.
func (m *Mux) Dial(target string, conn net.Conn) (run func(), err error) {
	if len(target) == 0 || len(target) > MaxTarget {
		return nil, errors.New("bad target")
	}
	m.mu.Lock()
	if m.err != nil {
		m.mu.Unlock()
		return nil, m.err
	}
	if len(m.streams) >= MaxStreams {
		m.mu.Unlock()
		return nil, errors.New("too many streams")
	}
	id := m.nextID
	m.nextID += 2
	s := newStream(id, nil) // the socket is attached only once accepted: a refusal must not close it (the caller replies)
	s.opened = make(chan error, 1)
	m.streams[id] = s
	m.mu.Unlock()
	if err := m.send(Open, id, []byte(target)); err != nil {
		m.reset(s, "pipe")
		return nil, err
	}
	select {
	case err = <-s.opened:
	case <-m.done:
		err = m.Err()
	}
	if err != nil {
		m.forget(id)
		return nil, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errors.New("closed")
	}
	s.conn = conn
	s.mu.Unlock()
	return func() { m.splice(s) }, nil
}

// splice pumps both directions between the stream and its socket.
func (m *Mux) splice(s *stream) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); m.pumpOut(s) }()
	go func() { defer wg.Done(); m.pumpIn(s) }()
	wg.Wait()
	m.forget(s.id)
	s.shut(nil)
}

// pumpOut: local socket → pipe, within the credit.
func (m *Mux) pumpOut(s *stream) {
	buf := make([]byte, chunk)
	for {
		s.mu.Lock()
		for s.credit <= 0 && !s.closed {
			s.cond.Wait()
		}
		if s.closed {
			s.mu.Unlock()
			return
		}
		n := int64(len(buf))
		if s.credit < n {
			n = s.credit
		}
		s.mu.Unlock()
		k, err := s.conn.Read(buf[:n])
		if k > 0 {
			s.mu.Lock()
			s.credit -= int64(k)
			s.mu.Unlock()
			if m.send(Data, s.id, buf[:k]) != nil {
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				_ = m.send(Fin, s.id, nil)
			} else {
				m.reset(s, "closed")
			}
			return
		}
	}
}

// pumpIn: pipe → local socket, returning credit as the socket accepts the bytes.
func (m *Mux) pumpIn(s *stream) {
	buf := make([]byte, chunk)
	for {
		s.mu.Lock()
		for s.in.Len() == 0 && !s.finIn && !s.closed {
			s.cond.Wait()
		}
		if s.closed {
			s.mu.Unlock()
			return
		}
		if s.in.Len() == 0 && s.finIn {
			s.mu.Unlock()
			if cw, ok := s.conn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			return
		}
		k, _ := s.in.Read(buf)
		s.mu.Unlock()
		if _, err := s.conn.Write(buf[:k]); err != nil {
			m.reset(s, "closed")
			return
		}
		if m.send(Credit, s.id, u32(uint32(k))) != nil {
			return
		}
	}
}
