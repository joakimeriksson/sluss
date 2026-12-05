package intercept

import (
	"net"
	"sync"
)

// notifyConn closes done when the connection is closed, by whoever: the
// http.Server, a hijacker (WebSocket) or the TLS layer above it.
type notifyConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func newNotifyConn(c net.Conn) *notifyConn {
	return &notifyConn{Conn: c, done: make(chan struct{})}
}

func (c *notifyConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

// oneListener yields a single connection, then blocks until closed.
type oneListener struct {
	ch     chan net.Conn
	addr   net.Addr
	once   sync.Once
	closed chan struct{}
}

func newOneListener(c net.Conn) *oneListener {
	l := &oneListener{ch: make(chan net.Conn, 1), addr: c.LocalAddr(), closed: make(chan struct{})}
	l.ch <- c
	return l
}

func (l *oneListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *oneListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *oneListener) Addr() net.Addr { return l.addr }
