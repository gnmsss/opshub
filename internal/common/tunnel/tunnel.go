// Package tunnel turns a bidirectional gRPC byte stream into a net.Conn.
//
// The agent dials out to the server and opens AgentService.Tunnel. Both
// sides wrap that stream as a net.Conn; the agent runs a gRPC *server* on it
// and the server runs a gRPC *client* on it. HTTP/2 inside the tunnel
// provides multiplexing and per-stream flow control, so many terminals and
// file transfers can share one tunnel.
package tunnel

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
)

// maxChunk bounds the size of a single tunnel message (gRPC default max
// receive size is 4 MiB).
const maxChunk = 64 * 1024

// Stream is the minimal byte-stream interface a Conn needs.
type Stream interface {
	Send([]byte) error
	Recv() ([]byte, error)
}

// Conn adapts a Stream to net.Conn. Deadlines are not supported (no-ops);
// liveness is handled by the outer gRPC connection's keepalives.
type Conn struct {
	s       Stream
	onClose func()

	rmu sync.Mutex
	buf []byte

	wmu sync.Mutex

	closeOnce sync.Once
	closed    chan struct{}
	errMu     sync.Mutex
	err       error // first stream error, if any
}

// New wraps s. onClose is called once when the Conn is closed and must cause
// any blocked s.Recv to return (e.g. by cancelling the stream's context).
func New(s Stream, onClose func()) *Conn {
	return &Conn{s: s, onClose: onClose, closed: make(chan struct{})}
}

func (c *Conn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.buf) == 0 {
		select {
		case <-c.closed:
			return 0, net.ErrClosed
		default:
		}
		data, err := c.s.Recv()
		if err != nil {
			c.setErr(err)
			c.Close()
			if errors.Is(err, io.EOF) {
				return 0, io.EOF
			}
			return 0, err
		}
		c.buf = data
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	written := 0
	for len(p) > 0 {
		select {
		case <-c.closed:
			return written, net.ErrClosed
		default:
		}
		n := min(len(p), maxChunk)
		// gRPC marshals the message before Send returns, so passing a
		// sub-slice of the caller's buffer is safe.
		if err := c.s.Send(p[:n]); err != nil {
			c.setErr(err)
			c.Close()
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		if c.onClose != nil {
			c.onClose()
		}
	})
	return nil
}

func (c *Conn) setErr(err error) {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	if c.err == nil {
		c.err = err
	}
}

// Err returns the error that broke the underlying stream, if any.
func (c *Conn) Err() error {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	return c.err
}

// Done is closed when the Conn is closed.
func (c *Conn) Done() <-chan struct{} { return c.closed }

type addr struct{}

func (addr) Network() string { return "tunnel" }
func (addr) String() string  { return "tunnel" }

func (c *Conn) LocalAddr() net.Addr              { return addr{} }
func (c *Conn) RemoteAddr() net.Addr             { return addr{} }
func (c *Conn) SetDeadline(time.Time) error      { return nil }
func (c *Conn) SetReadDeadline(time.Time) error  { return nil }
func (c *Conn) SetWriteDeadline(time.Time) error { return nil }

// ---- adapters for the generated stream types ----

type serverStream struct {
	s agentv1.AgentService_TunnelServer
}

func (a serverStream) Send(b []byte) error { return a.s.Send(&agentv1.TunnelResponse{Data: b}) }
func (a serverStream) Recv() ([]byte, error) {
	m, err := a.s.Recv()
	if err != nil {
		return nil, err
	}
	return m.GetData(), nil
}

// FromServer adapts the server side of AgentService.Tunnel.
func FromServer(s agentv1.AgentService_TunnelServer) Stream { return serverStream{s} }

type clientStream struct {
	s agentv1.AgentService_TunnelClient
}

func (a clientStream) Send(b []byte) error { return a.s.Send(&agentv1.TunnelRequest{Data: b}) }
func (a clientStream) Recv() ([]byte, error) {
	m, err := a.s.Recv()
	if err != nil {
		return nil, err
	}
	return m.GetData(), nil
}

// FromClient adapts the agent (client) side of AgentService.Tunnel.
func FromClient(s agentv1.AgentService_TunnelClient) Stream { return clientStream{s} }

// Listener is a net.Listener that yields exactly one Conn, then blocks until
// closed. It lets the agent run grpc.Server.Serve on a single tunnel.
type Listener struct {
	ch        chan net.Conn
	closeOnce sync.Once
	closed    chan struct{}
}

func NewListener(c net.Conn) *Listener {
	l := &Listener{ch: make(chan net.Conn, 1), closed: make(chan struct{})}
	l.ch <- c
	return l
}

func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *Listener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *Listener) Addr() net.Addr { return addr{} }
