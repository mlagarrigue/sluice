package httpstream

import (
	"net"
	"sync"
	"time"
)

// A read of a TLS connection may write: crypto/tls answers a key update
// inside Read, and the handshake runs in the first one. That write goes out
// under whatever write deadline the socket has, holding the lock every other
// write of the connection takes. With none it lasts as long as the peer does
// not read; with the last response's, long past, it fails at once, and
// crypto/tls keeps the failure for the next response. So a read armed
// through a prefixConn arms the write side too.

// deadlines is what a [prefixConn] knows of the two deadlines of its
// connection. At most one goroutine reads; several may write, each write
// preceded by its own SetWriteDeadline, as every one in this package is.
type deadlines struct {
	// tracked is false on a socket whose reads never write, where the
	// methods below only pass through.
	tracked bool
	// outlived says a read's deadline may pass without ending the
	// connection, as on HTTP/2, where it may be one stream's: what is
	// written under the read then may go on past it, until writeTimeout
	// after the read was armed or, if later, the last write ended. The time
	// is not counted from the read's own write, which nothing here sees
	// begin: one that begins late has what is left of it.
	outlived     bool
	writeTimeout time.Duration

	mu      sync.Mutex
	readBy  time.Time // the last read's deadline, zero for none
	writing int       // the writes whose deadline is the socket's
}

// newPrefixConn is the connection as the readers and writers of both
// protocols take it.
func newPrefixConn(c net.Conn, cfg Config) *prefixConn {
	_, tcp := c.(*net.TCPConn)
	return &prefixConn{Conn: c, deadlines: deadlines{tracked: !tcp, writeTimeout: cfg.WriteTimeout}}
}

// SetReadDeadline arms the next read, and what it writes itself. A write
// under way keeps its own deadline: the read's takes over when it ends
// (Write).
func (c *prefixConn) SetReadDeadline(t time.Time) error {
	if !c.tracked {
		return c.Conn.SetReadDeadline(t)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.Conn.SetReadDeadline(t); err != nil {
		return err
	}
	c.readBy = t
	return c.armUnderReadLocked()
}

// armUnderReadLocked gives the write side the deadline of the read, unless a
// write is under way.
func (c *prefixConn) armUnderReadLocked() error {
	if c.writing > 0 {
		return nil
	}
	t := c.readBy
	if c.outlived && !t.IsZero() {
		if least := time.Now().Add(c.writeTimeout); t.Before(least) {
			t = least
		}
	}
	return c.Conn.SetWriteDeadline(t)
}

// interruptRead ends the read under way. What that read is writing gets
// writeTimeout more rather than being cut with it: the connection still has
// a response to send, and a write cut short is the last of a TLS connection.
func (c *prefixConn) interruptRead() {
	if c.tracked {
		_ = c.SetReadDeadline(time.Now().Add(c.writeTimeout))
	}
	_ = c.Conn.SetReadDeadline(time.Unix(1, 0))
}

// SetWriteDeadline bounds the one write its caller makes next.
func (c *prefixConn) SetWriteDeadline(t time.Time) error {
	if !c.tracked {
		return c.Conn.SetWriteDeadline(t)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.Conn.SetWriteDeadline(t); err != nil {
		return err
	}
	c.writing++
	return nil
}

func (c *prefixConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if c.tracked {
		c.mu.Lock()
		c.writing--
		_ = c.armUnderReadLocked() // refused by a closed socket only, as its next use is
		c.mu.Unlock()
	}
	return n, err
}

// writeCutter fails the writes under way on a connection from a given time
// on, until it is disarmed: through the write deadline, which reaches a write
// crypto/tls makes on its own and holds its lock for, and which a wrapper
// around the tls.Conn passes on where it hides the transport. It cuts again
// and again, since another goroutine may set a deadline meanwhile.
//
// The timer is lazy: disarm leaves it running, and arm moves it only to
// bring it forward, since moving it at every read cost more than the read of
// a small request (BenchmarkReadPipelined). One that goes off too early
// puts itself back.
type writeCutter struct {
	c     net.Conn
	mu    sync.Mutex
	timer *time.Timer
	due   time.Time // when the timer goes off, zero if it will not
	from  time.Time // when to cut next, zero once disarmed
	cut   bool
	last  bool // disarm stops the timer: few reads are to come, if any
}

// cutEvery is the time between two cuts.
const cutEvery = 50 * time.Millisecond

func (w *writeCutter) arm(from time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.from, w.cut = from, false
	if w.due.IsZero() || from.Before(w.due) {
		w.scheduleLocked(from)
	}
}

func (w *writeCutter) scheduleLocked(at time.Time) {
	w.due = at
	if w.timer == nil {
		w.timer = time.AfterFunc(time.Until(at), w.fire)
		return
	}
	w.timer.Reset(time.Until(at))
}

func (w *writeCutter) fire() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.due = time.Time{}
	if w.from.IsZero() {
		return
	}
	if now := time.Now(); !now.Before(w.from) {
		w.cut = true
		_ = w.c.SetWriteDeadline(time.Unix(1, 0))
		w.from = now.Add(cutEvery)
	}
	w.scheduleLocked(w.from)
}

// disarm ends the cuts, none coming once it has returned, and reports whether
// there was one since arm.
func (w *writeCutter) disarm() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.from = time.Time{}
	if w.last {
		w.stopLocked()
	}
	return w.cut
}

// finish says the connection is done with, but for what another goroutine may
// still read of a body, which stays bounded: the timer, which would hold the
// connection in memory until it went off, stops now or as the read under way
// returns.
func (w *writeCutter) finish() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.last = true
	if w.from.IsZero() {
		w.stopLocked()
	}
}

func (w *writeCutter) stopLocked() {
	w.due = time.Time{}
	if w.timer != nil {
		w.timer.Stop()
	}
}

// readLateness is how far past its deadline a read of [Requests] may return
// before it is taken for one that waits in a write: the time a goroutine may
// take to be run, not one a read spends.
const readLateness = time.Second

// borrowedConn is the connection [Requests] reads, whose write side is its
// caller's. Its deadline is left alone while reads return on time. One that
// has not returned past its deadline waits in a write crypto/tls makes under
// it, or for the lock a write of the caller's holds: what is being written is
// then cut.
type borrowedConn struct {
	net.Conn
	readBy time.Time
	late   writeCutter
}

// borrow is c as Requests reads it: itself, where a read never writes.
func borrow(c net.Conn) net.Conn {
	if _, ok := c.(*net.TCPConn); ok {
		return c
	}
	return &borrowedConn{Conn: c, late: writeCutter{c: c}}
}

func (c *borrowedConn) SetReadDeadline(t time.Time) error {
	c.readBy = t
	return c.Conn.SetReadDeadline(t)
}

func (c *borrowedConn) Read(p []byte) (int, error) {
	c.late.arm(c.readBy.Add(readLateness))
	n, err := c.Conn.Read(p)
	if c.late.disarm() {
		// The read was cut short, or returned as it was about to be: the
		// caller's next write is not to find the deadline of the cut.
		_ = c.SetWriteDeadline(time.Time{})
	}
	return n, err
}

// closeTimeout is how long closeConn waits for a close_notify to leave, the
// time crypto/tls gives it once it can be written.
const closeTimeout = 5 * time.Second

// closeConn closes a connection another goroutine may be reading, in little
// more than closeTimeout whatever the peer does, unless c is a wrapper that
// does not pass SetWriteDeadline on. The Close of a
// [crypto/tls.Conn] first waits for the lock a write under a read holds, for
// as long as that write has, then writes its close_notify under a deadline
// of its own: past closeTimeout both are cut.
func closeConn(c net.Conn) {
	if pc, ok := c.(*prefixConn); ok {
		c = pc.Conn
	}
	late := writeCutter{c: c, last: true}
	late.arm(time.Now().Add(closeTimeout))
	_ = c.Close()
	late.disarm()
}
