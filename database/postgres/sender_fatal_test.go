package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice"
)

// scriptedLink is a transport for the exchange of a pipelined write and its
// read. Read serves answer, then returns tail, or, when tail is nil, waits to
// be closed and returns net.ErrClosed as a closed socket does. Write fails
// with writeErr once the read has taken all of answer, which is the order the
// cases below need: the server spoke, then the write found out.
//
// With a writeErr that names a closed socket the Write waits to be closed
// instead, as a write blocked on a full buffer is released.
type scriptedLink struct {
	answer   *bytes.Reader
	tail     error
	writeErr error

	drained chan struct{}
	closed  chan struct{}
	once    sync.Once
	dOnce   sync.Once
}

func newScriptedLink(answer []byte, tail, writeErr error) *scriptedLink {
	return &scriptedLink{
		answer: bytes.NewReader(answer), tail: tail, writeErr: writeErr,
		drained: make(chan struct{}), closed: make(chan struct{}),
	}
}

func (l *scriptedLink) Read(p []byte) (int, error) {
	if l.answer.Len() > 0 {
		return l.answer.Read(p)
	}
	l.dOnce.Do(func() { close(l.drained) })
	if l.tail != nil {
		return 0, l.tail
	}
	<-l.closed
	return 0, net.ErrClosed
}

func (l *scriptedLink) Write(p []byte) (int, error) {
	if l.writeErr == nil {
		return len(p), nil
	}
	if errors.Is(l.writeErr, net.ErrClosed) {
		<-l.closed
		return 0, l.writeErr
	}
	<-l.drained
	return 0, l.writeErr
}

func (l *scriptedLink) Close() error { l.once.Do(func() { close(l.closed) }); return nil }

var errOwnWrite = errors.New("the write's own failure")

func runPipeline(ctx context.Context, c *Conn) error {
	return (&Tx{conn: c}).Pipeline(ctx, []Part{{SQL: "SELECT 1"}}, QueryConfig{}, func(int, sluice.Batch[Row]) bool { return true })
}

func runSavepoints(ctx context.Context, c *Conn) error {
	return (&Tx{conn: c}).Savepoints(ctx, "a", "b")
}

// A FATAL the server sent before it closed the connection is the reason the
// connection ended, whatever the read met after it and whatever the write
// did: the server's error stays reachable by errors.As.
func TestAServerFatalReadDuringASendIsNeverLost(t *testing.T) {
	fatal := beFatal("57P01", "terminating connection due to administrator command")
	oversized := []byte{'S', 0x00, 0x10, 0x00, 0x00}
	for _, op := range []struct {
		name string
		run  func(context.Context, *Conn) error
	}{{"Tx.Pipeline", runPipeline}, {"Tx.Savepoints", runSavepoints}} {
		for _, tc := range []struct {
			name     string
			answer   []byte
			tail     error
			writeErr error
			also     []error // reachable too
			not      []error // a consequence, not to be reported
		}{
			{name: "then a reset", answer: fatal, tail: syscall.ECONNRESET, writeErr: net.ErrClosed},
			{name: "then a closed socket", answer: fatal, tail: net.ErrClosed, writeErr: errOwnWrite},
			{name: "then the peer's EOF and a broken pipe", answer: fatal, tail: io.EOF, writeErr: syscall.EPIPE, not: []error{syscall.EPIPE}},
			{name: "then the peer's reset on both sides", answer: fatal, tail: syscall.ECONNRESET, writeErr: syscall.ECONNRESET, not: []error{syscall.ECONNRESET}},
			{name: "then a message over the bound", answer: append(append([]byte{}, fatal...), oversized...), writeErr: net.ErrClosed, also: []error{ErrMessageTooLarge}},
		} {
			t.Run(op.name+"/"+tc.name, func(t *testing.T) {
				c := NewConn(newScriptedLink(tc.answer, tc.tail, tc.writeErr), Config{MaxMessageBytes: 64 << 10})
				err := op.run(t.Context(), c)
				wantClosedBy(t, err, "57P01")
				if !errors.Is(c.Err(), ErrConnBroken) {
					t.Errorf("conn.Err() = %v, want a broken connection", c.Err())
				}
				for _, want := range tc.also {
					if !errors.Is(err, want) {
						t.Errorf("err = %v, want %v reachable too", err, want)
					}
				}
				for _, not := range tc.not {
					if errors.Is(err, not) {
						t.Errorf("err = %v carries %v, which only followed the server's close", err, not)
					}
				}
			})
		}
	}
}

// An ordinary ErrorResponse does not announce a close: a read that fails
// after one is reported as the read's own failure, as it always was, and
// nothing says the server closed the connection.
func TestAnErrorBeforeAClosedReadIsNotTakenForTheServersClose(t *testing.T) {
	for _, op := range []struct {
		name string
		run  func(context.Context, *Conn) error
	}{{"Tx.Pipeline", runPipeline}, {"Tx.Savepoints", runSavepoints}} {
		t.Run(op.name, func(t *testing.T) {
			c := NewConn(newScriptedLink(beErrorResponse("23505", "duplicate"), syscall.ECONNRESET, net.ErrClosed), Config{})
			err := op.run(t.Context(), c)
			if !errors.Is(err, ErrConnBroken) || !errors.Is(err, syscall.ECONNRESET) {
				t.Errorf("err = %v, want a broken connection carrying the read's reset", err)
			}
			if err != nil && contains(err, "closed by the server") {
				t.Errorf("err = %v: a plain ERROR is taken for the server announcing its close", err)
			}
		})
	}
}

// A write that fails on its own on a closed pipe, before the read has met
// anything, is reported: the sender's close is no consequence of a read that
// broke nothing.
func TestAWriteClosedOnItsOwnIsReportedWhenTheReadBrokeNothing(t *testing.T) {
	for _, op := range []struct {
		name, text string
		run        func(context.Context, *Conn) error
	}{
		{"Tx.Pipeline", "sending the pipeline", runPipeline},
		{"Tx.Savepoints", "establishing 2 savepoints", runSavepoints},
	} {
		t.Run(op.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { // drainGrace passes in no time
				err := op.run(t.Context(), NewConn(newScriptedLink(nil, nil, ownClose{}), Config{}))
				if !errors.Is(err, ErrConnBroken) || !contains(err, op.text) {
					t.Errorf("err = %v, want the write named (%q)", err, op.text)
				}
			})
		})
	}
}

// ownClose is a write error that names a closed pipe but comes at once, with
// nothing read: the write's own failure.
type ownClose struct{}

func (ownClose) Error() string { return "write on a pipe the peer closed" }
func (ownClose) Is(target error) bool {
	return target == io.ErrClosedPipe
}

func contains(err error, s string) bool {
	return bytes.Contains([]byte(err.Error()), []byte(s))
}

// Over a real socket whose peer says why it is closing and shuts with the
// write unread, the sender leaves the reader to drain what the kernel holds:
// the call returns with the server's FATAL, and neither side stays blocked.
func TestAPipelineWhoseWriteThePeerResetsReturns(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			// Speak, then close with the client's bytes unread: a reset.
			_, _ = s.Write(beFatal("57P01", "terminating connection due to administrator command"))
			time.Sleep(5 * time.Millisecond)
			_ = s.Close()
		}
	}()
	pad := bytes.Repeat([]byte("p"), 64<<10)
	parts := make([]Part, 100)
	for i := range parts {
		parts[i] = Part{SQL: "SELECT length($1::text)", Params: []Param{{Value: pad}}}
	}
	for range 10 {
		nc, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c := NewConn(nc, Config{})
		res := make(chan error, 1)
		go func() {
			res <- (&Tx{conn: c}).Pipeline(t.Context(), parts, QueryConfig{}, func(int, sluice.Batch[Row]) bool { return true })
		}()
		select {
		case err := <-res:
			wantClosedBy(t, err, "57P01")
		case <-time.After(30 * time.Second):
			_ = nc.Close()
			t.Fatal("the pipeline is still blocked 30 s after the peer reset the connection")
		}
		_ = nc.Close()
	}
}

// lateFatalLink answers nothing until the write has failed, then delivers a
// FATAL, unless the socket was closed first, in which case the read finds it
// closed, as a real one drops what the kernel held. It stands for a server
// whose reply sits in the buffer when the write finds the connection gone.
type lateFatalLink struct {
	writeErr error
	failed   chan struct{}
	closed   chan struct{}
	once     sync.Once
	sent     bool
}

func newLateFatalLink(writeErr error) *lateFatalLink {
	return &lateFatalLink{writeErr: writeErr, failed: make(chan struct{}), closed: make(chan struct{})}
}

func (l *lateFatalLink) Write([]byte) (int, error) {
	defer close(l.failed)
	return 0, l.writeErr
}

func (l *lateFatalLink) Read(p []byte) (int, error) {
	<-l.failed
	// Everything the write's side was going to do has been done once the
	// other goroutines of the bubble are blocked.
	synctest.Wait()
	select {
	case <-l.closed:
		return 0, net.ErrClosed
	default:
	}
	if l.sent {
		return 0, io.EOF
	}
	l.sent = true
	return copy(p, beFatal("57P01", "terminating connection due to administrator command")), nil
}

func (l *lateFatalLink) Close() error { l.once.Do(func() { close(l.closed) }); return nil }

// The server's FATAL is in the buffer when the write fails: the sender must
// not close the socket under a reader that has not read it yet.
func TestAWriteFailureLeavesTheReaderTimeToReadTheServersFatal(t *testing.T) {
	for _, op := range []struct {
		name string
		run  func(context.Context, *Conn) error
	}{{"Tx.Pipeline", runPipeline}, {"Tx.Savepoints", runSavepoints}} {
		for _, werr := range []error{syscall.EPIPE, errOwnWrite} {
			t.Run(op.name+"/"+werr.Error(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c := NewConn(newLateFatalLink(werr), Config{})
					wantClosedBy(t, op.run(t.Context(), c), "57P01")
				})
			})
		}
	}
}

// mutePeer takes the write's failure and then says nothing: a peer that shut
// its receiving side and stays connected. Read ends only when the socket is
// closed.
type mutePeer struct {
	closed chan struct{}
	once   sync.Once
}

func (m *mutePeer) Write([]byte) (int, error) { return 0, syscall.EPIPE }
func (m *mutePeer) Read([]byte) (int, error)  { <-m.closed; return 0, net.ErrClosed }
func (m *mutePeer) Close() error              { m.once.Do(func() { close(m.closed) }); return nil }

// A peer that refuses the write and never speaks must not hold the call: the
// read is ended by the sender's deferred close, and the call returns a broken
// connection. The delay is in fake time.
func TestAMutePeerThatRefusesTheWriteDoesNotHoldTheCall(t *testing.T) {
	for _, op := range []struct {
		name string
		run  func(context.Context, *Conn) error
	}{{"Tx.Pipeline", runPipeline}, {"Tx.Savepoints", runSavepoints}} {
		t.Run(op.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := NewConn(&mutePeer{closed: make(chan struct{})}, Config{})
				start := time.Now()
				err := op.run(t.Context(), c)
				if !errors.Is(err, ErrConnBroken) || !errors.Is(err, syscall.EPIPE) {
					t.Errorf("err = %v, want a broken connection carrying the write's error", err)
				}
				if waited := time.Since(start); waited != drainGrace {
					t.Errorf("returned after %v, want the %v the reader was left", waited, drainGrace)
				}
			})
		})
	}
}

// The deferred close is disarmed before the call returns: it does not fire
// later on a connection that went on to be used.
func TestTheDeferredCloseDoesNotOutliveTheCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newScriptedLink(append(beSimple('1'), beReadyForQuery()...), nil, nil)
		c := NewConn(l, Config{})
		s := &sender{c: c, done: make(chan error, 1), fired: make(chan struct{})}
		s.timer = time.AfterFunc(drainGrace, func() { _ = c.rw.Close(); close(s.fired) })
		s.done <- errOwnWrite
		_ = c.joinSender(s)
		time.Sleep(2 * drainGrace)
		select {
		case <-l.closed:
			t.Error("the deferred close fired after the join returned")
		default:
		}
	})
}

// A peer that shut its receiving side gives the write an error and the read
// nothing: no end of stream ever reaches the reader, so only the sender's
// deferred close releases it. Over a real unix socket, the call returns.
func TestAPeerThatShutItsReadSideDoesNotHoldTheCall(t *testing.T) {
	// Enough to fill the socket's buffers, so that the write runs into the
	// closed side.
	big := string(bytes.Repeat([]byte("n"), 1<<20))
	names := make([]string, 100_000)
	for i := range names {
		names[i] = fmt.Sprintf("sp%d", i)
	}
	for _, op := range []struct {
		name string
		run  func(context.Context, *Conn) error
	}{
		{"Tx.Pipeline", func(ctx context.Context, c *Conn) error {
			return (&Tx{conn: c}).Pipeline(ctx, []Part{{SQL: "SELECT " + big}}, QueryConfig{}, func(int, sluice.Batch[Row]) bool { return true })
		}},
		{"Tx.Savepoints", func(ctx context.Context, c *Conn) error { return (&Tx{conn: c}).Savepoints(ctx, names...) }},
	} {
		t.Run(op.name, func(t *testing.T) {
			ln, err := net.Listen("unix", "@"+fmt.Sprintf("sluice-shut-%d-%s", os.Getpid(), op.name))
			if err != nil {
				t.Skipf("no unix sockets: %v", err)
			}
			defer ln.Close()
			peer := make(chan net.Conn, 1)
			go func() {
				s, err := ln.Accept()
				if err != nil {
					return
				}
				_ = s.(*net.UnixConn).CloseRead()
				peer <- s
			}()
			nc, err := net.Dial("unix", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer nc.Close()
			// Awaited before the call: a peer that shuts its read side after the
			// buffers are full leaves the write waiting for room that a one-way
			// close does not wake, and the call would then be held by nothing
			// this test is about.
			sp := <-peer
			defer sp.Close()
			c := NewConn(nc, Config{})
			res := make(chan error, 1)
			go func() { res <- op.run(t.Context(), c) }()
			select {
			case err := <-res:
				if !errors.Is(err, ErrConnBroken) {
					t.Errorf("err = %v, want a broken connection", err)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("the call is still blocked 30 s after the peer shut its read side")
			}
		})
	}
}
