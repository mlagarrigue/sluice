package postgres

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// A cancellation that is not confirmed breaks the connection, but the read
// that broke it first has its reason too: a message over the bound, met while
// the cancellation was out, stays reachable.
func TestAnUnconfirmedCancelKeepsTheReadsEarlierCause(t *testing.T) {
	for _, op := range []struct {
		name string
		run  func(context.Context, *Conn) error
	}{
		{"Tx.Pipeline", runPipeline}, {"Tx.Savepoints", runSavepoints},
	} {
		t.Run(op.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			c := NewConn(client, Config{MaxMessageBytes: 64 << 10})
			c.cancelKey = &CancelKey{PID: 1, Secret: "abcd"}
			c.cancelDial = func(context.Context) (io.ReadWriteCloser, error) {
				// The answer that breaks the read, then the cancellation
				// fails once the connection has been closed under the send.
				_, _ = server.Write([]byte{'S', 0x00, 0x10, 0x00, 0x00})
				_, _ = io.Copy(io.Discard, server)
				return nil, errors.New("no route")
			}
			ctx, stop := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer stop()
			err := op.run(ctx, c)
			if !errors.Is(err, ErrMessageTooLarge) || !errors.Is(err, ErrConnBroken) {
				t.Errorf("err = %v, want ErrMessageTooLarge kept beside the unconfirmed cancellation", err)
			}
		})
	}
}

// The watch's own close of the socket is how a statement whose cancellation
// went unconfirmed ends; it is not a cause to report beside it.
func TestAnUnconfirmedCancelDoesNotReportItsOwnCloseAsACause(t *testing.T) {
	for _, op := range []struct {
		name string
		run  func(context.Context, *Conn) error
	}{
		{"Tx.Pipeline", runPipeline},
		{"Tx.Savepoints", runSavepoints},
		{"Conn.Exec", func(ctx context.Context, c *Conn) error { return c.Exec(ctx, "SELECT pg_sleep(60)") }},
	} {
		t.Run(op.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			go func() { _, _ = io.Copy(io.Discard, server) }()
			c := NewConn(client, Config{})
			c.cancelKey = &CancelKey{PID: 1, Secret: "abcd"}
			c.cancelDial = func(context.Context) (io.ReadWriteCloser, error) { return nil, errors.New("no route") }
			ctx, stop := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer stop()
			err := op.run(ctx, c)
			if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrConnBroken) {
				t.Errorf("err = %v, want the deadline and a broken connection", err)
			}
			if errors.Is(err, io.ErrClosedPipe) {
				t.Errorf("err = %v carries the socket's own close as a cause", err)
			}
		})
	}
}

// heldLink is a transport whose write is released by the close, and whose
// read still delivers, after it, what it already held.
type heldLink struct {
	closed chan struct{}
	once   sync.Once
	held   []byte
}

func (l *heldLink) Write([]byte) (int, error) { <-l.closed; return 0, net.ErrClosed }

func (l *heldLink) Read(p []byte) (int, error) {
	<-l.closed
	synctest.Wait() // the write has failed first
	if len(l.held) == 0 {
		return 0, net.ErrClosed
	}
	n := copy(p, l.held)
	l.held = l.held[n:]
	return n, nil
}

func (l *heldLink) Close() error { l.once.Do(func() { close(l.closed) }); return nil }

// The watch closes the socket, the write fails on that close, and the read
// then finds a message over the bound it already held. The message is the
// read's own reason: the closes around it must not hide it.
func TestAnUnconfirmedCancelKeepsWhatTheReadFindsAfterTheClose(t *testing.T) {
	for _, op := range []struct {
		name string
		run  func(context.Context, *Conn) error
	}{
		{"Tx.Pipeline", runPipeline}, {"Tx.Savepoints", runSavepoints},
	} {
		t.Run(op.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				link := &heldLink{closed: make(chan struct{}), held: []byte{'S', 0x00, 0x10, 0x00, 0x00}}
				c := NewConn(link, Config{MaxMessageBytes: 64 << 10})
				c.cancelKey = &CancelKey{PID: 1, Secret: "abcd"}
				c.cancelDial = func(context.Context) (io.ReadWriteCloser, error) { return nil, errors.New("no route") }
				ctx, stop := context.WithTimeout(t.Context(), 300*time.Millisecond)
				defer stop()
				err := op.run(ctx, c)
				if !errors.Is(err, ErrMessageTooLarge) || !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("err = %v, want ErrMessageTooLarge beside the deadline", err)
				}
				if errors.Is(err, net.ErrClosed) {
					t.Errorf("err = %v carries the watch's own close as a cause", err)
				}
			})
		})
	}
}
