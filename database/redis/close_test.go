package redis

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// heldBy waits until a call holds c's lock: TryLock fails.
func heldBy(t *testing.T, c *Conn) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if !c.mu.TryLock() {
			return
		}
		c.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("the call never took the connection")
		}
	}
}

// Close is how a connection is stopped, and a call whose context has
// neither deadline nor cancellation, on a server that says nothing, cannot
// stop it: Close closes the socket before it takes the lock the call holds,
// and the call's read fails. Close waited for that lock, so for the server.
func TestCloseEndsACallWithoutADeadline(t *testing.T) {
	c, err := Connect(t.Context(), fakeServer(t, kv), Config{})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := c.Do(context.Background(), "HANG")
		done <- err
	}()
	heldBy(t, c)
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		_ = c.nc.Close() // release the call so the test ends
		t.Fatal("Close waited for a call without a deadline")
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrConnBroken) {
			t.Errorf("the call ended with %v, want ErrConnBroken", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the call outlived Close")
	}
	if _, err := c.Do(t.Context(), "PING"); !errors.Is(err, ErrConnBroken) {
		t.Errorf("a call after Close: %v, want ErrConnBroken", err)
	}
}

// closeCounter is a transport whose Close fails once it has been closed, as
// a TCP or a TLS connection's does.
type closeCounter struct {
	net.Conn
	closes int
}

func (c *closeCounter) Close() error {
	c.closes++
	if c.closes > 1 {
		return net.ErrClosed
	}
	return c.Conn.Close()
}

// A deferred Close after an explicit one, or after the package closed the
// connection itself on a failed call, has nothing left to close: it returns
// nil, as a postgres.Conn's does, and not the transport's "already closed".
func TestCloseOfAClosedConnectionReturnsNil(t *testing.T) {
	for _, tc := range []struct {
		name   string
		closed func(*Conn) error
	}{
		{"by an earlier Close", (*Conn).Close},
		{"by a failed call", func(c *Conn) error {
			_ = c.fail(t.Context(), errors.New("a reply that could not be read"))
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Connect(t.Context(), fakeServer(t, kv), Config{})
			if err != nil {
				t.Fatal(err)
			}
			nc := &closeCounter{Conn: c.nc}
			c.nc = nc
			if err := tc.closed(c); err != nil {
				t.Fatal(err)
			}
			if err := c.Close(); err != nil {
				t.Errorf("Close = %v, want nil", err)
			}
			if nc.closes != 1 {
				t.Errorf("the transport was closed %d times, want once", nc.closes)
			}
		})
	}
}
