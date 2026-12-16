package nats

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// endsWithin runs call apart from the test, which fails when call has not
// returned after five seconds, a guard and not a measure; the connection's
// lock, which the test holds, is then released so that the test ends.
func endsWithin(t *testing.T, c *Conn, call func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- call() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		c.mu.Unlock()
		<-done
		t.Fatal("the call's context ended 5s ago and it still waits for the connection another call holds")
		return nil
	}
}

// The methods of a Conn run one at a time, and the wait for that turn ends
// with the caller's context like the rest of the call. It was a plain mutex,
// which no context ends. The call that gives up has written nothing, and the
// connection serves the next one.
func TestACallWaitingForItsTurnEndsWithItsContext(t *testing.T) {
	for name, call := range map[string]func(context.Context, *Conn) error{
		"Request": func(ctx context.Context, c *Conn) error {
			_, err := c.Request(ctx, "waiting.get", nil)
			return err
		},
		"Publish": func(ctx context.Context, c *Conn) error {
			return c.Publish(ctx, batchOf("waiting.a"))
		},
		"PublishAcked": func(ctx context.Context, c *Conn) error {
			_, err := c.PublishAcked(ctx, batchOf("waiting.a"))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := &permissionServer{}
			outer, c := connectTo(t, srv.dial(t))
			if !c.mu.TryLock() { // as another call would hold it
				t.Fatal("the connection is taken")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			err := endsWithin(t, c, func() error { return call(ctx, c) })
			if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrConnBroken) {
				t.Errorf("the waiting call returned %v, want its context's error alone", err)
			}
			c.mu.Unlock()
			if acks, err := c.PublishAcked(outer, batchOf("orders.a")); err != nil || acks[0].Sequence != 1 {
				t.Errorf("the next call: %+v, %v; want the first message stored", acks, err)
			}
			if pubs := strings.Join(srv.sent("PUB"), "|"); strings.Contains(pubs, "waiting") {
				t.Errorf("the call that gave up had written: %s", pubs)
			}
		})
	}
}

// A consumer's stream waits for its turn under its context too. Once that has
// ended it gives its last write, the acknowledgements owed, Expires more: the
// connection free by then, they leave and the stream ends without an error;
// still held, the stream ends all the same, says they were not sent, and
// keeps them for the Consumer's next stream.
func TestAStreamWaitingForItsTurnEndsWithItsContext(t *testing.T) {
	for _, released := range []bool{true, false} {
		t.Run(map[bool]string{true: "released in time", false: "held"}[released], func(t *testing.T) {
			_, c := connectTo(t, pullServer(t, func(w net.Conn, _ int, sid, inbox string) { sendMsgs(w, sid, inbox, 1) }))
			expires := 50 * time.Millisecond
			if released {
				expires = 5 * time.Second
			}
			k, err := c.Consume(ConsumerConfig{Stream: "S", Consumer: "C", BatchMessages: 1, Expires: expires})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			err = endsWithin(t, c, func() error {
				src := k.Messages(ctx)
				for b := range src.Stream() {
					if !c.mu.TryLock() { // another call takes the connection between two pulls
						t.Error("the stream holds the connection while its caller has the batch")
					}
					for range b.Items {
						k.Ack("$JS.ACK.S.C.1")
					}
					if released {
						context.AfterFunc(ctx, c.mu.Unlock)
					}
					cancel() // not a deadline, which a slow machine meets before the lock is taken
				}
				return src.Err()
			})
			owed := len(k.acks)
			if released {
				if err != nil || owed != 0 {
					t.Errorf("Err() = %v with %d acknowledgements owed, want nil and none", err, owed)
				}
				return
			}
			if err == nil || errors.Is(err, ErrConnBroken) || owed != 1 {
				t.Errorf("Err() = %v with %d acknowledgements owed, want an error on a live connection and the one kept", err, owed)
			}
			c.mu.Unlock()
			if err := c.Publish(t.Context(), batchOf("orders.a")); err != nil {
				t.Errorf("the next call: %v, want a connection still usable", err)
			}
		})
	}
}

// Acknowledgements owed from an earlier stream leave at the end of the next
// one, even when its context ended before it got the connection to subscribe:
// the stream ended there without sending them, nor saying so.
func TestAcknowledgementsOwedLeaveWithAStreamThatNeverSubscribed(t *testing.T) {
	srv := &permissionServer{}
	outer, c := connectTo(t, srv.dial(t))
	k, err := c.Consume(ConsumerConfig{Stream: "S", Consumer: "C", Expires: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	k.Ack("$JS.ACK.S.C.1")
	if !c.mu.TryLock() { // as another call would hold it
		t.Fatal("the connection is taken")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	time.AfterFunc(50*time.Millisecond, c.mu.Unlock)
	src := k.Messages(ctx)
	for range src.Stream() {
		t.Error("a batch under an ended context")
	}
	if err := src.Err(); err != nil || len(k.acks) != 0 {
		t.Errorf("Err() = %v with %d acknowledgements owed, want nil and none", err, len(k.acks))
	}
	// A round trip, so that the server has read what came before it.
	if _, err := c.PublishAcked(outer, batchOf("orders.a")); err != nil {
		t.Fatalf("the next call: %v", err)
	}
	if pubs := srv.sent("PUB"); !strings.HasPrefix(pubs[0], "PUB $JS.ACK.S.C.1 ") {
		t.Errorf("the server received %q, want the acknowledgement first", pubs)
	}
}

// writesConn keeps what the client writes, one string a Write.
type writesConn struct {
	net.Conn
	writes []string
}

func (c *writesConn) Write(p []byte) (int, error) {
	c.writes = append(c.writes, string(p))
	return c.Conn.Write(p)
}

// A stream that owes nothing and ends while another call holds the
// connection ends without an error, and its subscription with the next call:
// the stream reported acknowledgements it did not owe, and the subscription
// stayed on the server as long as the connection.
func TestAStreamEndedWithoutItsTurnIsUnsubscribedByTheNextCall(t *testing.T) {
	dial := pullServer(t, func(w net.Conn, _ int, sid, inbox string) { sendMsgs(w, sid, inbox, 1) })
	nc := &writesConn{}
	_, c := connectTo(t, func(ctx context.Context) (net.Conn, error) {
		var err error
		nc.Conn, err = dial(ctx)
		return nc, err
	})
	k, err := c.Consume(ConsumerConfig{Stream: "S", Consumer: "C", BatchMessages: 1, Expires: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err = endsWithin(t, c, func() error {
		src := k.Messages(ctx)
		for range src.Stream() {
			if !c.mu.TryLock() {
				t.Error("the stream holds the connection while its caller has the batch")
			}
			cancel()
		}
		return src.Err()
	})
	if err != nil {
		t.Errorf("Err() = %v for a stream that owes no acknowledgement, want nil", err)
	}
	c.mu.Unlock()
	for _, want := range []string{"UNSUB 1\r\nPUB orders.a 1\r\nx\r\n", "PUB orders.a 1\r\nx\r\n"} {
		if err := c.Publish(t.Context(), batchOf("orders.a")); err != nil {
			t.Fatalf("the next call: %v", err)
		}
		if got := nc.writes[len(nc.writes)-1]; got != want {
			t.Errorf("the next call wrote %q, want %q", got, want)
		}
	}
}

// A broken connection is not the ordinary end of a stream, wherever the
// stream finds it: as it subscribes or between two pulls.
func TestAStreamReportsABrokenConnection(t *testing.T) {
	for _, when := range []string{"before the stream", "between two pulls"} {
		t.Run(when, func(t *testing.T) {
			ctx, c := connectTo(t, pullServer(t, func(w net.Conn, _ int, sid, inbox string) { sendMsgs(w, sid, inbox, 1) }))
			k, err := c.Consume(ConsumerConfig{Stream: "S", Consumer: "C", BatchMessages: 1})
			if err != nil {
				t.Fatal(err)
			}
			if when == "before the stream" {
				_ = c.Close()
			}
			src := k.Messages(ctx)
			for range src.Stream() {
				_ = c.Close()
			}
			if err := src.Err(); !errors.Is(err, ErrConnBroken) {
				t.Errorf("Err() = %v, want ErrConnBroken", err)
			}
		})
	}
}
