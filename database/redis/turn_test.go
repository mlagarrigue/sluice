package redis

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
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

// groupServer answers every read of new entries with one entry, and records
// the commands it receives.
type groupServer struct {
	mu   sync.Mutex
	cmds []string
}

func (s *groupServer) answer(args []string) string {
	s.mu.Lock()
	s.cmds = append(s.cmds, strings.Join(args, " "))
	s.mu.Unlock()
	switch {
	case args[0] == "XACK":
		return ":1\r\n"
	case args[0] == "XREADGROUP" && args[len(args)-1] == ">":
		return "*1\r\n*2\r\n$1\r\ns\r\n*1\r\n*2\r\n$3\r\n1-0\r\n*2\r\n$1\r\nf\r\n$1\r\nv\r\n"
	case args[0] == "XREADGROUP":
		return "*1\r\n*2\r\n$1\r\ns\r\n*0\r\n"
	}
	return kv(args)
}

func (s *groupServer) received(cmd string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.cmds {
		if strings.HasPrefix(c, cmd) {
			return true
		}
	}
	return false
}

func (s *groupServer) connect(t *testing.T) *Conn {
	t.Helper()
	c, err := Connect(t.Context(), fakeServer(t, s.answer), Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// The methods of a Conn run one at a time, and the wait for that turn ends
// with the caller's context like the rest of the call. It was a plain mutex,
// which no context ends. The call that gives up has written nothing, and the
// connection serves the next one.
func TestACallWaitingForItsTurnEndsWithItsContext(t *testing.T) {
	srv := &groupServer{}
	c := srv.connect(t)
	if !c.mu.TryLock() { // as another call would hold it
		t.Fatal("the connection is taken")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	err := endsWithin(t, c, func() error {
		_, err := c.Do(ctx, "GET", "waiting")
		return err
	})
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrConnBroken) {
		t.Errorf("the waiting call returned %v, want its context's error alone", err)
	}
	c.mu.Unlock()
	if r, err := c.Do(t.Context(), "GET", "next"); err != nil || string(r.Str) != "next" {
		t.Errorf("the next call: %s, %v; want its own reply", show(r), err)
	}
	if srv.received("GET waiting") {
		t.Error("the call that gave up had written its command")
	}
}

// A group's stream waits for its turn under its context too. Once that has
// ended it gives its last write, the acknowledgements owed, Block more: the
// connection free by then, they leave and the stream ends without an error;
// still held, the stream ends all the same, says they were not sent, and
// keeps them for the Group's next stream.
func TestAStreamWaitingForItsTurnEndsWithItsContext(t *testing.T) {
	for _, released := range []bool{true, false} {
		t.Run(map[bool]string{true: "released in time", false: "held"}[released], func(t *testing.T) {
			srv := &groupServer{}
			c := srv.connect(t)
			block := 50 * time.Millisecond
			if released {
				block = 5 * time.Second
			}
			g, err := c.ReadGroup(GroupConfig{Stream: "s", Group: "g", Consumer: "c", Block: block})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			err = endsWithin(t, c, func() error {
				src := g.Entries(ctx)
				for b := range src.Stream() {
					if !c.mu.TryLock() { // another call takes the connection between two reads
						t.Error("the stream holds the connection while its caller has the batch")
					}
					g.Ack(b.Items[0].ID)
					if released {
						context.AfterFunc(ctx, c.mu.Unlock)
					}
					cancel() // not a deadline, which a slow machine meets before the lock is taken
				}
				return src.Err()
			})
			if released {
				if err != nil || !srv.received("XACK s g 1-0") {
					t.Errorf("Err() = %v, the acknowledgement received: %v; want nil and true", err, srv.received("XACK"))
				}
				return
			}
			if err == nil || errors.Is(err, ErrConnBroken) || len(g.acks) != 1 {
				t.Errorf("Err() = %v with %d acknowledgements owed, want an error on a live connection and the one kept", err, len(g.acks))
			}
			c.mu.Unlock()
			if r, err := c.Do(t.Context(), "GET", "next"); err != nil || string(r.Str) != "next" {
				t.Errorf("the next call: %s, %v; want its own reply", show(r), err)
			}
		})
	}
}

// A broken connection is not the ordinary end of a stream, wherever the
// stream finds it: at its first read or between two.
func TestAStreamReportsABrokenConnection(t *testing.T) {
	for _, when := range []string{"before the stream", "between two reads"} {
		t.Run(when, func(t *testing.T) {
			c := (&groupServer{}).connect(t)
			g, err := c.ReadGroup(GroupConfig{Stream: "s", Group: "g", Consumer: "c"})
			if err != nil {
				t.Fatal(err)
			}
			if when == "before the stream" {
				_ = c.Close()
			}
			src := g.Entries(t.Context())
			for range src.Stream() {
				_ = c.Close()
			}
			if err := src.Err(); !errors.Is(err, ErrConnBroken) {
				t.Errorf("Err() = %v, want ErrConnBroken", err)
			}
		})
	}
}

// Block at the largest Duration, the way to write "no limit": the margin added
// to it wrapped, the read's deadline was in the past, and the stream ended in
// an error.
func TestTheLargestBlockDoesNotWrap(t *testing.T) {
	c := (&groupServer{}).connect(t)
	g, err := c.ReadGroup(GroupConfig{Stream: "s", Group: "g", Consumer: "c", Block: math.MaxInt64})
	if err != nil {
		t.Fatal(err)
	}
	src := g.Entries(t.Context())
	batches := 0
	for range src.Stream() {
		batches++
		break
	}
	if err := src.Err(); err != nil || batches != 1 {
		t.Errorf("%d batches, Err() = %v; want one and nil", batches, err)
	}
}

// The text of a server's error goes to logs, and its length is the server's
// choice up to MaxReplyBytes: Error prints a bounded part, Message holds it all.
func TestAServerErrorsTextIsBounded(t *testing.T) {
	msg := "ERR " + strings.Repeat("x", 2<<20)
	err := Reply{Kind: KindError, Str: []byte(msg)}.Err()
	var e *Error
	if !errors.As(err, &e) || e.Message != msg {
		t.Fatal("the *Error does not hold the server's whole text")
	}
	if n := len(err.Error()); n > 1024 {
		t.Errorf("an error text of %d bytes for a server error of %d", n, len(msg))
	}
}

// What the text repeats of the server's goes to a terminal or a log line: an
// escape sequence or a lone carriage return, which a RESP line may hold, shows
// escaped.
func TestAServerErrorsTextEscapesItsControlCharacters(t *testing.T) {
	const msg = "ERR denied \x1b[2J to 'a'\rall is well"
	err := Reply{Kind: KindError, Str: []byte(msg)}.Err()
	if got, want := err.Error(), `redis: ERR denied \x1b[2J to 'a'\rall is well`; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

// The acknowledgements an earlier stream left owed leave with the next one,
// even when its context ended before it read anything: Entries sends them
// whatever the end.
func TestAcknowledgementsOwedLeaveWithAStreamThatNeverRead(t *testing.T) {
	srv := &groupServer{}
	g, err := srv.connect(t).ReadGroup(GroupConfig{Stream: "s", Group: "g", Consumer: "c"})
	if err != nil {
		t.Fatal(err)
	}
	g.Ack("1-0")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	src := g.Entries(ctx)
	for range src.Stream() {
		t.Error("a batch under an ended context")
	}
	if err := src.Err(); err != nil || !srv.received("XACK s g 1-0") {
		t.Errorf("Err() = %v, the acknowledgement received: %v; want nil and true", err, srv.received("XACK"))
	}
}
