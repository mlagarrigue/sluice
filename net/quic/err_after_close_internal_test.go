package quic

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// deadlineAfterCloseSink is a socket the caller closes right after the
// connection: once the connection is closed, arming a future read deadline
// fails, as it does on a closed socket. An expired deadline still wakes the
// read loop, which is how Close reaches it.
type deadlineAfterCloseSink struct {
	fuzzSink
	wake   chan struct{}
	closed <-chan struct{}
}

func (s *deadlineAfterCloseSink) ReadFrom([]byte) (int, net.Addr, error) {
	<-s.wake
	return 0, nil, os.ErrDeadlineExceeded
}

func (s *deadlineAfterCloseSink) SetReadDeadline(t time.Time) error {
	if !t.After(time.Now()) {
		select {
		case s.wake <- struct{}{}:
		default:
		}
		return nil
	}
	select {
	case <-s.closed:
		return &net.OpError{Op: "set", Net: "udp", Err: net.ErrClosed}
	default:
		return nil
	}
}

// Err is nil after this end closed the connection, and the caller then
// its socket. The read loop, woken by Close, armed its next deadline before
// looking at the close: on a socket the caller had closed meanwhile, the
// error went to fail and Err reported it, after a close that was this
// end's own. The error the loop meets matches net.ErrClosed, as a closed
// UDP socket's does, so the branch that names a socket closed under the
// connection is the one held to the rule.
func TestErrStaysNilWhenTheSocketClosesAfterClose(t *testing.T) {
	closes := []struct {
		name  string
		close func(t *testing.T) *Conn
	}{
		{"a socket failing once closed", func(t *testing.T) *Conn {
			t.Helper()
			sink := &deadlineAfterCloseSink{fuzzSink: fuzzSink{addr: "close:self"}, wake: make(chan struct{}, 1)}
			c := newConn(sink, fakeFuzzAddr("close:peer"), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
			sink.closed = c.closed
			go c.readLoop()
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			return c
		}},
		{"a real socket", func(t *testing.T) *Conn {
			t.Helper()
			clientPC := loopbackSocket(t)
			client, _ := plainPairOver(t, clientPC)
			if err := client.Close(); err != nil {
				t.Fatal(err)
			}
			if err := clientPC.Close(); err != nil {
				t.Fatal(err)
			}
			return client
		}},
	}
	for _, cl := range closes {
		t.Run(cl.name, func(t *testing.T) {
			c := cl.close(t)
			limit := time.Now().Add(300 * time.Millisecond)
			for time.Now().Before(limit) {
				if err := c.Err(); err != nil {
					t.Fatalf("Err after a local Close = %v, want nil", err)
				}
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
}

// What a call on a closed connection returns is told apart without reading
// its text: [ErrQUIC] as every misuse is, and [net.ErrClosed] as a closed
// socket's own error is.
func TestAClosedConnectionsErrorIsErrQUICAndErrClosed(t *testing.T) {
	client, _ := memPair(t)
	s, err := client.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	for name, call := range map[string]func() error{
		"Stream.Write":      func() error { _, err := s.Write([]byte("x")); return err },
		"Stream.Read":       func() error { _, err := s.Read(make([]byte, 1)); return err },
		"Conn.AcceptStream": func() error { _, err := client.AcceptStream(context.Background()); return err },
		"Conn.Ping":         func() error { return client.Ping(context.Background()) },
		"Conn.Rebind":       func() error { return client.Rebind(&recordingPC{}) },
	} {
		err := call()
		if !errors.Is(err, ErrQUIC) || !errors.Is(err, net.ErrClosed) {
			t.Errorf("%s = %v: ErrQUIC %v, net.ErrClosed %v, want both", name, err, errors.Is(err, ErrQUIC), errors.Is(err, net.ErrClosed))
		}
		if err != nil && err.Error() != "quic: the connection is closed" {
			t.Errorf("%s = %q, want the text unchanged", name, err)
		}
	}
}

// Err is nil after this end closed the connection, whatever the closing
// state reads next. The peer's CONNECTION_CLOSE, sent before it read this
// end's, arrives after Close: the socket-owning read loop processes a
// datagram it had read before Close landed, and the listener-fed one may
// pick its incoming queue over the close. Recorded, it turned Err into a
// *ConnectionError on a connection the caller had closed. Every other end
// that records a cause is held to the same rule; each is first shown to
// record one on an open connection, so a nil there is the close's doing.
func TestErrStaysNilWhateverEndsAConnectionThisEndClosed(t *testing.T) {
	ends := []struct {
		name string
		end  func(c *Conn, peer *packetSealer, dcid []byte)
	}{
		{"the peer's CONNECTION_CLOSE", func(c *Conn, peer *packetSealer, dcid []byte) {
			_ = c.receive(shortPacket(t, peer, 0, dcid, 0, closeFrameBytes()), c.peer)
		}},
		{"a stateless reset", func(c *Conn, _ *packetSealer, _ []byte) { _ = c.handleStatelessReset() }},
		{"the idle timeout", func(c *Conn, _ *packetSealer, _ []byte) { c.idleExpired() }},
		{"a protocol violation", func(c *Conn, _ *packetSealer, _ []byte) {
			c.abort(&transportError{code: transportProtocolViolation, err: ErrQUIC})
		}},
		{"a failed migration", func(c *Conn, _ *packetSealer, _ []byte) {
			c.mu.Lock()
			c.endSilentlyLocked(ErrQUIC)
			c.mu.Unlock()
		}},
		{"spent keys", func(c *Conn, _ *packetSealer, _ []byte) {
			c.mu.Lock()
			_ = c.atConfidentialityLimitLocked()
			c.mu.Unlock()
		}},
	}
	for i, e := range ends {
		t.Run(e.name, func(t *testing.T) {
			open, peer, _, dcid := drainingConn(t, fmt.Sprintf("errnil-open-%d", i))
			e.end(open, peer, dcid)
			if open.Err() == nil {
				t.Fatal("witness: Err() = nil after this end on an open connection, want its cause")
			}
			c, peer, _, dcid := drainingConn(t, fmt.Sprintf("errnil-closed-%d", i))
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			e.end(c, peer, dcid)
			if err := c.Err(); err != nil {
				t.Errorf("Err() = %v after this end closed the connection, want nil", err)
			}
		})
	}
}

// failingSocketSink is a socket that fails under an open connection, as
// the read loop meets it: its reads fail with net.ErrClosed, as a
// closed socket's do, and when deadlineErr is set the deadline armed
// before each read fails first, with deadlineErr.
type failingSocketSink struct {
	fuzzSink
	deadlineErr error
}

func (s *failingSocketSink) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: net.ErrClosed}
}

func (s *failingSocketSink) SetReadDeadline(time.Time) error { return s.deadlineErr }

// failingSocketConn is a connection over sink, its read loop running.
func failingSocketConn(sink *failingSocketSink) *Conn {
	sink.addr = "failing:self"
	c := newConn(sink, fakeFuzzAddr("failing:peer"), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	go c.readLoop()
	return c
}

// waitEnded waits for c to end, which its failed socket brings about.
func waitEnded(t *testing.T, c *Conn) {
	t.Helper()
	select {
	case <-c.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the connection never ended on its failed socket")
	}
}

// A socket the caller closes under an open connection ends it with an
// error that says so, whichever call of the read loop meets the close
// first: it is not a Close of the connection, and Err is nil only after
// one. The read reported nothing — it closed the connection as if the
// caller had — while the deadline armed before it recorded the socket's
// error: one cause, two answers to the same caller.
func TestASocketClosedUnderAnOpenConnectionIsItsErr(t *testing.T) {
	ends := []struct {
		name  string
		close func(t *testing.T) *Conn
	}{
		{"a real socket", func(t *testing.T) *Conn {
			t.Helper()
			clientPC := loopbackSocket(t)
			client, _ := plainPairOver(t, clientPC)
			if err := clientPC.Close(); err != nil {
				t.Fatal(err)
			}
			return client
		}},
		{"at the read", func(t *testing.T) *Conn {
			t.Helper()
			return failingSocketConn(&failingSocketSink{})
		}},
		{"at the read deadline", func(t *testing.T) *Conn {
			t.Helper()
			return failingSocketConn(&failingSocketSink{deadlineErr: &net.OpError{Op: "set", Net: "udp", Err: net.ErrClosed}})
		}},
	}
	for _, e := range ends {
		t.Run(e.name, func(t *testing.T) {
			c := e.close(t)
			waitEnded(t, c)
			err := c.Err()
			if !errors.Is(err, net.ErrClosed) || errors.Is(err, ErrQUIC) || !strings.Contains(err.Error(), "the socket was closed under the connection") {
				t.Fatalf("Err = %v, want the socket's net.ErrClosed, no ErrQUIC, and a text naming the socket closed under the connection", err)
			}
		})
	}
}

// A deadline the socket refuses for another reason than its close ends
// the open connection with that error as it is: Err matches it, and says
// nothing of a socket closed under the connection, which it was not.
func TestASocketsOtherDeadlineErrorIsItsErrAsItIs(t *testing.T) {
	gone := errors.New("device gone")
	c := failingSocketConn(&failingSocketSink{deadlineErr: gone})
	waitEnded(t, c)
	err := c.Err()
	if !errors.Is(err, gone) || strings.Contains(err.Error(), "closed under") {
		t.Fatalf("Err = %v, want %q as it is, with no word of a socket closed under the connection", err, gone)
	}
}
