package quic

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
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
		return errors.New("use of closed network connection")
	default:
		return nil
	}
}

// Err is nil after this end closed the connection. The read loop, woken by
// Close, armed its next deadline before looking at the close: on a socket
// the caller had closed meanwhile, the error went to fail and Err reported
// it, after a close that was this end's own.
func TestErrStaysNilWhenTheSocketClosesAfterClose(t *testing.T) {
	sink := &deadlineAfterCloseSink{fuzzSink: fuzzSink{addr: "close:self"}, wake: make(chan struct{}, 1)}
	c := newConn(sink, fakeFuzzAddr("close:peer"), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	sink.closed = c.closed
	go c.readLoop()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	limit := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(limit) {
		if err := c.Err(); err != nil {
			t.Fatalf("Err after a local Close = %v, want nil", err)
		}
		time.Sleep(5 * time.Millisecond)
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
