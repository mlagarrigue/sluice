package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// refusingStreamConn is a client connection whose socket refuses every send
// (refusingPC, ENETUNREACH), with 1-RTT keys installed and stream 0 open.
func refusingStreamConn(t *testing.T) (*Conn, *Stream) {
	t.Helper()
	c := newConn(&refusingPC{fuzzSink{addr: "refused:self"}}, fakeFuzzAddr("refused:peer"),
		[]byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	installAppSealer(t, c)
	c.mu.Lock()
	c.peerMaxStreamsBidi = 1
	c.mu.Unlock()
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	return c, s
}

// A packet sealed and recorded whose datagram the socket refuses — a lost
// route, a firewall — is lost as far as recovery goes, and its frames go
// again (errSentUnwritten); Stats.WriteFailures counts it, and "no write
// error ends the connection or reaches a caller". Reset changed the
// stream's state, recorded its RESET_STREAM, and still returned the
// refusal.
func TestAResetWhoseDatagramIsRefusedSucceeds(t *testing.T) {
	c, s := refusingStreamConn(t)
	before := c.Stats().WriteFailures
	err := s.Reset(0x10c)
	if c.Stats().WriteFailures == before {
		t.Fatal("the RESET_STREAM never reached the socket: the test proves nothing")
	}
	if err != nil {
		t.Fatalf("Reset = %v (errSentUnwritten: %v) for a packet recorded for recovery", err, errors.Is(err, errSentUnwritten))
	}
}

// StopSending, the same.
func TestAStopSendingWhoseDatagramIsRefusedSucceeds(t *testing.T) {
	c, s := refusingStreamConn(t)
	before := c.Stats().WriteFailures
	err := s.StopSending(0x10c)
	if c.Stats().WriteFailures == before {
		t.Fatal("the STOP_SENDING never reached the socket: the test proves nothing")
	}
	if err != nil {
		t.Fatalf("StopSending = %v (errSentUnwritten: %v)", err, errors.Is(err, errSentUnwritten))
	}
}

// The HTTP/3 server's pattern (net/httpstream, refuse): the batch callback
// resets a stream and returns the error, and processPacket ended the
// connection, every other stream with it.
func TestARefusedResetFromTheBatchCallbackKeepsTheConnection(t *testing.T) {
	c, _ := refusingStreamConn(t)
	c.OnStreamFrames(CreditOnDelivery, func([]Frame) error {
		st, err := c.OpenStreamsTo(0)
		if err != nil {
			return err
		}
		if err := st.Reset(0x10c); err != nil {
			return err
		}
		return st.StopSending(0x10c)
	})
	frame := varint.Append(nil, frameStream|streamOFF|streamLEN)
	frame = varint.Append(frame, 0)
	frame = varint.Append(frame, 0)
	frame = varint.Append(frame, 3)
	frame = append(frame, "abc"...)
	before := c.Stats().WriteFailures
	err := c.processPacket(spaceApplication, false, 0, frame, time.Now())
	if c.Stats().WriteFailures == before {
		t.Fatal("nothing reached the socket: the test proves nothing")
	}
	if err != nil || c.Err() != nil {
		t.Fatalf("a refused send from the batch callback ended the connection: processPacket = %v, Err = %v", err, c.Err())
	}
}

// sendCrypto at the application level (the server's session ticket), the
// same.
func TestARefusedApplicationCryptoSendSucceeds(t *testing.T) {
	c, _ := refusingStreamConn(t)
	before := c.Stats().WriteFailures
	err := c.sendCrypto(tls.QUICEncryptionLevelApplication, []byte("session-ticket"))
	if c.Stats().WriteFailures == before {
		t.Fatal("the CRYPTO frame never reached the socket (queued behind the window?): the test proves nothing")
	}
	if err != nil {
		t.Fatalf("sendCrypto(Application) = %v (errSentUnwritten: %v)", err, errors.Is(err, errSentUnwritten))
	}
}

// Ping, the same: its PING is recorded, and the probe timeout sends another,
// so Ping goes on waiting for an acknowledgement rather than return the
// refusal.
func TestAPingWhoseDatagramIsRefusedKeepsWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _ := refusingStreamConn(t)
		before := c.Stats().WriteFailures
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		err := c.Ping(ctx)
		if c.Stats().WriteFailures == before {
			t.Fatal("the PING never reached the socket: the test proves nothing")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Ping = %v (errSentUnwritten: %v), want its context's error", err, errors.Is(err, errSentUnwritten))
		}
	})
}

// Write, the same, for one datagram and for a batch of them: the stream went
// on, recovery resends the bytes, and the count returned is all of them.
func TestAWriteWhoseDatagramsAreRefusedSucceeds(t *testing.T) {
	for _, size := range []int{3, 8 << 10} {
		c, s := refusingStreamConn(t)
		c.mu.Lock()
		c.connSend.max, s.sendQ.max = 1<<20, 1<<20
		c.mu.Unlock()
		before := c.Stats().WriteFailures
		n, err := s.Write(make([]byte, size))
		if c.Stats().WriteFailures == before {
			t.Fatalf("%d bytes: no STREAM frame reached the socket: the test proves nothing", size)
		}
		if n != size || err != nil {
			t.Fatalf("Write of %d bytes = %d, %v for packets recorded for recovery", size, n, err)
		}
	}
}

// A send that recorded nothing is still the caller's to hear of: with the
// packet numbers spent (RFC 9000 §12.3), no packet is sealed and recovery
// has nothing to resend.
func TestASendThatRecordedNothingReturnsItsError(t *testing.T) {
	for name, send := range map[string]func(*Conn, *Stream) error{
		"Ping":  func(c *Conn, _ *Stream) error { return c.Ping(context.Background()) },
		"Write": func(_ *Conn, s *Stream) error { _, err := s.Write([]byte("abc")); return err },
	} {
		c, s := refusingStreamConn(t)
		c.mu.Lock()
		c.connSend.max, s.sendQ.max = 1<<20, 1<<20
		c.spaces[spaceApplication].nextPN = 1<<62 - 1
		c.mu.Unlock()
		if err := send(c, s); !errors.Is(err, ErrQUIC) {
			t.Errorf("%s with no packet number left = %v, want the exhaustion", name, err)
		}
	}
}

// Stats.WriteFailures documents a count of writes, not of datagrams: a
// segmented send that the socket refuses is one failed write, whatever number
// of datagrams it carried.
func TestWriteFailuresCountsASegmentedSendOnce(t *testing.T) {
	c := newIdleServerConn(t)
	c.mu.Lock()
	c.settleLocked(&queuedWrite{n: 5, segmented: true, errs: []error{errors.New("refused")}})
	c.mu.Unlock()
	if got := c.Stats().WriteFailures; got != 1 {
		t.Errorf("WriteFailures = %d after one refused segmented send of five datagrams, documented as one per write", got)
	}
}
