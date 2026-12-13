package quic

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// A DialEarly client whose 0-RTT the server refused waits for the 1-RTT keys
// before its next packet can leave (awaitSealLocked). A stream opened in
// that gap finds credit at once — the refusal starts the account over from
// the server's own parameters — so its write builds its frame and parks on
// the keys, not on credit. That wait ignored the write deadline: a server
// that withholds its Finished kept the Write until the handshake timeout,
// whatever SetWriteDeadline said.
func TestWriteDeadlineBoundsTheWaitForOneRTTKeys(t *testing.T) {
	c := newConn(&fuzzSink{addr: "seal:self"}, fakeFuzzAddr("seal:peer"), []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	c.mu.Lock()
	c.peerParams.InitialMaxData = 1 << 20
	c.peerParams.InitialMaxStreamDataBidiRemote = 1 << 20
	c.peerParams.InitialMaxStreamsBidi = 10
	c.hasPeerParams = true
	c.rejectEarlyLocked() // crypto/tls reports the refusal before the 1-RTT keys
	c.mu.Unlock()

	s, err := c.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = s.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	done := make(chan error, 1)
	go func() {
		_, err := s.Write([]byte("after the refusal"))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Write returned %v, want os.ErrDeadlineExceeded", err)
		}
	case <-time.After(5 * time.Second):
		_ = c.Close() // release the writer
		<-done
		t.Fatal("Write still waiting for the 1-RTT keys 5s after a 50ms write deadline")
	}
}

// refusedEarlyConn is a DialEarly client between the server's refusal of
// 0-RTT and the 1-RTT keys.
func refusedEarlyConn(t *testing.T) *Conn {
	t.Helper()
	c := newConn(&fuzzSink{addr: "seal:self"}, fakeFuzzAddr("seal:peer"), []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	c.mu.Lock()
	defer c.mu.Unlock()
	c.peerParams.InitialMaxData = 1 << 20
	c.peerParams.InitialMaxStreamDataBidiRemote = 1 << 20
	c.peerParams.InitialMaxStreamsBidi = 10
	c.hasPeerParams = true
	c.rejectEarlyLocked()
	return c
}

// Ping waits for the same keys, and for no longer than its context lasts:
// the context's end woke the wait, which parked again.
func TestPingContextBoundsTheWaitForOneRTTKeys(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  func(context.Context) (context.Context, context.CancelFunc)
		want error
	}{
		{"deadline", func(parent context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeout(parent, 50*time.Millisecond)
		}, context.DeadlineExceeded},
		{"cancelled", func(parent context.Context) (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(parent)
			time.AfterFunc(50*time.Millisecond, cancel)
			return ctx, cancel
		}, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := refusedEarlyConn(t)
				ctx, cancel := tc.ctx(t.Context())
				defer cancel()
				start := time.Now()
				done := make(chan error, 1)
				go func() { done <- c.Ping(ctx) }()
				select {
				case err := <-done:
					if waited := time.Since(start); !errors.Is(err, tc.want) || waited != 50*time.Millisecond {
						t.Fatalf("Ping = %v after %v, want %v after 50ms", err, waited, tc.want)
					}
				case <-time.After(5 * time.Second):
					_ = c.Close() // release Ping
					<-done
					t.Fatal("Ping still waiting for the 1-RTT keys 5s after its context ended")
				}
			})
		})
	}
}

// A context that ends between Ping's first look at it and the wait has
// already sent its one broadcast: the wait asks before it parks, or it would
// sleep until the keys.
func TestTheWaitForKeysAsksBeforeItParks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := refusedEarlyConn(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		start := time.Now()
		c.mu.Lock()
		err := c.awaitSealLocked(&c.spaces[spaceApplication], spaceApplication, time.Time{}, ctx.Err)
		c.mu.Unlock()
		if waited := time.Since(start); !errors.Is(err, context.Canceled) || waited != 0 {
			t.Fatalf("awaitSealLocked = %v after %v, want context.Canceled at once", err, waited)
		}
	})
}

// A connection that begins to close while a send waits for the keys answers
// as a closed one does everywhere else, errClosed, whichever sign of the
// close the waiter wakes to: Close sets them before it closes c.closed. It
// was told there was nothing to seal with, an ErrQUIC.
func TestAWaitForKeysEndsAsClosedWhenTheConnectionCloses(t *testing.T) {
	signs := map[string]func(*Conn){
		"the peer's close":   func(c *Conn) { c.draining = true },
		"this end's close":   func(c *Conn) { c.closeSent = true },
		"a recorded failure": func(c *Conn) { c.closeErr = ErrIdleTimeout },
	}
	sends := map[string]func(*Conn, *Stream) error{
		"Write": func(_ *Conn, s *Stream) error { _, err := s.Write([]byte("x")); return err },
		"Ping":  func(c *Conn, _ *Stream) error { return c.Ping(context.Background()) },
	}
	for sign, set := range signs {
		for name, send := range sends {
			t.Run(name+" at "+sign, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c := refusedEarlyConn(t)
					s, err := c.OpenStream(t.Context())
					if err != nil {
						t.Fatal(err)
					}
					done := make(chan error, 1)
					go func() { done <- send(c, s) }()
					synctest.Wait() // parked on the keys
					start := time.Now()
					c.mu.Lock()
					set(c)
					c.cond.Broadcast() // an unrelated wake, before Close runs
					c.mu.Unlock()
					err = <-done
					// The idle timeout ends the wait as closed too, 30 seconds on.
					if waited := time.Since(start); !errors.Is(err, errClosed) || waited != 0 {
						t.Errorf("%s = %v after %v, want errClosed at once", name, err, waited)
					}
				})
			})
		}
	}
}

// A DialEarly client has keys to send with before its 1-RTT ones: Ping leaves
// in a 0-RTT packet and waits. The acknowledgement of that packet ends the
// wait when the server took the 0-RTT; after a refusal the PING is not sent
// again, and the acknowledgement of a later packet ends it.
func TestAPingInZeroRTTWaitsForItsAcknowledgement(t *testing.T) {
	for name, refused := range map[string]bool{"accepted": false, "refused": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pc := &recordingPC{addr: "early-ping:self"}
				c := newConn(pc, fakeFuzzAddr("early-ping:peer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
				defer c.Close()
				installAppSealer(t, c)
				c.mu.Lock()
				sp := &c.spaces[spaceApplication]
				c.earlySealer, sp.sealer = sp.sealer, nil
				ping := sp.nextPN
				c.mu.Unlock()

				done := make(chan error, 1)
				go func() { done <- c.Ping(t.Context()) }()
				synctest.Wait()
				c.mu.Lock()
				recorded, sent := len(sp.sent.packets), pc.recorded()
				c.mu.Unlock()
				if recorded != 1 || len(sent) != 1 || !slices.Equal(packetTypes(t, sent[0].data), []byte{packetZeroRTT}) {
					t.Fatalf("%d packets recorded and %d datagrams sent, want the PING in one 0-RTT packet", recorded, len(sent))
				}
				select {
				case err := <-done:
					t.Fatalf("Ping = %v with its packet unacknowledged, want it waiting", err)
				default:
				}

				acked := ping
				if refused {
					c.mu.Lock()
					c.rejectEarlyLocked()
					c.mu.Unlock()
				}
				installAppSealer(t, c)
				c.mu.Lock()
				c.retransmitLocked()
				c.mu.Unlock()
				synctest.Wait()
				if got := len(pc.recorded()); got != 1 {
					t.Errorf("%d datagrams once the 1-RTT keys are in, want the PING sent once", got)
				}
				if refused {
					c.mu.Lock()
					acked = sp.nextPN
					err := c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{})
					c.mu.Unlock()
					if err != nil {
						t.Fatal(err)
					}
				}
				select {
				case err := <-done:
					t.Fatalf("Ping = %v before any acknowledgement, want it waiting", err)
				default:
				}
				if err := c.frames(spaceApplication, ackFrame(byte(acked), 0), time.Now()); err != nil {
					t.Fatal(err)
				}
				if err := <-done; err != nil {
					t.Errorf("Ping = %v once packet %d was acknowledged, want nil", err, acked)
				}
			})
		})
	}
}

// The other answer stays: a level that has no keys and will get none is not
// a closed connection.
func TestASpaceWithoutKeysHasNothingToSealWith(t *testing.T) {
	c := refusedEarlyConn(t)
	c.mu.Lock()
	err := c.awaitSealLocked(&c.spaces[spaceHandshake], spaceHandshake, time.Time{}, nil)
	c.mu.Unlock()
	if !errors.Is(err, ErrQUIC) || errors.Is(err, errClosed) {
		t.Errorf("awaitSealLocked without Handshake keys = %v, want an ErrQUIC", err)
	}
}
