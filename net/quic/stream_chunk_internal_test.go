package quic

import (
	"fmt"
	"testing"
	"time"
)

// RFC 9000 §14: no datagram leaves larger than the path carries. A stream
// write cuts its payload for the packet it will make, whose header is longer
// in 0-RTT (a long one, with both connection identifiers) and whose frame
// header grows with the stream identifier and the offset: whatever those
// are, the datagram stays within maxDatagram.
func TestNoStreamDatagramExceedsMaxDatagram(t *testing.T) {
	// One value per width of a variable-length integer: 1, 2, 4 and 8 bytes.
	widths := []uint64{0, 64, 1 << 14, 1 << 30}
	for _, early := range []bool{false, true} {
		for _, dcid := range []int{0, 8, 20} {
			for _, scid := range []int{8, 20} {
				for _, id := range widths {
					for _, off := range widths {
						name := fmt.Sprintf("early=%v/dcid=%d/scid=%d/id=%d/off=%d", early, dcid, scid, id*4, off)
						t.Run(name, func(t *testing.T) {
							c, tap := sealedAppConn(t)
							c.mu.Lock()
							c.dcid, c.scid = make([]byte, dcid), make([]byte, scid)
							if early {
								c.earlySealer, c.spaces[spaceApplication].sealer = c.spaces[spaceApplication].sealer, nil
							}
							limit := c.maxDatagram
							s := newStream(c, StreamID(id*4))
							s.writeOff = off
							s.sendQ.max = 1 << 62
							c.connSend.max = 1 << 62
							c.mu.Unlock()
							if _, err := s.Write(make([]byte, 3*limit)); err != nil {
								t.Fatal(err)
							}
							w := tap.recorded()
							if len(w) == 0 {
								t.Fatal("nothing left")
							}
							for _, x := range w {
								if len(x.data) > limit {
									t.Errorf("datagram of %d bytes, maxDatagram %d", len(x.data), limit)
								}
							}
						})
					}
				}
			}
		}
	}
}

// What an acknowledgement owed and a few control frames add in front of the
// stream frame never carries the datagram past maxDatagram either: they ride
// only as far as they fit, or leave ahead in a datagram of their own.
func TestNoStreamDatagramWithAckAndControlExceedsMaxDatagram(t *testing.T) {
	for _, early := range []bool{false, true} {
		t.Run(fmt.Sprintf("early=%v", early), func(t *testing.T) {
			c, tap := sealedAppConn(t)
			c.mu.Lock()
			c.dcid, c.scid = make([]byte, 20), make([]byte, 20)
			if early {
				c.earlySealer, c.spaces[spaceApplication].sealer = c.spaces[spaceApplication].sealer, nil
			}
			limit := c.maxDatagram
			now := time.Now()
			// A client's 0-RTT packet has nothing to acknowledge in this space,
			// and an ACK may not ride in one (RFC 9000 §12.4, §12.5).
			if !early {
				ack := &c.spaces[spaceApplication].ack
				for pn := uint64(0); pn < 40; pn += 2 { // gaps: a long ACK frame
					ack.record(pn, now)
				}
				// record owes nothing by itself: the debt is made due, or
				// the ACK is never encoded and the test measures nothing.
				ack.immediate = true
			}
			for range 8 {
				c.control = appendFrame(c.control, frameMaxData, 1<<30)
			}
			s := newStream(c, 1<<16)
			s.writeOff = 1 << 30
			s.sendQ.max = 1 << 62
			c.connSend.max = 1 << 62
			c.mu.Unlock()
			if _, err := s.Write(make([]byte, 3*limit)); err != nil {
				t.Fatal(err)
			}
			w := tap.recorded()
			if len(w) == 0 {
				t.Fatal("nothing left")
			}
			for _, x := range w {
				if len(x.data) > limit {
					t.Errorf("datagram of %d bytes, maxDatagram %d", len(x.data), limit)
				}
			}
			// Encoded and settled: the ACK left, in the datagram or ahead of it.
			c.mu.Lock()
			defer c.mu.Unlock()
			if !early && c.spaces[spaceApplication].ack.immediate {
				t.Error("the acknowledgement owed was never sent")
			}
		})
	}
}

// The cut is not paid for in throughput where it was right already: the
// common 1-RTT packet (an eight-byte identifier, the first stream) keeps the
// chunk it always had, and so do the 1-RTT packets of the longest identifier
// and the widest frame header; only a long 0-RTT header takes more.
func TestStreamChunkOfTheCommonPacketKeepsItsSize(t *testing.T) {
	for _, tc := range []struct {
		name        string
		early       bool
		dcid        int
		id, off     uint64
		wantShorter int
	}{
		{"1-RTT, 8-byte dcid, first stream", false, 8, 0, 0, 0},
		{"1-RTT, 20-byte dcid, widest frame header", false, 20, 1 << 30, 1 << 30, 0},
		{"0-RTT, 8-byte dcid, first stream", true, 8, 0, 0, 0},
		{"0-RTT, 20-byte dcid, 4-byte identifier", true, 20, 1 << 14, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := sealedAppConn(t)
			c.mu.Lock()
			defer c.mu.Unlock()
			c.dcid = make([]byte, tc.dcid) // the source identifier stays at 8 bytes
			if tc.early {
				c.earlySealer, c.spaces[spaceApplication].sealer = c.spaces[spaceApplication].sealer, nil
			}
			s := newStream(c, StreamID(tc.id))
			s.writeOff = tc.off
			if got, want := c.streamChunkLocked(s), c.maxStreamChunk()-tc.wantShorter; got != want {
				t.Errorf("chunk = %d, want %d (maxStreamChunk %d)", got, want, c.maxStreamChunk())
			}
		})
	}
}
