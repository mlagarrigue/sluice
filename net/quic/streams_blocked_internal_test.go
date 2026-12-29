package quic

import (
	"errors"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// RFC 9000 §4.6: "An endpoint that is unable to open a new stream due to the
// peer's limits SHOULD send a STREAMS_BLOCKED frame". OpenStreamsTo refuses
// without waiting, and says so all the same: once per limit, with that
// limit, of the kind the refused identifier belongs to.
func TestOpenStreamsToPastThePeerLimitAnnouncesItOncePerLimit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		uni   bool
		typ   byte
		other byte // the other kind's frame, never sent
		// first, second, third are server-initiated identifiers: counts 1, 2, 3.
		ids [3]StreamID
	}{
		{"bidirectional", false, frameStreamsBlocked, frameStreamsBlocked | 1, [3]StreamID{1, 5, 9}},
		{"unidirectional", true, frameStreamsBlocked | 1, frameStreamsBlocked, [3]StreamID{3, 7, 11}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newMigratableServer(t, "streamsblocked")
			c.mu.Lock()
			if tc.uni {
				c.peerMaxStreamsUni = 1
			} else {
				c.peerMaxStreamsBidi = 1
			}
			c.reno().inFlight = c.reno().cwnd // the window is shut: what is queued stays to be read
			c.mu.Unlock()

			if _, err := c.OpenStreamsTo(tc.ids[0]); err != nil {
				t.Fatalf("OpenStreamsTo(%d) within the limit = %v", tc.ids[0], err)
			}
			announced := func() []uint64 {
				c.mu.Lock()
				defer c.mu.Unlock()
				if got := queuedFrames(t, c, tc.other); len(got) != 0 {
					t.Fatalf("%d STREAMS_BLOCKED of the other kind queued", len(got))
				}
				var limits []uint64
				for _, f := range queuedFrames(t, c, tc.typ) {
					limits = append(limits, f.value)
				}
				return limits
			}
			if got := announced(); len(got) != 0 {
				t.Fatalf("STREAMS_BLOCKED queued for an open within the limit: %v", got)
			}

			// Two refusals at the same limit: one frame.
			for _, id := range tc.ids[1:] {
				if _, err := c.OpenStreamsTo(id); !errors.Is(err, ErrStreamLimit) {
					t.Fatalf("OpenStreamsTo(%d) past the limit = %v, want ErrStreamLimit", id, err)
				}
			}
			if got := announced(); len(got) != 1 || got[0] != 1 {
				t.Fatalf("after two refusals at a limit of 1, STREAMS_BLOCKED limits queued: %v, want [1]", got)
			}

			// The peer raises the limit, which keeps the frame of the old one,
			// still queued, from leaving; the next refusal is a new
			// exhaustion.
			if err := c.frames(spaceApplication, varint.Append([]byte{frameMaxStreams | byte(boolBit(tc.uni, 1))}, 2), time.Now()); err != nil {
				t.Fatal(err)
			}
			if _, err := c.OpenStreamsTo(tc.ids[1]); err != nil {
				t.Fatalf("OpenStreamsTo(%d) after MAX_STREAMS 2 = %v", tc.ids[1], err)
			}
			if _, err := c.OpenStreamsTo(tc.ids[2]); !errors.Is(err, ErrStreamLimit) {
				t.Fatalf("OpenStreamsTo(%d) past the new limit = %v, want ErrStreamLimit", tc.ids[2], err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			var limits []uint64
			for _, f := range leavingFrames(t, c, tc.typ) {
				limits = append(limits, f.value)
			}
			if len(limits) != 1 || limits[0] != 2 {
				t.Errorf("after a MAX_STREAMS of 2 and a new refusal, STREAMS_BLOCKED limits leaving: %v, want [2]", limits)
			}
		})
	}
}

// The limit of a stream the peer would open is this end's own: refusing it
// tells the peer nothing it does not know, and no STREAMS_BLOCKED goes.
func TestOpenStreamsToPastOurOwnLimitAnnouncesNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		id   func(c *Conn) StreamID // the client's first stream past what this end granted
	}{
		{"bidirectional", func(c *Conn) StreamID { return StreamID(4 * c.localMaxStreamsBidi) }},
		{"unidirectional", func(c *Conn) StreamID { return StreamID(4*c.localMaxStreamsUni + 2) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newMigratableServer(t, "ownlimit")
			c.mu.Lock()
			c.reno().inFlight = c.reno().cwnd
			id := tc.id(c)
			c.mu.Unlock()
			if _, err := c.OpenStreamsTo(id); !errors.Is(err, ErrStreamLimit) {
				t.Fatalf("OpenStreamsTo(%d) past our own limit = %v, want ErrStreamLimit", id, err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.bidiBlockedTold || c.uniBlockedTold || len(c.control) != 0 {
				t.Errorf("a refusal at our own limit queued % x (told: %v, %v)", c.control, c.bidiBlockedTold, c.uniBlockedTold)
			}
		})
	}
}

// The transport parameters raise the stream limits as a MAX_STREAMS does
// (a 0-RTT client opened under the ticket's remembered ones): a limit raised
// is a new exhaustion at the next refusal, and says so.
func TestPeerParametersRaisingTheStreamLimitReopenTheAnnouncement(t *testing.T) {
	for _, tc := range []struct {
		name  string
		uni   bool
		typ   byte
		ids   [3]StreamID // server-initiated identifiers: counts 1, 2, 3
		param func(p *TransportParameters)
	}{
		{
			"bidirectional", false, frameStreamsBlocked,
			[3]StreamID{1, 5, 9},
			func(p *TransportParameters) { p.InitialMaxStreamsBidi = 2 },
		},
		{
			"unidirectional", true, frameStreamsBlocked | 1,
			[3]StreamID{3, 7, 11},
			func(p *TransportParameters) { p.InitialMaxStreamsUni = 2 },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newMigratableServer(t, "paramsblocked")
			c.mu.Lock()
			if tc.uni {
				c.peerMaxStreamsUni = 1
			} else {
				c.peerMaxStreamsBidi = 1
			}
			c.reno().inFlight = c.reno().cwnd
			c.mu.Unlock()

			if _, err := c.OpenStreamsTo(tc.ids[0]); err != nil {
				t.Fatal(err)
			}
			if _, err := c.OpenStreamsTo(tc.ids[1]); !errors.Is(err, ErrStreamLimit) {
				t.Fatalf("OpenStreamsTo(%d) past the limit = %v, want ErrStreamLimit", tc.ids[1], err)
			}
			c.mu.Lock()
			var p TransportParameters
			tc.param(&p)
			c.applyPeerLimitsLocked(p)
			c.mu.Unlock()
			if _, err := c.OpenStreamsTo(tc.ids[1]); err != nil {
				t.Fatalf("OpenStreamsTo(%d) under the raised limit = %v", tc.ids[1], err)
			}
			if _, err := c.OpenStreamsTo(tc.ids[2]); !errors.Is(err, ErrStreamLimit) {
				t.Fatalf("OpenStreamsTo(%d) past the raised limit = %v, want ErrStreamLimit", tc.ids[2], err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			var limits []uint64
			for _, f := range leavingFrames(t, c, tc.typ) {
				limits = append(limits, f.value)
			}
			// The raise keeps the frame of the old limit, still queued, from
			// leaving.
			if len(limits) != 1 || limits[0] != 2 {
				t.Errorf("STREAMS_BLOCKED limits leaving: %v, want [2]", limits)
			}
		})
	}
}

// The STREAMS_BLOCKED of an out-of-order refusal — an identifier past the
// peer's limit while lower ones are still free — is owed as one at the limit
// is: the stream the refusal turned away was needed, and the limit stopped
// it, whatever else is free (RFC 9000 §4.6, §19.14). It leaves when the
// congestion window opens, whatever prunes the queue before; once lost it
// goes again; and it stops being owed when the peer raises the limit it names.
func TestAStreamsBlockedOfAnOutOfOrderRefusalLeavesAndIsReplayed(t *testing.T) {
	c, _ := newMigratableServer(t, "outoforderrefusal")
	c.mu.Lock()
	c.peerMaxStreamsBidi = 2
	c.reno().inFlight = c.reno().cwnd // the window is shut: what is queued stays to be read
	c.mu.Unlock()

	s, err := c.OpenStreamsTo(1) // the server's first bidirectional stream: 1 opened of 2
	if err != nil {
		t.Fatalf("OpenStreamsTo(1) = %v", err)
	}
	refuse := func(id StreamID) {
		t.Helper()
		if _, err := c.OpenStreamsTo(id); !errors.Is(err, ErrStreamLimit) {
			t.Fatalf("OpenStreamsTo(%d) = %v, want ErrStreamLimit", id, err)
		}
	}
	limits := func(fs []Frame) []uint64 {
		var out []uint64
		for _, f := range fs {
			out = append(out, f.value)
		}
		return out
	}
	// The server's bidirectional streams: count n is identifier 4n-3.
	refuse(9)                          // count 3 past the limit of 2, count 2 still free
	if err := s.Reset(0); err != nil { // noteResetLocked prunes the control queue
		t.Fatalf("Reset = %v", err)
	}
	// locked runs f with mu held and released on every path, a failed check
	// included: a check that fails the test while mu is held would block the
	// cleanup that closes the connection.
	locked := func(f func()) {
		c.mu.Lock()
		defer c.mu.Unlock()
		f()
	}
	sp := &c.spaces[spaceApplication]
	refuse(13) // a second refusal at the same limit
	var sent []byte
	locked(func() {
		if got := limits(queuedFrames(t, c, frameStreamsBlocked)); len(got) != 1 || got[0] != 2 {
			t.Fatalf("after a prune of the queue and a second refusal, STREAMS_BLOCKED limits queued: %v, want [2]", got)
		}

		// The window opens after a prune: the frame leaves.
		c.reno().inFlight = 0
		c.controlStale = true
		sent = c.takeQueuedLocked(1<<16, 0)
		if got := limits(framesOfType(t, sent, frameStreamsBlocked)); len(got) != 1 || got[0] != 2 {
			t.Fatalf("STREAMS_BLOCKED limits leaving after a prune: %v, want [2]", got)
		}

		// Its packet is lost: it goes again, and stays owed behind a shut window.
		c.reno().inFlight = c.reno().cwnd
		c.queueLostLocked(sp, ackOutcome{lost: []queuedPayload{{payload: sent}}, lostCount: 1})
		c.retransmitLocked()
		var again []Frame
		for _, p := range sp.retrans.all() {
			again = append(again, framesOfType(t, p.payload, frameStreamsBlocked)...)
		}
		if got := limits(again); len(got) != 1 || got[0] != 2 {
			t.Fatalf("STREAMS_BLOCKED limits waiting to go again: %v, want [2]", got)
		}
	})
	refuse(13) // the flag still stands: no second frame
	locked(func() {
		if got := queuedFrames(t, c, frameStreamsBlocked); len(got) != 0 {
			t.Fatalf("a refusal at the limit queued %v beside the frame waiting to go again", got)
		}

		// The peer raises the limit: a frame still queued or lost does not go,
		// and the next refusal names the new limit.
		c.control = appendFrame(c.control, frameStreamsBlocked, 2)
	})
	if err := c.frames(spaceApplication, varint.Append([]byte{frameMaxStreams}, 3), time.Now()); err != nil {
		t.Fatal(err)
	}
	locked(func() {
		c.retransmitLocked()
		if n := sp.retrans.len(); n != 0 {
			t.Errorf("%d payloads wait to go again after the peer raised the limit, want none", n)
		}
		if got := leavingFrames(t, c, frameStreamsBlocked); len(got) != 0 {
			t.Errorf("STREAMS_BLOCKED limits leaving after the peer raised the limit: %v, want none", limits(got))
		}
		c.reno().inFlight = c.reno().cwnd
	})
	refuse(17) // count 5 past the limit of 3
	locked(func() {
		if got := limits(leavingFrames(t, c, frameStreamsBlocked)); len(got) != 1 || got[0] != 3 {
			t.Errorf("STREAMS_BLOCKED limits leaving after a new refusal: %v, want [3]", got)
		}
	})
}
