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
