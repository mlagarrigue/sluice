package quic

import (
	"errors"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

func TestSendQuota(t *testing.T) {
	var q sendQuota
	if q.avail() != 0 {
		t.Error("credit out of nowhere")
	}
	if !q.grant(1000) || q.avail() != 1000 {
		t.Error("a grant did not open the window")
	}
	q.sent = 400
	if q.avail() != 600 {
		t.Errorf("avail = %d", q.avail())
	}
	if q.grant(500) {
		t.Error("a stale, lower grant was honoured")
	}
	q.blockedSent = true
	if !q.grant(2000) || q.blockedSent {
		t.Error("a fresh grant did not reopen or reset the blocked marker")
	}
}

func TestRecvQuotaEnforcesAndRenews(t *testing.T) {
	q := newRecvQuota(1000)
	if err := q.receive(1000); err != nil {
		t.Fatalf("receiving up to the grant: %v", err)
	}
	if err := q.receive(1001); !errors.Is(err, errFlowControl) {
		t.Fatalf("a byte past the grant returned %v", err)
	}
	// Under half the window left → renew.
	if q.consume(400) {
		t.Error("renewed with more than half the window standing")
	}
	if !q.consume(200) {
		t.Error("did not renew once half the window was spent")
	}
	if next := q.nextMax(); next != 600+1000 {
		t.Errorf("renewed to %d", next)
	}
}

// §18.2's local/remote naming, unfolded once here so nobody re-derives it in
// their head at a call site: what this end may send on a stream is bounded
// by the *peer's* announcement, chosen by who opened the stream.
func TestInitialStreamLimitMapping(t *testing.T) {
	peer := TransportParameters{
		InitialMaxStreamDataBidiLocal:  100, // streams the peer opens
		InitialMaxStreamDataBidiRemote: 200, // streams the other end opens
		InitialMaxStreamDataUni:        300,
	}
	tests := []struct {
		id       StreamID
		isClient bool
		send     uint64
	}{
		{0, true, 200},  // client-opened bidi, we are the client → peer's "remote"
		{1, true, 100},  // server-opened bidi, we are the client → peer's "local"
		{2, true, 300},  // client-opened uni
		{0, false, 100}, // client-opened bidi, we are the server → peer's "local"
		{1, false, 200}, // server-opened bidi, we are the server → peer's "remote"
	}
	for _, tt := range tests {
		if got := initialStreamSendLimit(peer, tt.id, tt.isClient); got != tt.send {
			t.Errorf("send limit(id %d, client %v) = %d, want %d", tt.id, tt.isClient, got, tt.send)
		}
	}
	// The receive side is the mirror: this end's own announcements.
	if got := initialStreamRecvLimit(peer, 0, true); got != 100 {
		t.Errorf("recv limit for a self-opened stream = %d, want the local announcement 100", got)
	}
	if got := initialStreamRecvLimit(peer, 0, false); got != 200 {
		t.Errorf("recv limit for a peer-opened stream = %d, want the remote announcement 200", got)
	}
}

// A packet's stream growth is summed before the connection's limit judges
// it. With stream windows near 2^62, which Config admits up to varint.Max,
// five STREAM frames wrapped the sum: the packet passed, the connection's
// credit moved a few bytes, and every stream had its highest offset at
// 2^62-1 — whatever the peer sent below it after that cost the connection
// nothing. The control, two frames whose sum does not wrap, is refused with
// FLOW_CONTROL_ERROR as the five now are.
func TestStreamGrowthDoesNotWrapTheConnectionCredit(t *testing.T) {
	build := func() *Conn {
		cfg := DefaultConfig()
		cfg.InitialMaxStreamDataBidiRemote = varint.Max
		cfg.InitialMaxData = 1 << 20
		return assembleConn(&fuzzSink{addr: "wrap:self"}, fakeFuzzAddr("wrap:peer"),
			[]byte("dcid0000"), []byte("scid0000"), false, cfg)
	}
	far := func(ids ...StreamID) []byte {
		var p []byte
		for _, id := range ids {
			p = append(p, streamFrameBytes(id, varint.Max-1, []byte{1})...)
		}
		return p
	}

	t.Run("control", func(t *testing.T) {
		c := build()
		err := c.frames(spaceApplication, far(0, 4), time.Now())
		wantCode(t, err, transportFlowControl, "two streams grown to 2^62-1 under InitialMaxData 1 MiB")
	})
	t.Run("wrapped", func(t *testing.T) {
		c := build()
		payload := append(far(0, 4, 8, 12), streamFrameBytes(16, 7, []byte{1})...)
		err := c.frames(spaceApplication, payload, time.Now())
		c.mu.Lock()
		highest, limit := c.connRecv.highest, c.connRecv.max
		c.mu.Unlock()
		if err == nil {
			t.Fatalf("a packet growing four streams to 2^62-1 and a fifth by 8 bytes was accepted: connection credit used %d of %d",
				highest, limit)
		}
		wantCode(t, err, transportFlowControl, "five streams grown past InitialMaxData")
	})
}

// A grant is a variable-length integer on the wire, so it saturates at
// varint.Max instead of running past it, whatever the window.
func TestRecvQuotaNextMaxSaturatesAtVarintMax(t *testing.T) {
	q := newRecvQuota(varint.Max)
	q.consumed = 1<<61 + 1
	if got := q.nextMax(); got != varint.Max {
		t.Errorf("nextMax = %d, want %d", got, uint64(varint.Max))
	}
	if q.max != varint.Max {
		t.Errorf("max = %d, want %d: the enforced bound must match the grant", q.max, uint64(varint.Max))
	}
}

// Under windows of 2^62-1, a RESET_STREAM whose final size is past half of
// them is within both limits and is credited back; the renewed MAX_DATA must
// be encodable, not panic the read path.
func TestResetStreamUnderMaximalWindowsGrantsEncodableCredit(t *testing.T) {
	cfg := DefaultConfig()
	cfg.InitialMaxData = varint.Max
	cfg.InitialMaxStreamDataBidiRemote = varint.Max
	cfg.InitialMaxStreamDataBidiLocal = varint.Max
	cfg.InitialMaxStreamDataUni = varint.Max
	if err := cfg.Validate(); err != nil {
		t.Fatalf("2^62-1 windows must stay a valid configuration: %v", err)
	}
	c := newConn(&fuzzSink{addr: "flow:self"}, fakeFuzzAddr("flow:peer"),
		[]byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, false, cfg)

	f := varint.Append(nil, FrameResetStream)
	f = appendStreamID(f, 0)
	f = varint.Append(f, 0)
	f = varint.Append(f, 1<<61+1)

	// No Cleanup closing c: a panic unwinds with c.mu held and Close would
	// wait on it for ever.
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("a RESET_STREAM within both flow-control limits panicked: %v", r)
		}
	}()
	if err := c.frames(spaceApplication, f, time.Now()); err != nil {
		t.Fatalf("frames: %v", err)
	}
	_ = c.Close()
}

func TestRecvQuotaAtVarintMaximumAsksForNoFurtherGrant(t *testing.T) {
	q := newRecvQuota(varint.Max)
	q.consumed = varint.Max - 10
	q.nextMax()
	if q.max != varint.Max {
		t.Fatalf("max = %d, want the varint maximum", q.max)
	}
	for i := range 5 {
		if q.consume(1) {
			t.Fatalf("consumption %d asked for a grant identical to the one announced: max cannot rise past %d", i+1, uint64(varint.Max))
		}
	}
}

func TestSaturatedConnectionWindowQueuesNoRepeatedMaxData(t *testing.T) {
	cfg := DefaultConfig()
	cfg.InitialMaxData = varint.Max
	cfg.InitialMaxStreamDataBidiRemote = varint.Max
	cfg.InitialMaxStreamDataBidiLocal = varint.Max
	cfg.InitialMaxStreamDataUni = varint.Max
	c := newConn(&fuzzSink{addr: "flow:self"}, fakeFuzzAddr("flow:peer"),
		[]byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, false, cfg)

	f := varint.Append(nil, FrameResetStream)
	f = appendStreamID(f, 0)
	f = varint.Append(f, 0)
	f = varint.Append(f, 1<<61+1)
	if err := c.frames(spaceApplication, f, time.Now()); err != nil {
		t.Fatalf("frames: %v", err)
	}
	for range 5 {
		c.release(4, 0, 1)
	}
	if got := len(c.grants); got != 0 {
		t.Errorf("grant bytes queued: %d, want none: the peer already holds the maximal credit and each release re-queued it", got)
	}
	_ = c.Close()
}
