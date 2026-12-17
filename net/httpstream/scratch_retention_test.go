package httpstream

import (
	"bytes"
	"testing"

	"github.com/mlagarrigue/sluice/net/quic"
)

// What one large header block grows is let go: kept, it would stay for the
// connection's life, at a size the peer chose.
func TestHPACKLetsGoOfALargeLiteral(t *testing.T) {
	d := newHPACKDecoder(64<<10, 64<<10)
	indexed := func(n int) []byte {
		block := appendHPACKInt([]byte{0x40, 1, 'x'}, uint64(n), 7, 0)
		return append(block, bytes.Repeat([]byte("a"), n)...)
	}
	if _, err := d.Decode(nil, indexed(1000)); err != nil {
		t.Fatal(err)
	}
	if cap(d.scratch) < 1000 {
		t.Fatalf("witness: the scratch holds %d bytes after an ordinary literal; it is kept for the next", cap(d.scratch))
	}
	fields, err := d.Decode(nil, indexed(30_000))
	if err != nil || len(fields) != 1 || len(fields[0].Value) != 30_000 {
		t.Fatalf("witness: %d fields, %v", len(fields), err)
	}
	if n := cap(d.scratch); n > hpackScratchKept {
		t.Errorf("the decoder keeps %d bytes after a 30000-byte literal, over %d", n, hpackScratchKept)
	}
}

func TestH2LetsGoOfALargeDiscardedBlock(t *testing.T) {
	d := newHPACKDecoder(4096, 64<<10)
	decoded := func(n int) []Header {
		fields, err := d.Decode(nil, bytes.Repeat([]byte{0x82}, n)) // :method GET, indexed
		if err != nil || len(fields) != n {
			t.Fatalf("witness: %d fields, %v", len(fields), err)
		}
		return fields
	}
	s := &h2Conn{}
	s.keepDiscard(decoded(8))
	if cap(s.discard) < 8 {
		t.Fatalf("witness: room for %d fields is kept after an ordinary block", cap(s.discard))
	}
	s.keepDiscard(decoded(700))
	if n := cap(s.discard); n > h2DiscardKept {
		t.Errorf("the connection keeps room for %d fields after a 700-field block, over %d", n, h2DiscardKept)
	}
}

// A delivery of the control stream leaves nothing in the frame scratch: each
// Payload is a view of that delivery, which would stay reachable until the
// connection's next parse.
func TestTheControlStreamLeavesNothingInTheFrameScratch(t *testing.T) {
	a := testAssembler(Config{})
	open := append(uniOpen(h3StreamControl), settingsFrame(h3SettingMaxFieldSection, 4096)...)
	if _, _, _, err := a.Frames([]quic.Frame{streamFrame(2, open, false)}); err != nil {
		t.Fatal(err)
	}
	if cap(a.frames) == 0 {
		t.Fatal("witness: the delivery went through no frame scratch")
	}
	for i, f := range a.frames[:cap(a.frames)] {
		if f.Payload != nil {
			t.Errorf("entry %d of the frame scratch holds %d bytes of the control stream", i, cap(f.Payload))
		}
	}
}
