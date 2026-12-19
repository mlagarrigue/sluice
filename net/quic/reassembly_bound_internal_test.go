package quic

import (
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"
	"weak"
)

// The fragment bound of the reassembly (reassembly.go) closes the
// connection with INTERNAL_ERROR stated as such — a transportError carrying
// the reason — not an error closeCodeFor happens to map there. One-byte
// slivers hold far too little for the bytes-held term to lift the bound
// (one fragment per 64 bytes): the floor of 256 fragments applies, the 257th
// disjoint one-byte run trips it, the 256 before it are kept.
func TestFragmentBoundClosesWithAStatedInternalError(t *testing.T) {
	c, _ := newMigratableServer(t, "frag")
	now := time.Now()
	for i := range 256 {
		if err := c.frames(spaceApplication, streamFrame(nil, 0, uint64(2+2*i), "x", false), now); err != nil {
			t.Fatalf("fragment %d of 256 refused: %v", i+1, err)
		}
	}
	err := c.frames(spaceApplication, streamFrame(nil, 0, 2+2*256, "x", false), now)
	te, ok := errors.AsType[*transportError](err)
	if !ok {
		t.Fatalf("the 257th fragment gave %v (%T), want a *transportError with the code stated", err, err)
	}
	if te.code != transportInternalError {
		t.Errorf("code = %#x, want INTERNAL_ERROR (%#x)", te.code, transportInternalError)
	}
	if !strings.Contains(err.Error(), "fragments") {
		t.Errorf("reason = %q, want it to name the fragment bound", err)
	}
}

// A conformant sender whose STREAM frames carry 100 bytes each — small
// writes sent as they come — loses every other packet of a flight: 257
// holes, one before each run of 100 bytes, 25,700 bytes parked, far under
// the stream window granted. Fragmenting is the network's doing here, not
// the peer's, and the connection stays open. Until 2026-12-19 the bound was
// one fragment per 1024 bytes held, with a floor of 256: the 257th run
// closed the connection with INTERNAL_ERROR.
func TestSmallPacketsWithEveryOtherOneLostStayWithinTheFragmentBound(t *testing.T) {
	c, _ := newMigratableServer(t, "smallpkts")
	c.mu.Lock()
	window := c.params.InitialMaxStreamDataBidiRemote
	c.mu.Unlock()
	const run, runs = 100, 257
	if end := uint64(2*run*runs + run); end > window {
		t.Fatalf("setup: the flight ends at %d, past the %d-byte window granted", end, window)
	}
	data := strings.Repeat("x", run)
	now := time.Now()
	for i := range runs {
		// Packet 2i is lost, packet 2i+1 arrives: a hole before each run.
		off := uint64((2*i + 1) * run)
		if err := c.frames(spaceApplication, streamFrame(nil, 0, off, data, false), now); err != nil {
			t.Fatalf("run %d of %d (offset %d, %d bytes parked before it): %v", i+1, runs, off, i*run, err)
		}
	}
}

// parkAtTheCeiling parks reassemblyChunkCeiling-1 disjoint runs, a hole of
// one byte in front of the first.
func parkAtTheCeiling(tb testing.TB) *reassembly {
	tb.Helper()
	const run = reassemblyChunkBytes + 1 // one chunk per reassemblyChunkBytes held keeps the ceiling reachable
	r := &reassembly{}
	off := uint64(2)
	for i := range reassemblyChunkCeiling - 1 {
		if err := r.add(off, make([]byte, run)); err != nil {
			tb.Fatalf("filing run %d: %v", i, err)
		}
		off += run + 1 // a one-byte hole in between: the runs never touch
	}
	return r
}

// At the chunk ceiling, a byte filed in front of every parked run moves all
// of them one slot: the move stays within reassemblyMoveBound, which the
// comment on the ceiling states. A slot grown past 64 bytes doubles it.
func TestAHeadInsertAtTheCeilingMovesWithinItsBound(t *testing.T) {
	r := parkAtTheCeiling(t)
	if got := len(r.chunks); got != reassemblyChunkCeiling-1 {
		t.Fatalf("precondition: %d chunks parked, want %d", got, reassemblyChunkCeiling-1)
	}
	if err := r.add(0, []byte{1}); err != nil {
		t.Fatalf("a byte filed at the head was refused: %v", err)
	}
	if got := len(r.chunks); got != reassemblyChunkCeiling {
		t.Fatalf("%d chunks after the head insert, want %d", got, reassemblyChunkCeiling)
	}
	if moved := (len(r.chunks) - 1) * int(unsafe.Sizeof(rchunk{})); moved > reassemblyMoveBound {
		t.Errorf("one byte filed at the head moved %d bytes of slots (%d a slot), over the %d the ceiling is set for",
			moved, unsafe.Sizeof(rchunk{}), reassemblyMoveBound)
	}
}

// BenchmarkReassemblyHeadInsertAtTheCeiling is the move the chunk ceiling
// bounds: a byte filed in front of every parked run shifts all of them one
// slot, and the byte that fills the hole behind it, merging the two, shifts
// them back. The second shift is done here by hand, the run restored.
func BenchmarkReassemblyHeadInsertAtTheCeiling(b *testing.B) {
	r := parkAtTheCeiling(b)
	for b.Loop() {
		if err := r.add(0, []byte{1}); err != nil {
			b.Fatal(err)
		}
		r.chunks = append(r.chunks[:0], r.chunks[1:]...)
		r.held--
	}
	if len(r.chunks) != reassemblyChunkCeiling-1 {
		b.Fatalf("%d chunks at the end, want %d", len(r.chunks), reassemblyChunkCeiling-1)
	}
}

// A table grown to park 64-byte runs behind one-byte holes across the
// default stream window — and on until its array is full, so that the array
// is all table — then drained, every hole filled or all but a few, lets
// its peak array go. Two oracles: the array the table keeps, the slots
// popped off its front (dead) and those ahead of it (cap), is at most four
// times the chunks it holds or four times the floor (trim); and a weak
// pointer to the peak array's first slot is cleared by a collection, which
// does not depend on dead being counted right. Popping chunks off the front
// by reslicing kept the peak array, 5,248 slots of 64 bytes here, reachable
// for as long as the stream lived, on every stream; 100 drained streams
// kept some 33 MB. A table whose array never passed four times the floor,
// which trim does not compact, still lets it go once drained empty.
func TestADrainedTableLetsItsSlotArrayGo(t *testing.T) {
	const window, run = 1 << 18, 64
	fill := func(t *testing.T, r *reassembly, hole int) {
		t.Helper()
		if _, err := r.addThenTake(uint64(hole*(run+1)), []byte{1}, nil); err != nil {
			t.Fatalf("filling hole %d: %v", hole, err)
		}
	}
	for _, tc := range []struct {
		name      string
		first     int  // the first hole filled
		kept      int  // the holes left unfilled at the end
		backwards bool // filled from the last to the first
		left      int  // the chunks left once they are filled
		small     bool // parked to an array under four times the floor, not across the window
	}{
		{"every hole, front to back", 0, 0, false, 0, false},
		{"all but the last hole, front to back", 0, 1, false, 1, false},
		{"all but the last 128 holes, front to back", 0, 128, false, 128, false},
		{"all but the first hole, back to front", 1, 0, true, 1, false},
		{"every hole of a table under four times the floor", 0, 0, false, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &reassembly{}
			data := make([]byte, run)
			holes := 0
			span := uint64(window)
			if tc.small {
				span = (reassemblyChunkFloor + reassemblyChunkFloor/4) * (run + 1)
			}
			for off := uint64(1); off+run <= span || len(r.chunks) < cap(r.chunks); off += run + 1 {
				if err := r.add(off, data); err != nil {
					t.Fatalf("parking run %d: %v", holes+1, err)
				}
				holes++
			}
			peak := cap(r.chunks)
			if tc.small != (peak <= 4*reassemblyChunkFloor) {
				t.Fatalf("setup: an array of %d slots at the peak, under %d slots: %v, want %v", peak, 4*reassemblyChunkFloor, !tc.small, tc.small)
			}
			peakArray := weak.Make(&r.chunks[:1][0])
			last := holes - tc.kept
			for k := range last - tc.first {
				h := tc.first + k
				if tc.backwards {
					h = last - 1 - k
				}
				fill(t, r, h)
			}
			n := len(r.chunks)
			if n != tc.left {
				t.Fatalf("setup: %d chunks left, want %d", n, tc.left)
			}
			if array, limit := r.dead+cap(r.chunks), 4*max(n, reassemblyChunkFloor); array > limit {
				t.Errorf("%d chunks left in an array of %d slots (%d at the peak), want at most %d", n, array, peak, limit)
			}
			runtime.GC()
			runtime.GC()
			if peakArray.Value() != nil {
				t.Errorf("%d chunks left, and the peak array of %d slots is still reachable", n, peak)
			}
			runtime.KeepAlive(r)
		})
	}
}

// A lossy stream at a steady state: one hole opened behind the last parked
// run and the one at the front filled, cycle after cycle, the table holding
// n chunks throughout. Compacting the table back to its length as soon as
// its array was twice that, the factor append grows it by, moved it on
// nearly every cycle: the clone left no room, the next run appended
// reallocated, and the pop that followed found the array twice the table
// again — 26 KB a cycle at n = 383, where a cycle's own allocations, the
// run parked and the bytes delivered, are a few hundred bytes.
func TestALossyStreamAtASteadyStateKeepsItsTable(t *testing.T) {
	const run, n, cycles = 64, 383, 400
	r := &reassembly{}
	data := make([]byte, run)
	tail := uint64(1)
	for range n {
		if err := r.add(tail, data); err != nil {
			t.Fatal(err)
		}
		tail += run + 1
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range cycles {
		if _, err := r.addThenTake(tail, data, nil); err != nil {
			t.Fatal(err)
		}
		tail += run + 1
		if _, err := r.addThenTake(r.consumed, []byte{1}, nil); err != nil {
			t.Fatal(err)
		}
	}
	runtime.ReadMemStats(&after)
	if len(r.chunks) != n {
		t.Fatalf("setup: %d chunks after the cycles, want %d", len(r.chunks), n)
	}
	if per := (after.TotalAlloc - before.TotalAlloc) / cycles; per > 1024 {
		t.Errorf("%d bytes allocated a cycle with %d chunks parked, want at most 1024: the table moves on every cycle", per, n)
	}
}
