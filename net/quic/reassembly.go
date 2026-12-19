package quic

import (
	"fmt"
	"slices"
	"sort"
)

// Interval reassembly for one byte stream. STREAM frames arrive with
// offsets (CRYPTO frames too), and real peers
// overlap them as a matter of course: a retransmission covers what an ACK
// had not confirmed, which the original delivery may since have made partly
// stale. A reassembler that only accepts exact-offset chunks parks such a
// frame forever and the stream wedges with its bytes already in hand.
//
// The rules: everything at or below what was already delivered is dropped,
// overlaps merge with what is held, and the first bytes seen for an offset
// win — a peer whose retransmissions disagree with themselves is not one to
// take corrections from. Bytes held are the caller's to bound (flow control
// does exactly that for streams); the chunk *count* is bounded here, because
// a peer sending one byte per frame pays its own bandwidth but would
// otherwise choose this endpoint's bookkeeping overhead.

// The chunk bound grows with the bytes held. A conformant sender leaves a
// hole per packet lost ahead of packets that arrived, and a drop-tail queue
// that overflows under a window-doubling sender loses every other packet of
// a round: measured on the DeepBuffer path under Reno, a 1.4 MB flight left
// 257 holes, each between full packets — a fixed bound of 256 closed a
// healthy connection. Nor are the packets always full: a sender that writes
// a hundred bytes at a time, as they come, leaves the same holes between
// runs of a hundred bytes. So the bound is one chunk per reassemblyChunkBytes
// held, the size of the slot a chunk takes in the table (on a 64-bit
// platform). A chunk is only ever added against the bound at the size the
// table holds then, and the bytes held may fall afterwards — a large chunk
// at the front delivered, slivers left behind it — so the chunks number at
// most max(peak held / 64, floor): their slots cost no more than the most
// bytes the stream has parked or, under the floor, 16 KiB — its window at
// most — and the array they sit in, which append grows ahead of them and
// trim lets go of, four times that. A sender whose frames carry 64 bytes or
// more is held up to the ceiling however many packets it loses. The floor
// is for a stream that holds little — hundreds of disjoint slivers of a few
// bytes is a peer working at it — and the ceiling is there because every
// insert moves the slice's tail: it caps that move at reassemblyMoveBound, a
// mebibyte of 64-byte slots, which BenchmarkReassemblyHeadInsertAtTheCeiling
// measures at a few microseconds. Reaching it takes a mebibyte parked behind
// a gap, a stream window of that size; at the default window of 256 KiB the
// table stays under 4,096 chunks.
const (
	reassemblyChunkFloor   = 256
	reassemblyChunkCeiling = 1 << 14
	reassemblyChunkBytes   = 64
	reassemblyMoveBound    = 1 << 20
)

type rchunk struct {
	off  uint64
	data []byte
	// buf is data's allocation from its start, and head the room in it
	// before data[0]: data is buf[head:]. The room is zero until bytes land
	// in front of the chunk (see prepend).
	buf  []byte
	head int
}

func (c rchunk) end() uint64 { return c.off + uint64(len(c.data)) }

// newChunk parks a copy of p at off: frames borrow their packet's buffer,
// and parked bytes outlive the packet.
func newChunk(off uint64, p []byte) rchunk {
	b := append([]byte(nil), p...)
	return rchunk{off: off, data: b, buf: b}
}

// appendRight extends c with p, amortised O(len(p)) as append is.
func (c *rchunk) appendRight(p []byte) {
	c.buf = append(c.buf, p...)
	c.data = c.buf[c.head:]
}

// prepend extends c leftward with p, into the room kept in front of its
// data. With too little room the chunk moves to an allocation with room in
// front for p and half of what is parked, so frames walking backwards from a
// run cost amortised O(len(p)) each, as appendRight's growth does on the
// right, and a chunk holds at most half again what it carries; rebuilding
// the run around each one would copy everything parked.
func (c *rchunk) prepend(p []byte) {
	if c.head < len(p) {
		room := len(p) + len(c.data)/2
		nb := make([]byte, room+len(c.data))
		copy(nb[room:], c.data)
		c.buf, c.head = nb, room
	}
	c.head -= len(p)
	copy(c.buf[c.head:], p)
	c.data = c.buf[c.head:]
	c.off -= uint64(len(p))
}

// reassembly holds out-of-order bytes until the gap before them fills.
// The zero value is ready to use.
//
// It is the one reassembler of this package, with one set of rules (fresh)
// and two ways to park what arrives ahead of the gap, chosen by the entry
// point: a stream's bytes (addThenTake) park in a table of chunks, which
// costs what is parked and needs the fragment bound above; CRYPTO bytes
// (addThenTakeWithin) park in a ring the size of the window still to
// fill, which costs the window and needs no fragment bound (cryptobuf.go).
// Flow control bounds a stream's window but not what one byte at its far
// end would make a ring allocate — a window per stream, past MaxData — and
// CRYPTO has no flow control but a small window, which a table cut a byte
// per frame would cost quadratically. A reassembly uses one of the two.
type reassembly struct {
	consumed uint64 // how far the delivered prefix reaches
	held     int    // bytes parked, kept so callers can observe the cost
	chunks   []rchunk
	// dead counts the slots in front of chunks[0] in its backing array:
	// takeReady pops chunks off the front by reslicing, and the slots it
	// leaves behind stay allocated, invisible to cap, until the array goes
	// (see trim).
	dead int
	// ring and have are the CRYPTO storage: ring is a power of two long,
	// offset o lives in ring[o&(len(ring)-1)], and bit i of have says
	// ring[i] holds a parked byte.
	ring []byte
	have []uint64
}

// release drops everything parked, keeping where the delivered prefix
// ends: the stream was reset, or the space's keys are gone, and nothing
// parked will be delivered.
func (r *reassembly) release() {
	r.chunks, r.ring, r.have, r.held, r.dead = nil, nil, nil, 0, 0
}

// fresh is the rule every arrival meets first, in either storage: bytes at
// or below the delivered prefix are dropped, and what is left starts at
// the prefix at the earliest. ok is false when nothing is left.
func (r *reassembly) fresh(off uint64, data []byte) (at uint64, rest []byte, ok bool) {
	end := off + uint64(len(data)) // offsets are below 2^62 (frame.go)
	if end <= r.consumed || len(data) == 0 {
		return off, nil, false // entirely stale, or nothing
	}
	if off < r.consumed {
		data = data[r.consumed-off:]
		off = r.consumed
	}
	return off, data, true
}

// chunkLimit is how many chunks r may hold at its current size.
func (r *reassembly) chunkLimit() int {
	return min(max(r.held/reassemblyChunkBytes, reassemblyChunkFloor), reassemblyChunkCeiling)
}

// addThenTake files bytes at an offset and appends whatever is now
// contiguous with the delivered prefix to dst. In the common case — bytes
// arriving in order, nothing parked — the parked copy is skipped entirely
// and the delta comes straight off the frame.
func (r *reassembly) addThenTake(off uint64, data, dst []byte) ([]byte, error) {
	off, data, ok := r.fresh(off, data)
	if !ok {
		return dst, nil
	}
	end := off + uint64(len(data))
	if off == r.consumed && (len(r.chunks) == 0 || r.chunks[0].off >= end) {
		dst = append(dst, data...)
		r.consumed = end
		// The bytes may have landed flush against a parked chunk, which is
		// now contiguous too.
		return r.takeReady(dst), nil
	}
	if err := r.add(off, data); err != nil {
		return dst, err
	}
	return r.takeReady(dst), nil
}

// add files bytes at an offset, copying what it keeps — frames borrow their
// packet's buffer, and parked bytes outlive the packet.
func (r *reassembly) add(off uint64, data []byte) error {
	off, data, ok := r.fresh(off, data)
	if !ok {
		return nil
	}
	end := off + uint64(len(data))

	// The window [i, j) of chunks the new bytes touch or overlap. Touching
	// counts: adjacent runs merge, which is what keeps the chunk count a
	// measure of gaps rather than of arrivals. Chunks are sorted, disjoint
	// and non-touching, so both bounds are binary searches.
	i := sort.Search(len(r.chunks), func(k int) bool { return r.chunks[k].end() >= off })
	j := i + sort.Search(len(r.chunks)-i, func(k int) bool { return r.chunks[i+k].off > end })

	if i == j { // touches nothing: a new hole's worth of bytes
		if len(r.chunks) == cap(r.chunks) {
			r.dead = 0 // append moves the chunks to a new array, with no dead slots
		}
		r.chunks = append(r.chunks, rchunk{})
		copy(r.chunks[i+1:], r.chunks[i:])
		r.chunks[i] = newChunk(off, data)
		r.held += len(data)
	} else if c := &r.chunks[i]; j == i+1 && off >= c.off {
		// One chunk, extended (if at all) only to the right: the shape of
		// in-order bytes queuing behind a hole, kept off merge's general
		// path. Growing it in place is amortised O(len(data)); rebuilding it
		// per frame would be a full copy of everything parked, quadratic in
		// the bytes behind the gap.
		if ce := c.end(); end > ce {
			c.appendRight(data[ce-off:])
			r.held += int(end - ce) //nolint:gosec // G115: bounded by len(data)
		}
	} else {
		r.merge(i, j, off, data)
	}

	if limit := r.chunkLimit(); len(r.chunks) > limit {
		// The chunk above is already inserted — r.chunks and r.held both
		// reflect it — before this is checked. Harmless today: every caller
		// closes the connection on this error, so the state this leaves
		// behind is never read again. Reusing a reassembly instance past a
		// returned error would need this re-examined.
		// Closed with INTERNAL_ERROR, stated rather than defaulted to: the
		// bound is this end refusing a bookkeeping cost the peer imposes,
		// not a violation on the peer's part — fragmenting is legal — and
		// RFC 9000 §20.1 offers no other code for "cannot continue". No
		// reason phrase goes with it (close.go writes none, by choice); the
		// error is this end's close error. Written up in
		// docs/reference/quic.md and ADR 0015. CRYPTO data parks in the
		// ring instead (addThenTakeWithin), which has no fragment bound.
		return &transportError{
			code: transportInternalError,
			err:  fmt.Errorf("%w: stream bytes parked in over %d fragments", ErrQUIC, limit),
		}
	}
	return nil
}

// merge files data at off into the chunks [i, j) it touches or overlaps, which
// become one. The result grows out of the largest of them, in place —
// prepend on the left, appendRight on the right — so the work is the size of
// everything but that chunk: rebuilding the run around each frame would copy
// all of it, which a peer could ask for with one byte in front of a parked
// run, or with a one-byte hole opened before it and filled, two frames at a
// time. Held bytes win over the new ones where they disagree; see the package
// comment on peers that contradict themselves.
func (r *reassembly) merge(i, j int, off uint64, data []byte) {
	end := off + uint64(len(data))
	big := i
	for k := i + 1; k < j; k++ {
		if len(r.chunks[k].data) > len(r.chunks[big].data) {
			big = k
		}
	}
	lo, hi := min(off, r.chunks[i].off), max(end, r.chunks[j-1].end())
	b := r.chunks[big]
	bOff, bEnd := b.off, b.end()
	for _, c := range r.chunks[i:j] {
		r.held -= len(c.data)
	}
	if lo < bOff {
		var left []byte
		if j == i+1 {
			left = data[:bOff-off] // nothing else lies in front of the one chunk
		} else {
			left = make([]byte, bOff-lo)
			if off < bOff {
				copy(left[off-lo:], data[:min(end, bOff)-off])
			}
			for _, c := range r.chunks[i:big] {
				copy(left[c.off-lo:], c.data)
			}
		}
		b.prepend(left)
	}
	if hi > bEnd {
		var right []byte
		if j == i+1 {
			right = data[bEnd-off:] // in-order bytes queuing behind a hole
		} else {
			right = make([]byte, hi-bEnd)
			if end > bEnd {
				from := max(off, bEnd)
				copy(right[from-bEnd:], data[from-off:])
			}
			for _, c := range r.chunks[big+1 : j] {
				copy(right[c.off-bEnd:], c.data)
			}
		}
		b.appendRight(right)
	}
	r.chunks[i] = b
	if j > i+1 {
		n := len(r.chunks)
		r.chunks = append(r.chunks[:i+1], r.chunks[j:]...)
		// The tail beyond the new length still holds the merged chunks' data
		// pointers, which the backing array would keep reachable.
		clear(r.chunks[len(r.chunks):n])
	}
	r.held += int(hi - lo) //nolint:gosec // G115: bounded by the bytes held and the frame
}

// takeReady appends the newly contiguous prefix to dst and advances past it.
func (r *reassembly) takeReady(dst []byte) []byte {
	for len(r.chunks) > 0 && r.chunks[0].off <= r.consumed {
		c := r.chunks[0]
		if c.end() > r.consumed {
			dst = append(dst, c.data[r.consumed-c.off:]...)
			r.consumed = c.end()
		}
		r.held -= len(c.data)
		// Zero the popped slot: the backing array would otherwise keep the
		// chunk's data reachable.
		r.chunks[0] = rchunk{}
		r.chunks = r.chunks[1:]
		r.dead++
	}
	r.trim()
	return dst
}

// trim lets the slot array go once the table has shrunk well below it. The
// array grows to the table's peak — up to one slot per 64 bytes the stream
// window allows, 4,096 at the default window, 256 KiB — and pops off the
// front (takeReady) and merges (merge) shrink the table without shrinking
// the array: kept, the peak would stay allocated for the life of the
// stream, on every stream. So a table drained empty drops its array, and
// one that occupies under a quarter of its array, past four times the
// floor, moves to an array its own size. Four is twice the most append
// grows an array by: an array just allocated, by append or by a move, is
// at most twice its table, so a move follows the removal of at least half
// that table, by pops or merges, and its cost is amortised over them. At a
// factor of two, the array append had just doubled was moved back by the
// next pop, and a lossy stream at a steady state — a hole filled at the
// front, one opened at the back — moved its table on every cycle. A table
// of bytes arriving in order has no array and costs one test.
func (r *reassembly) trim() {
	n := len(r.chunks)
	switch {
	case cap(r.chunks) == 0 && r.dead == 0:
	case n == 0:
		r.chunks, r.dead = nil, 0
	case r.dead+cap(r.chunks) > 4*max(n, reassemblyChunkFloor):
		r.chunks, r.dead = slices.Clone(r.chunks), 0
	}
}
