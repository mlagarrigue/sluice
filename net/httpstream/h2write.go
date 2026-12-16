package httpstream

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// The write side of an HTTP/2 connection.
//
// It is one goroutine and it is the only one that touches the socket for
// writing. That is the whole of its contract: frames arrive from the read
// goroutine (control) and from the handler goroutine (responses), and they
// leave in whole frames, in the order this scheduler chose.
//
// # Why it exists
//
// Were everything to run on the goroutine that reads the socket — framing,
// the handler, and streamed response bodies — two consequences would follow,
// both connection-fatal. A streamed response could only spend the
// flow-control credit granted before it started, because the goroutine that
// would read the WINDOW_UPDATE would be the one blocked writing; past 65535
// bytes it would give up and take the connection with it. And while a
// handler ran, the connection would be deaf: no PING answered, no SETTINGS
// ACKed, no RST_STREAM seen — a peer that uses PING for liveness kills a
// connection that goes quiet.
//
// Splitting the write side off answers both. Waiting for credit is a wait
// on a condition variable that the read goroutine signals, and control frames
// go out while a response is stalled because they are a separate queue that
// jumps ahead of the data.
//
// # The scheduling policy, stated
//
// Round-robin over the streams that have data queued, one frame each per pass,
// repeated until the round's byte budget ([AdvancedConfig.MaxWriteBufferBytes]) is
// spent or nothing can progress. One stream alone therefore gets the whole
// budget and pays one syscall for it; eight streams share it evenly and none
// is starved by a large neighbour. No priorities: RFC 9113 deprecated the
// scheme and RFC 9218's replacement is not implemented here, which is a choice
// rather than an omission — see ADR 0008.
//
// The buffered bodies of every batch the writer holds interleave: a batch is
// queued whole and the responder moves on to the next without waiting for the
// wire, so a stream waiting for its window holds nobody else behind it. A
// streamed body does not interleave with another streamed body: its producer is
// pulled by the responder, one at a time, and a batch's buffers may not be
// retained past the call that received them (the architecture's S14). The ADR
// records that trade and what would reverse it.

// errStreamGone reports a stream that ended — reset by the peer, or given up
// on — while a response for it was still queued. It is not a connection
// failure: the response is dropped and the connection carries on.
var errStreamGone = errors.New("httpstream: the stream ended before its response was written")

// errWriteStalled reports a stream the peer never granted credit for. It is
// bounded by [Config.WriteTimeout] rather than waited on forever, which is
// what keeps a shutdown from hanging on a peer that stopped reading.
var errWriteStalled = errors.New("httpstream: the peer granted no window before the write timeout")

// h2Job is one stream's contribution to the write queue: a framed head that
// needs no credit, and a payload that does.
//
// For a job [h2Writer.deliver] queues, head and data are borrowed from the
// batch that queued it, an [h2Sent], and stay valid until every job of the
// batch reports done — which is when the writer hands the batch back for
// reuse. For a streamed body's job ([h2Writer.extend]) data
// is the job's own buffer, grown under the lock while the job is still queued,
// so that the producer runs ahead of the socket by at most one round's budget
// and the batches that arrive during a write leave together in the next one.
type h2Job struct {
	id uint32

	// batch is the deliver call's batch this job belongs to, nil for a
	// streamed body's job.
	batch *h2Sent

	// queued is true while the job sits in h2Writer.jobs: the one state in
	// which more data may be appended to it. It is cleared wherever a job
	// leaves the queue — framed whole, dropped, expired or failed.
	queued bool

	// head is already framed: HEADERS and whatever CONTINUATION frames the
	// block needed. RFC 9113 §6.9 flow-controls DATA and nothing else, so it
	// goes out on the first pass whatever the window says.
	head []byte

	data []byte
	off  int
	end  bool // END_STREAM rides on the last DATA frame, or on tail

	// tail, when set, is the trailer section, framed: HEADERS and
	// CONTINUATION frames carrying END_STREAM, written once data is. Like
	// head it needs no credit.
	tail []byte

	// closes says the stream is over once this job is written, whether the
	// flag went out on a DATA frame or on the head. It is what releases the
	// send window, and it is not the same question as end: a response with no
	// body carries END_STREAM on its HEADERS and never emits a DATA frame at
	// all.
	closes bool

	// resetAfter follows the job's last frame with RST_STREAM(NO_ERROR): the
	// request's streamed body was left unread, and RFC 9113 §8.1 lets a
	// server that has sent a complete response stop a request it will not
	// read that way. Set only on a job that closes its stream.
	resetAfter bool

	headSent bool
	endSent  bool

	// deadline bounds the wait for credit, not the response. It is refreshed
	// when the head goes out and then each time the job has written
	// [AdvancedConfig.WriteProgressBytes] since the last refresh — progress counts in
	// bytes, not in writes, since a peer that grants one byte per timeout
	// would otherwise hold the stream open forever (data dribble,
	// CVE-2019-9511). written is that count.
	deadline time.Time
	written  int

	done bool
	err  error

	// notify, when set, is told the job's outcome as it leaves the writer's
	// hands: the head of a streamed answer, whose goroutine waits on it
	// after the batch holding the job may have gone back to the free list
	// and been framed into again (see [h2HeadOutcome]).
	notify *h2HeadOutcome
}

// h2HeadOutcome is what became of a streamed answer's head job, kept outside
// the job. The job lives in its batch's h2Sent, which the writer hands back
// for reuse once every job of it is done, and the responder no longer waits
// for a streamed answer before framing its next batch: a goroutine still
// waiting on the job itself could read a job rewritten for another stream.
// Written by settle, read by awaitHead, both under the writer's lock.
type h2HeadOutcome struct {
	done bool
	err  error
}

// h2Sent is one batch of buffered answers on its way out: the heads framed
// into out, and the jobs that point into it and into the bodies. It is the
// writer's from deliver until every job has left its hands, then goes back on
// the writer's free list for the responder to frame its next batch into.
//
// What the free list holds is bounded by what can be unanswered at once: a
// batch is out as long as one of its streams is, and the streams are bounded
// by [Config.MaxConcurrentStreams].
type h2Sent struct {
	out  []byte
	jobs []h2Job
	left int // jobs not yet done
}

func (j *h2Job) complete() bool {
	return j.headSent && j.off == len(j.data) && (!j.end || j.endSent)
}

type h2Writer struct {
	conn net.Conn
	cfg  Config

	// cond is what the producers, the head and pair waits and the reader
	// at the control bound wait on: the writer's progress (a round written,
	// a job settled) and its end. work is the writer's own wait, for
	// something to write: a control frame, credit, a job or more of one.
	// Apart, a PING, SETTINGS or WINDOW_UPDATE wakes the writer alone, where
	// one condition woke every producer parked on a full job as well — a
	// thousand of them for a frame that concerns none.
	mu   sync.Mutex
	cond *sync.Cond
	work *sync.Cond
	done chan struct{}

	// ctrl holds framed control frames — SETTINGS, PING ACK, WINDOW_UPDATE,
	// RST_STREAM, GOAWAY. They are written before any DATA of the same round,
	// which is the point: a PING answered while a response waits for credit
	// is the difference between a connection the peer keeps and one it kills
	// for silence.
	ctrl []byte
	// goAwayLast is the last stream identifier a GOAWAY queued in ctrl has
	// named, 2^31-1 until one is: RFC 9113 §6.8 forbids raising it. Kept
	// here, under mu, because the floor and the queueing must be one step —
	// see goAway.
	goAwayLast uint32

	jobs     []*h2Job // queued response data
	inflight []*h2Job // completed in this round, waiting on the socket write
	turn     int      // round-robin cursor
	out      []byte   // one round's frames, reused
	// expiry is park's stall deadline, one timer re-armed per wakeup rather
	// than one AfterFunc allocated per wakeup — see park for the numbers.
	expiry *time.Timer
	// free holds the batches every job of which is done, for sent to reuse.
	free []*h2Sent
	// answered, when set, is told each time a buffered answer leaves the
	// writer's hands — written, dropped or given up on: that stream is no
	// longer owed anything. Called with the lock held.
	answered func()

	// connWind and windows are the peer's grants, and they live here rather
	// than on the read side because this is the goroutine that spends them.
	// The read goroutine credits them through credit and creditConn.
	connWind int32
	windows  map[uint32]int32
	// ended is the streams whose answer reached END_STREAM and that the
	// reader still remembers; evicted is the streams the reader forgot
	// while their answer was still being written. See responded and evict.
	//
	// The set costs 5% of consume on BenchmarkH2ConsumeLongConn (a
	// connection past MaxConcurrentStreams requests, each answered; paired
	// A/B, ab.sh, SLOWER +4.9% in 2 wins of 19) against a ring of the last
	// 256 answers, which is cheaper because it forgets. The CPU profile
	// says where: three hash operations per stream — the insert when its
	// answer ends (1.7% of the run), the lookup and the delete when the
	// reader forgets it (2.5%) — and evict's lock (under 1%). That is the price
	// of an exact set, spread over pieces each under 2%, which is why no
	// single one can be taken back measurably: one hash instead of two in
	// evict, the evictions handed over once per frame batch instead of
	// once per stream, and a sliding bitmap of the recent identifiers
	// (h2Conn.opened's shape) all measure as noise. The map stays, the
	// simplest exact set. BenchmarkH2Consume, whose rounds never fill the
	// reader's memory, sees no difference.
	ended   map[uint32]struct{}
	evicted map[uint32]struct{}
	initial int32
	// maxFrame is the largest payload a frame leaves with: the peer's
	// SETTINGS_MAX_FRAME_SIZE, capped by setMaxFrame.
	maxFrame int

	// The peer's SETTINGS_HEADER_TABLE_SIZE, and the dynamic table size
	// update the next header block owes it. RFC 7541 §4.2: after the setting
	// changes, the first header block sent MUST open with the smallest size
	// seen since the last block, then the final one if it differs. The
	// encoder never indexes, so its table is always empty and any size is
	// true of it — but a decoder that saw the setting shrink expects the
	// update regardless, and nghttp2 answers its absence with
	// COMPRESSION_ERROR. Decided here, under the lock the ACK is queued
	// under, because the peer applies the setting when it reads the ACK: a
	// head that leaves after the ACK owes the update even if it was framed
	// before the SETTINGS arrived.
	peerTable   uint32
	tableUpdate bool
	tableMin    uint32
	tableFinal  uint32
	tableBlock  []byte // appendTableUpdated's scratch

	stopping bool
	err      error
}

// hpackEncoderTableSize is the most dynamic table this end's encoder ever
// claims: the protocol's initial value. A peer that allows more is not told
// so — nothing would use it.
const hpackEncoderTableSize = 4096

func newH2Writer(c net.Conn, cfg Config) *h2Writer {
	w := &h2Writer{
		conn:       c,
		cfg:        cfg,
		done:       make(chan struct{}),
		windows:    make(map[uint32]int32),
		ended:      make(map[uint32]struct{}),
		evicted:    make(map[uint32]struct{}),
		connWind:   defaultInitialWindow,
		initial:    defaultInitialWindow,
		maxFrame:   defaultMaxFrameSize,
		peerTable:  hpackEncoderTableSize,
		goAwayLast: maxStreamID,
	}
	w.cond = sync.NewCond(&w.mu)
	w.work = sync.NewCond(&w.mu)
	return w
}

// wakeAll wakes the writer and everyone waiting on its progress: what
// settles jobs, fails or stops the writer, or may make work for it. Called
// with mu held.
func (w *h2Writer) wakeAll() {
	w.cond.Broadcast()
	w.work.Signal()
}

// run is the write goroutine. It ends when the connection fails, or when stop
// has been called and everything queued before it has gone out.
func (w *h2Writer) run() {
	defer close(w.done)
	for {
		w.mu.Lock()
		for {
			if w.err != nil {
				w.mu.Unlock()
				return
			}
			if len(w.ctrl) > 0 || w.runnable() {
				// park arms the expiry, and a round that never parks — a
				// control frame waiting at the end of every round, another
				// stream always runnable — would never look at it: a
				// stalled stream would outlive its WriteTimeout for as long
				// as the work lasted. The look costs a pass over the jobs,
				// which the round's fill makes anyway.
				if d, ok := w.earliest(); ok && !time.Now().Before(d) {
					w.expire()
				}
				break
			}
			if w.stopping && len(w.jobs) == 0 {
				w.mu.Unlock()
				return
			}
			w.park()
		}

		ctrlFull := len(w.ctrl) >= w.cfg.Advanced.MaxPendingControlBytes
		w.out = w.out[:0]
		w.out = append(w.out, w.ctrl...)
		w.ctrl = w.ctrl[:0]
		framed := len(w.out)
		w.inflight = w.fill()
		buf := w.out
		// The control queue has room again, so a read goroutine blocked on
		// its bound can carry on reading; a job framed from has room, so its
		// producer can add to it. A round of control frames alone — a PING's
		// answer — leaves the producers parked: each wake-up would cost every
		// one of them a turn for nothing.
		if ctrlFull || len(buf) > framed {
			w.cond.Broadcast()
		}
		w.mu.Unlock()

		err := w.writeAll(buf)

		w.mu.Lock()
		settled := len(w.inflight) > 0
		if err != nil {
			w.setErr(err)
			settled = true
		} else {
			for _, j := range w.inflight {
				w.settle(j, nil)
			}
			w.inflight = nil
		}
		if settled {
			w.cond.Broadcast()
		}
		w.mu.Unlock()
	}
}

// park waits for something to do, under the deadline the earliest stalled job
// imposes.
//
// A job with data and no credit is a peer that granted nothing. Waiting for it
// forever is what would deadlock a shutdown — the read goroutine has stopped,
// so no WINDOW_UPDATE is ever coming — so the wait is bounded by the same
// clock a blocked socket write is bounded by, and the stream is reset when it
// runs out.
// The expiry timer is one per writer, re-armed per wakeup: an AfterFunc
// allocated per wakeup costs 2 allocations (128 B) and about
// 1.6x the time of Reset, which allocates nothing (BenchmarkPark, median of
// ten: 302 ns against 185 ns, 2026-10-04), and a job whose peer
// trickles in its credit parks once per WINDOW_UPDATE. Reset on a timer
// whose function may be running is safe since Go 1.23, and the callback
// re-checks state under the lock anyway.
func (w *h2Writer) park() {
	if d, ok := w.earliest(); ok {
		if w.expiry == nil {
			w.expiry = time.AfterFunc(time.Until(d), func() {
				w.mu.Lock()
				w.expire()
				w.wakeAll()
				w.mu.Unlock()
			})
		} else {
			w.expiry.Reset(time.Until(d))
		}
		defer w.expiry.Stop()
	}
	w.work.Wait()
}

func (w *h2Writer) earliest() (time.Time, bool) {
	var best time.Time
	for _, j := range w.jobs {
		if best.IsZero() || j.deadline.Before(best) {
			best = j.deadline
		}
	}
	return best, !best.IsZero()
}

// expire gives up on jobs the peer never granted credit for, resetting their
// streams so the peer learns the response is not coming.
func (w *h2Writer) expire() {
	now := time.Now()
	kept := w.jobs[:0]
	for _, j := range w.jobs {
		// A job that can write is not stalled, its deadline passed or not:
		// a grant that lands just after the deadline, before this look,
		// is served, and the round's fill weighs its progress. Only a run
		// that does not park can see one here (run).
		if now.Before(j.deadline) || w.canWrite(j) {
			kept = append(kept, j)
			continue
		}
		w.settle(j, fmt.Errorf("%w: stream %d", errWriteStalled, j.id))
		delete(w.windows, j.id)
		delete(w.evicted, j.id)
		// CANCEL rather than a code that blames the peer: it granted less
		// than we wanted, which it is entitled to do, and we are the side
		// that stopped waiting. A frame this end built cannot fail to frame,
		// and a failure here would have nowhere to go anyway — the job it
		// would report on has already been answered.
		_ = w.appendCtrl32(frameRSTStream, j.id, errCancel)
	}
	w.jobs = dropTail(w.jobs, kept)
	w.turn = 0
}

// runnable reports whether any queued job can put a byte on the wire now.
func (w *h2Writer) runnable() bool {
	for _, j := range w.jobs {
		if w.canWrite(j) {
			return true
		}
	}
	return false
}

// canWrite reports whether j can put a byte on the wire now.
func (w *h2Writer) canWrite(j *h2Job) bool {
	if !j.headSent {
		return true
	}
	if len(j.data) == j.off {
		return true // the trailing END_STREAM costs no credit
	}
	return w.connWind > 0 && w.windows[j.id] > 0
}

// fill appends one round of frames to w.out and returns the jobs it finished.
//
// Round-robin, one frame per job per pass, until the byte budget is spent or a
// whole pass writes nothing. The cursor moves by one job per round so that the
// stream which went first this time goes last next time.
func (w *h2Writer) fill() []*h2Job {
	if len(w.jobs) == 0 {
		return nil
	}
	budget := max(w.cfg.Advanced.MaxWriteBufferBytes, w.maxFrame)
	for progress := true; progress && budget > 0; {
		progress = false
		for k := 0; k < len(w.jobs) && budget > 0; k++ {
			j := w.jobs[(w.turn+k)%len(w.jobs)]
			if j.done {
				continue
			}
			n, err := w.emit(j)
			if err != nil {
				w.settle(j, err)
				continue
			}
			if n > 0 {
				progress = true
				budget -= n
			}
		}
	}

	var finished []*h2Job
	kept := w.jobs[:0]
	for _, j := range w.jobs {
		switch {
		case j.done: // failed inside emit; already settled
		case j.complete():
			if j.closes {
				// The stream is over on this side; its window is nobody's to
				// spend now.
				delete(w.windows, j.id)
				w.noteEndedLocked(j.id)
			}
			if j.closes && j.resetAfter {
				// Behind the response's END_STREAM, in the same write. A
				// four-byte payload always frames.
				w.out, _ = appendH2Frame(w.out, h2Frame{Type: frameRSTStream, StreamID: j.id, Payload: []byte{0, 0, 0, errNoError}})
			}
			j.queued = false
			finished = append(finished, j)
		default:
			kept = append(kept, j)
		}
	}
	w.jobs = dropTail(w.jobs, kept)
	if len(w.jobs) > 0 {
		w.turn = (w.turn + 1) % len(w.jobs)
	} else {
		w.turn = 0
	}
	return finished
}

// emit appends at most one frame of j and reports the payload bytes it spent
// from the round's budget.
func (w *h2Writer) emit(j *h2Job) (int, error) {
	if !j.headSent {
		from := len(w.out)
		if w.tableUpdate {
			out, err := w.appendTableUpdated(w.out, j.id, j.head)
			if err != nil {
				return 0, err
			}
			w.out = out
			w.tableUpdate = false
		} else {
			w.out = append(w.out, j.head...)
		}
		j.headSent = true
		j.deadline = time.Now().Add(w.cfg.WriteTimeout)
		return len(w.out) - from, nil
	}
	left := len(j.data) - j.off
	if left == 0 {
		if j.end && !j.endSent && j.tail != nil {
			if w.tableUpdate {
				// A trailer section is a header block like any other, and
				// the first to leave after the setting changed owes the
				// update just as a head would.
				from := len(w.out)
				out, err := w.appendTableUpdated(w.out, j.id, j.tail)
				if err != nil {
					return 0, err
				}
				w.out, j.endSent = out, true
				w.tableUpdate = false
				return len(w.out) - from, nil
			}
			w.out, j.endSent = append(w.out, j.tail...), true
			return len(j.tail), nil
		}
		if j.end && !j.endSent {
			out, err := appendH2Frame(w.out, h2Frame{Type: frameData, Flags: flagEndStream, StreamID: j.id})
			if err != nil {
				return 0, err
			}
			w.out, j.endSent = out, true
		}
		return 0, nil
	}
	n := min(left, w.maxFrame, int(w.connWind), int(w.windows[j.id]))
	if n <= 0 {
		return 0, nil
	}
	var flags byte
	if j.end && j.tail == nil && j.off+n == len(j.data) {
		flags = flagEndStream
	}
	out, err := appendH2Frame(w.out, h2Frame{
		Type: frameData, Flags: flags, StreamID: j.id, Payload: j.data[j.off : j.off+n],
	})
	if err != nil {
		return 0, err
	}
	spent := int32(n) //nolint:gosec // G115: n is the minimum of two int32 windows
	w.out = out
	j.off += n
	j.endSent = j.endSent || flags&flagEndStream != 0
	w.connWind -= spent
	w.windows[j.id] -= spent
	if j.written += n; j.written >= w.cfg.Advanced.WriteProgressBytes {
		j.written = 0
		j.deadline = time.Now().Add(w.cfg.WriteTimeout)
	}
	return n, nil
}

// deliver queues a batch of buffered answers and returns, without waiting
// for the wire.
//
// Waiting would be the connection's backpressure, and a head-of-line block
// too: one stream waiting for its window would hold every later batch
// behind it for up to WriteTimeout, the streams with credit to spare
// included. What bounds a connection is what bounds HTTP/3: one
// unfinished answer per stream the reader admitted,
// [Config.MaxConcurrentStreams] of them at most, since a stream counts
// against that bound until its answer has left the writer's hands (see
// answered). The memory is the same order: MaxConcurrentStreams answers,
// against one batch of up to as many.
//
// It returns an error only when the write side itself failed, which ends the
// connection; every job of b is then settled with it. A per-stream outcome
// is left on the job, where [h2Writer.awaitHead] reads it — that is the whole
// difference between one bad stream and a dead connection.
func (w *h2Writer) deliver(b *h2Sent) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	b.left = len(b.jobs)
	if b.left == 0 {
		w.free = append(w.free, b)
		return w.err
	}
	for i := range b.jobs {
		b.jobs[i].batch = b
	}
	if w.err != nil {
		for i := range b.jobs {
			w.settle(&b.jobs[i], w.err)
		}
		return w.err
	}
	deadline := time.Now().Add(w.cfg.WriteTimeout)
	for i := range b.jobs {
		j := &b.jobs[i]
		if _, alive := w.windows[j.id]; !alive || w.stopping {
			w.settle(j, errStreamGone)
			continue
		}
		j.deadline = deadline
		j.queued = true
		w.jobs = append(w.jobs, j)
	}
	w.wakeAll()
	return nil
}

// awaitHead returns once the head job o watches has left the writer's hands,
// with what became of it: nil when it was written whole.
func (w *h2Writer) awaitHead(o *h2HeadOutcome) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for !o.done {
		if w.err != nil {
			return w.err
		}
		w.cond.Wait()
	}
	return o.err
}

// quiesce returns once neither job of a streamed answer's pair is in the
// writer's hands, or the write side has failed: the pair is then free to go
// to another stream. A pull cut short — a reset stream, a refused batch —
// returns without waiting for the job it last handed over.
func (w *h2Writer) quiesce(jobs *[2]h2Job) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for (!jobs[0].done || !jobs[1].done) && w.err == nil {
		w.cond.Wait()
	}
}

// sent hands the responder a batch to frame its answers into: one the writer
// has finished with, emptied, or a new one.
func (w *h2Writer) sent() *h2Sent {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(w.free)
	if n == 0 {
		return &h2Sent{}
	}
	b := w.free[n-1]
	w.free = w.free[:n-1]
	b.out, b.jobs = b.out[:0], b.jobs[:0]
	return b
}

// settle takes j out of the writer's hands with err as its outcome, nil for
// written whole, once. A buffered answer that closes its stream tells
// answered, and the last job of a batch hands the batch back. Called with
// the lock held.
func (w *h2Writer) settle(j *h2Job, err error) {
	if j.done {
		return
	}
	// err is written only when there is one: a job starts with none, and a
	// nil written here would only reset what an earlier settle left. It is
	// read under the lock, by extend for a streamed body's producer.
	if err != nil {
		j.err = err
	}
	j.done, j.queued = true, false
	if n := j.notify; n != nil {
		n.done, n.err = true, j.err
		j.notify = nil
	}
	b := j.batch
	if b == nil {
		return
	}
	if j.closes && w.answered != nil {
		w.answered()
	}
	b.left--
	if b.left == 0 {
		w.free = append(w.free, b)
	}
}

// shed lets go of what a burst grew, once the connection is idle: a burst
// grows a batch to one job per request and its frame buffer to every head,
// and the free list to one batch per call in flight, and kept at that
// high-water mark an idle connection held some twenty kilobytes more than
// an HTTP/1.1 one after a hundred requests at once. The queue lets go of a
// list a burst grew, and the free list keeps two batches, each no more than
// an ordinary batch needs; the next burst allocates again, once. Nothing is
// touched while a job is queued.
func (w *h2Writer) shed() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.jobs) != 0 {
		return
	}
	if cap(w.jobs) > h2KeptJobs {
		w.jobs = nil
	}
	if len(w.free) > 2 {
		clear(w.free[2:])
		w.free = w.free[:2]
	}
	for _, b := range w.free {
		if cap(b.jobs) > h2KeptJobs {
			b.jobs = nil
		}
		if cap(b.out) > h2KeptOut {
			b.out = nil
		}
	}
}

// dropTail returns kept, the jobs filtered in place out of all, after
// clearing what kept no longer covers. A pointer left there is a pointer
// into a batch's job list: shed lets go of the list, but the stale pointer
// keeps the whole of it reachable, and how many stay depends on how many
// batches a burst was split into — an HTTP/2 connection on a slow runner
// held 50 KB after a hundred requests at once where a fast machine held 42.
func dropTail(all, kept []*h2Job) []*h2Job {
	clear(all[len(kept):])
	return kept
}

// h2KeptJobs and h2KeptOut are what a batch keeps of its job list and frame
// buffer once the connection is idle (see shed).
const (
	h2KeptJobs = 16
	h2KeptOut  = 4 << 10
)

// extend queues data for a streamed body on id and returns the job carrying
// it, without waiting for the wire.
//
// The job still queued from the previous batch, if there is one, takes the
// bytes: they go out in the same round as what it already holds, in one DATA
// frame where the window allows, and the last of them may carry END_STREAM
// when [h2Writer.finish] catches the job in time. Otherwise — the previous
// job is being written, has been written, or was dropped — a new job opens on
// whichever of cur and spare is free. Both are the caller's and alternate:
// one is at most in flight while the other is queued, so the one not in use
// is always done by the time it is needed, and its buffer can be reused.
//
// The only wait is for room: a queued job holding one round's budget or more
// of unframed bytes ([AdvancedConfig.MaxWriteBufferBytes]) is a peer that reads
// slower than the producer yields, and the producer then runs at the window's
// pace, bounded by the same deadline every stalled job has. This is the whole
// difference between a batch on HTTP/2 and on HTTP/3 before it: the streamed
// path returned once the bytes were on the wire, so three batches of eight
// bytes cost three writes, six goroutine hand-offs and three TCP segments the
// client woke on one at a time — about 70 µs each against a loopback —
// where quic-go's Stream.Write copies, returns, and lets the send loop pack
// what has accumulated into one packet.
//
// What such a job has already framed is let go as the job grows, so its
// buffer stays within a few rounds' budget however long it stays queued.
//
// The outcome of a job that left the queue is the error extend returns, read
// from the job under the lock: the stream is gone and the pull should stop.
// The caller does not read the job's own outcome, which settle writes, with
// the lock held, when the connection fails.
func (w *h2Writer) extend(id uint32, cur, spare *h2Job, data []byte) (*h2Job, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for cur != nil && cur.queued {
		if w.err != nil {
			return cur, w.err
		}
		if len(cur.data)-cur.off < w.cfg.Advanced.MaxWriteBufferBytes {
			if cur.off >= w.cfg.Advanced.MaxWriteBufferBytes {
				// What is framed was copied into the round's frames (emit),
				// so nothing reads it any more: the unframed rest moves to
				// the front. A job a slow reader keeps queued would
				// otherwise hold everything the producer yielded since it
				// opened. Moved once per round's budget framed, it costs at
				// most a copy per byte.
				cur.data = cur.data[:copy(cur.data, cur.data[cur.off:])]
				cur.off = 0
			}
			cur.data = append(cur.data, data...)
			w.work.Signal()
			return cur, nil
		}
		w.cond.Wait()
	}
	if cur != nil && cur.err != nil {
		return cur, cur.err // the stream is over
	}
	j, err := w.claim(id, cur, spare)
	if err == nil {
		err = j.err // a stream that is gone was answered on the job
	}
	if err != nil {
		return j, err
	}
	j.data = append(j.data[:0], data...)
	w.jobs = append(w.jobs, j)
	w.work.Signal()
	return j, nil
}

// claim takes a free job of the pair for a new streamed-body job on id and
// resets it, waiting for a write in progress to release one. Called with the
// lock held. A stream that is gone is answered on the job, as deliver does.
func (w *h2Writer) claim(id uint32, cur, spare *h2Job) (*h2Job, error) {
	j := cur
	if j == nil || !j.done {
		j = spare
	}
	for !j.done {
		if w.err != nil {
			return j, w.err
		}
		w.cond.Wait()
	}
	if w.err != nil {
		return j, w.err
	}
	data := j.data[:0]
	*j = h2Job{id: id, headSent: true, data: data, deadline: time.Now().Add(w.cfg.WriteTimeout)}
	if _, alive := w.windows[id]; !alive || w.stopping {
		w.settle(j, errStreamGone)
		return j, nil
	}
	j.queued = true
	return j, nil
}

// finish ends a streamed body: END_STREAM rides on tail, the framed trailer
// section, when there is one, else on the last DATA frame of the job still
// queued when there is one, and on an empty DATA frame of its own otherwise.
// It returns once the stream's last job has been written — or dropped, which
// is not this connection's failure — so tail is free to reuse then.
func (w *h2Writer) finish(id uint32, cur, spare *h2Job, tail []byte, resetAfter bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	j := cur
	if j != nil && j.queued {
		j.end, j.closes, j.tail, j.resetAfter = true, true, tail, resetAfter
		w.work.Signal()
	} else {
		var err error
		if j, err = w.claim(id, cur, spare); err != nil || j.err != nil {
			return err
		}
		j.end, j.closes, j.tail, j.resetAfter = true, true, tail, resetAfter
		w.jobs = append(w.jobs, j)
		w.work.Signal()
	}
	for !j.done {
		if w.err != nil {
			return w.err
		}
		w.cond.Wait()
	}
	return nil
}

// control queues a control frame, blocking while the queue is at its bound.
//
// Blocking is the design: the read goroutine is the caller — the shutdown's
// first GOAWAY, queued from the drain's own goroutine, is the one exception
// and queues two frames once — and a peer that sends PING faster than this
// end can answer must be made to wait on TCP rather than have its frames
// buffered without limit. It is the S1 bound the project asks for, put where
// the pressure is.
func (w *h2Writer) control(f h2Frame) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.controlLocked(f)
}

// goAway queues a GOAWAY naming last, or the identifier an earlier GOAWAY
// named if that is lower, and code. The floor is read and lowered after the
// wait for room in ctrl and in the same critical section as the queueing:
// with the floor kept apart, the drain's 2^31-1 and the reader's last
// stream, sent from two goroutines, could each pass the floor and then be
// queued in the other order, raising the identifier on the wire (RFC 9113
// §6.8 MUST NOT) — and a wait releases mu, so a floor read before it would
// be stale after it.
func (w *h2Writer) goAway(last, code uint32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.waitCtrlLocked(); err != nil {
		return err
	}
	last = min(last, w.goAwayLast)
	w.goAwayLast = last
	var p [8]byte
	be32put(p[:4], last)
	be32put(p[4:], code)
	if err := w.appendCtrl(h2Frame{Type: frameGoAway, Payload: p[:]}); err != nil {
		return err
	}
	w.work.Signal()
	return nil
}

func (w *h2Writer) controlLocked(f h2Frame) error {
	if err := w.waitCtrlLocked(); err != nil {
		return err
	}
	if err := w.appendCtrl(f); err != nil {
		return err
	}
	w.work.Signal()
	return nil
}

// ackSettings queues the ACK for a peer's SETTINGS and, in the same critical
// section, records what a SETTINGS_HEADER_TABLE_SIZE in it obliges the next
// header block to say. One section, so that no head can leave between the
// ACK and the obligation, in either order. A frame that ends at the size in
// force still owes the block an update when it dipped below it on the way.
func (w *h2Writer) ackSettings(table tableSizes) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.controlLocked(h2Frame{Type: frameSettings, Flags: flagAck}); err != nil {
		return err
	}
	if table.set && (table.last != w.peerTable || table.low < table.last) {
		w.peerTable = table.last
		low := min(table.low, hpackEncoderTableSize)
		if !w.tableUpdate || low < w.tableMin {
			w.tableMin = low
		}
		w.tableFinal = min(table.last, hpackEncoderTableSize)
		w.tableUpdate = true
	}
	return nil
}

// appendTableUpdated appends to dst head, a framed header block on stream
// id — a job's head or its tail — reframed with the dynamic table size
// updates the peer is owed at the front of its block. The borrowed block is
// left as it is; the unframed block is gathered in tableBlock, kept from
// one change of the setting to the next, so that a peer flipping
// HEADER_TABLE_SIZE costs this end no allocation (the godoc of
// Config.Advanced.MaxPendingControlBytes). tableBlock grows to the largest head this
// end sent behind a change, a size the handler sets, not the peer.
func (w *h2Writer) appendTableUpdated(dst []byte, id uint32, head []byte) ([]byte, error) {
	block := w.appendTableUpdate(w.tableBlock[:0])
	var flags byte
	for rest := head; len(rest) >= frameHeaderSize; {
		n := int(rest[0])<<16 | int(rest[1])<<8 | int(rest[2])
		if rest[3] == frameHeaders {
			flags = rest[4] &^ flagEndHeaders
		}
		// appendHead framed these, without padding or priority, so the
		// payload is the block fragment and nothing else.
		block = append(block, rest[frameHeaderSize:frameHeaderSize+n]...)
		rest = rest[frameHeaderSize+n:]
	}
	w.tableBlock = block
	return appendHeaderFrames(dst, id, flags, block, w.maxFrame)
}

// appendTableUpdate writes the dynamic table size updates the peer is owed:
// the minimum the setting passed through, when it went below where it ended,
// then where it ended (RFC 7541 §4.2). The caller clears tableUpdate.
func (w *h2Writer) appendTableUpdate(block []byte) []byte {
	if w.tableMin < w.tableFinal {
		block = appendHPACKInt(block, uint64(w.tableMin), 5, 0x20)
	}
	return appendHPACKInt(block, uint64(w.tableFinal), 5, 0x20)
}

// refuse answers a stream the reader refused with the status and its one
// line of body (see [transportError]) — HEADERS, DATA with END_STREAM —
// then RST_STREAM with code, all in one critical section so that no other
// head lands between them. code is NO_ERROR for a request over a bound
// (RFC 9113 §8.1) and PROTOCOL_ERROR for a malformed one (§8.1.1). head
// marks a request read as a HEAD: its answer states the length and type and
// carries no DATA (RFC 9110 §9.3.2).
//
// The DATA frame spends the connection's credit like any other, and the
// stream's initial window: a peer that has granted less than the line — a
// zero initial window, a connection window spent to the byte — gets the
// head alone with END_STREAM on it, as every refusal was before the body.
// Waiting for credit here would hold the reader, which is the one goroutine
// that would read the WINDOW_UPDATE.
//
// The request never reached the responder, so this is the one head that is
// built outside appendHead; it stays correct for the same reasons that one
// is. Nothing in it is indexed, so the encoder's table — always empty — is
// untouched, and a size update the peer is owed goes out in front of this
// block as it would in front of any other: nghttp2 answers its absence with
// COMPRESSION_ERROR whatever block it is missing from.
func (w *h2Writer) refuse(id uint32, status int, head bool, code uint32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.waitCtrlLocked(); err != nil {
		return err
	}
	res := transportError(status)
	n := int32(len(res.Body)) //nolint:gosec // G115: one line of text
	withBody := head || (w.connWind >= n && w.initial >= n)
	var buf [128]byte // a size update, :status, date and the two content fields fit without the heap
	block := w.bareHeadLocked(buf[:0], status)
	block = appendHPACK(block, "date", dateFor(time.Now()))
	flags := byte(flagEndHeaders | flagEndStream)
	if withBody {
		block = appendHPACK(block, "content-type", res.Headers[0].Value)
		block = appendHPACK(block, "content-length", strconv.Itoa(len(res.Body)))
		if !head {
			flags = flagEndHeaders
		}
	}
	if err := w.appendCtrl(h2Frame{Type: frameHeaders, Flags: flags, StreamID: id, Payload: block}); err != nil {
		return err
	}
	if withBody && !head {
		w.connWind -= n
		if err := w.appendCtrl(h2Frame{Type: frameData, Flags: flagEndStream, StreamID: id, Payload: res.Body}); err != nil {
			return err
		}
	}
	if err := w.appendCtrl32(frameRSTStream, id, code); err != nil {
		return err
	}
	w.wakeAll()
	return nil
}

// interim answers a request head that expects a 100 (Continue) before its
// body, RFC 9110 §10.1.1: the client is waiting for this before it sends
// the body, and this end is waiting for the body. One HEADERS without
// END_STREAM (RFC 9113 §8.1: an interim response precedes the final one on
// the same stream; §8.8.5), :status alone — a 1xx owes no date (§6.6.1 of
// RFC 9110). Queued as control, so that it leaves ahead of the final head
// the responder builds once the body is in, and built like refuse's head.
// fields are a handler's interim fields ([Request.Interim]), checked and
// lowercase already; a block past the peer's frame size is refused rather
// than split into CONTINUATION frames, which the control queue does not
// carry.
func (w *h2Writer) interim(id uint32, status int, fields []Header) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.waitCtrlLocked(); err != nil {
		return err
	}
	if _, alive := w.windows[id]; !alive {
		// The peer reset the stream between the handler's check of its
		// body and this call (forget), or the answer already ended: RFC
		// 9113 §5.1 forbids a frame on a closed stream, and an interim
		// response after the final one means nothing.
		return nil
	}
	var buf [16]byte // a size update and :status fit without the heap
	owed := w.tableUpdate
	block := w.bareHeadLocked(buf[:0], status)
	for _, f := range fields {
		block = appendHPACK(block, f.Name, f.Value)
	}
	if len(block) > w.maxFrame {
		w.tableUpdate = owed // the next head carries it (RFC 7541 §4.2)
		return fmt.Errorf("%w: the interim head takes %d bytes, past the peer's frame size %d", ErrMalformed, len(block), w.maxFrame)
	}
	if err := w.appendCtrl(h2Frame{Type: frameHeaders, Flags: flagEndHeaders, StreamID: id, Payload: block}); err != nil {
		return err
	}
	w.wakeAll()
	return nil
}

// bareHeadLocked starts a head built outside appendHead: the table size
// update the peer is owed, if any, then :status. Nothing in it is indexed,
// so the encoder's table — always empty — is untouched.
func (w *h2Writer) bareHeadLocked(block []byte, status int) []byte {
	if w.tableUpdate {
		block = w.appendTableUpdate(block)
		w.tableUpdate = false
	}
	return appendHPACKStatus(block, status)
}

// waitCtrlLocked blocks while the control queue is at its bound, and reports
// the writer's failure if it has one.
func (w *h2Writer) waitCtrlLocked() error {
	for len(w.ctrl) >= w.cfg.Advanced.MaxPendingControlBytes && w.err == nil && !w.stopping {
		w.cond.Wait()
	}
	return w.err
}

// reset sends RST_STREAM with code on id, unless the stream was forgotten
// already — reset by the peer or finished — in which case RFC 9113 §5.1
// forbids the frame and nothing goes out. Its callers are an answer's late
// failures — a head that cannot be framed, a producer that panicked, missed
// its length or had its trailers refused — on a stream whose answer has not
// ended, so the question is the send window's, as streamGrant asks it:
// exact for every stream, where a ring of the last 64 forgotten let a reset
// through to a stream forgotten longer ago, which a producer pulled on its
// own goroutine (h2Streamer) can outlive.
//
// It forgets the stream too, under the same hold of mu and before the frame
// is queued: reset then forget, in two holds, let a write turn run between
// them, which wrote the control queue — the RST_STREAM — then filled the
// stream's DATA still in jobs, after its reset. Queued first, the frame may
// wait for room (waitCtrlLocked releases mu), and the stream's jobs would
// be there to fill meanwhile.
func (w *h2Writer) reset(id, code uint32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, alive := w.windows[id]
	w.forgetLocked(id)
	if !alive {
		return nil
	}
	var p [4]byte
	be32put(p[:], code)
	return w.controlLocked(h2Frame{Type: frameRSTStream, StreamID: id, Payload: p[:]})
}

// streamGrant sends a WINDOW_UPDATE of inc on stream id from a handler's
// goroutine, unless the stream was forgotten already — the peer's
// RST_STREAM, read on the reader's goroutine after the handler last looked
// at its body. RFC 9113 §6.4: after a RST_STREAM, "the receiver MUST NOT
// send additional frames for that stream, except for PRIORITY". The
// question is asked under w.mu, as reset asks it, so a forget either comes
// first and the grant is dropped, or comes after and the grant is a frame
// that crossed the peer's reset on the wire, which §5.1 has the peer
// ignore. The question is the send window's, which interim asks too: in
// the books from open until the answer ends, is given up, or the stream is
// forgotten, so exact for every stream, where the ring of the last 64
// forgotten streams once let a grant through to one forgotten longer ago. A
// grant is owed to a request body still arriving, and once the answer has
// ended that body has ended too, or its stream is reset behind the answer
// (resetAfter): nothing is lost by asking the window.
func (w *h2Writer) streamGrant(id, inc uint32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, alive := w.windows[id]; !alive {
		return nil
	}
	var p [4]byte
	be32put(p[:], inc)
	return w.controlLocked(h2Frame{Type: frameWindowUpdate, StreamID: id, Payload: p[:]})
}

// control32 and appendCtrl32 queue a control frame whose payload is one
// 32-bit word — RST_STREAM's code, WINDOW_UPDATE's increment — from a stack
// array: AppendFrame copies the payload into ctrl, so nothing needs the heap
// slice a per-frame make would cost.
func (w *h2Writer) control32(typ byte, id, v uint32) error {
	var p [4]byte
	be32put(p[:], v)
	return w.control(h2Frame{Type: typ, StreamID: id, Payload: p[:]})
}

func (w *h2Writer) appendCtrl32(typ byte, id, v uint32) error {
	var p [4]byte
	be32put(p[:], v)
	return w.appendCtrl(h2Frame{Type: typ, StreamID: id, Payload: p[:]})
}

func (w *h2Writer) appendCtrl(f h2Frame) error {
	out, err := appendH2Frame(w.ctrl, f)
	if err != nil {
		return err
	}
	w.ctrl = out
	return nil
}

// open registers a stream's send window at the peer's current
// SETTINGS_INITIAL_WINDOW_SIZE — the current one, not the protocol's default:
// a peer that shrank it before opening this stream expects the smaller one.
func (w *h2Writer) open(id uint32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, known := w.windows[id]; !known {
		w.windows[id] = w.initial
	}
}

// responded reports whether id's answer has been written to its END_STREAM.
// For a stream whose request ended too, that is RFC 9113 §5.1's "closed": the
// reader asks before it resets a late frame on a half-closed stream. Safe
// from the read goroutine.
func (w *h2Writer) responded(id uint32) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, ok := w.ended[id]
	return ok
}

// answering reports whether id's answer is still this end's to write: its
// send window is in the books from open until the answer ends, is given up,
// or the stream is forgotten. Safe from the read goroutine.
func (w *h2Writer) answering(id uint32) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, alive := w.windows[id]
	return alive
}

// noteEndedLocked records that id's answer reached END_STREAM, unless the
// reader has already forgotten the stream (evict). Callers hold w.mu.
func (w *h2Writer) noteEndedLocked(id uint32) {
	if _, gone := w.evicted[id]; gone {
		delete(w.evicted, id)
		return
	}
	w.ended[id] = struct{}{}
}

// evict is the reader forgetting a retired stream (h2Conn.remember): its
// END_STREAM, written or to come, is no longer anyone's question. An
// answer already ended is dropped from ended; one still being written is
// marked, so that its END_STREAM is not recorded for nobody to clear. A
// stream with neither — reset, or stalled — leaves nothing behind. So
// ended holds only streams the reader still knows, open or remembered, and
// responded is exact for every one of them: a set bounded by the reader's
// own memory, where a ring of the last 256 answers made a stream answered
// longer ago than that look half-closed and drew the RST_STREAM §5.1
// forbids on a closed stream. Safe from the read goroutine.
func (w *h2Writer) evict(id uint32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.ended[id]; ok {
		delete(w.ended, id)
		return
	}
	if _, pending := w.windows[id]; pending {
		w.evicted[id] = struct{}{}
	}
}

// forget drops a stream: whatever was queued for it is answered errStreamGone,
// which is how a peer's RST_STREAM reaches a handler still producing a body.
func (w *h2Writer) forget(id uint32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.forgetLocked(id)
}

// forgetLocked is forget under mu, which reset holds as well.
func (w *h2Writer) forgetLocked(id uint32) {
	// Out of the windows, a late failure on this stream sends no RST_STREAM
	// to a stream the peer already closed (reset, RFC 9113 §5.1).
	delete(w.windows, id)
	delete(w.evicted, id)
	kept := w.jobs[:0]
	for _, j := range w.jobs {
		if j.id != id {
			kept = append(kept, j)
			continue
		}
		w.settle(j, errStreamGone)
	}
	w.jobs = dropTail(w.jobs, kept)
	w.turn = 0
	w.wakeAll()
}

// alive reports whether a response for id may still be written: the stream
// was not reset or given up on, and the write side neither failed nor began
// to stop. It is a lock and a map lookup, asked once per producer batch.
func (w *h2Writer) alive(id uint32) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, open := w.windows[id]
	return open && w.err == nil && !w.stopping
}

// credit adds to a stream's send window. A stream this end has finished with
// is not an error: WINDOW_UPDATE for a stream that just closed is ordinary.
func (w *h2Writer) credit(id uint32, inc int32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	cur, alive := w.windows[id]
	if !alive {
		return nil
	}
	next, err := addWindow(cur, inc)
	if err != nil {
		// §6.9.1 makes a stream window overflow a stream error, and now there
		// is a per-stream error path to make it one.
		return streamError{id: id, code: errFlowControlError, err: err}
	}
	w.windows[id] = next
	w.opened(cur, next)
	return nil
}

// creditConn adds to the connection's send window.
func (w *h2Writer) creditConn(inc int32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	next, err := addWindow(w.connWind, inc)
	if err != nil {
		return err // connection-level: a connection error, as §6.9.1 says
	}
	w.opened(w.connWind, next)
	w.connWind = next
	return nil
}

// opened wakes the writer for a window that a grant took from before to
// after, when it was shut and no longer is. Any other grant changes no
// answer of canWrite, which asks only whether a window is positive: the
// writer it would wake finds nothing and parks again, once per WINDOW_UPDATE
// of a peer that never lets its window run out. No wake-up is lost: the
// writer looks (runnable) and parks in one critical section, so a window it
// saw shut opens after it parked, and one that opens while it is writing is
// read when it looks again. Called with mu held.
func (w *h2Writer) opened(before, after int32) {
	if before <= 0 && after > 0 {
		w.work.Signal()
	}
}

// setInitialWindow applies SETTINGS_INITIAL_WINDOW_SIZE, which is the one
// setting that reaches backwards (§6.9.2): the delta applies to every stream
// already open, and it is a delta against the previous value rather than
// against the protocol's default.
func (w *h2Writer) setInitialWindow(v int32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	delta := v - w.initial
	if delta == 0 {
		// A SETTINGS that repeats the value moves no window and wakes no
		// one: walked anyway, each such frame cost a pass over every stream
		// answering, under the writer's lock, and a wake-up per parked
		// producer.
		return nil
	}
	w.initial = v
	for id, cur := range w.windows {
		next, err := addWindow(cur, delta)
		if err != nil {
			return err
		}
		w.windows[id] = next
	}
	w.work.Signal()
	return nil
}

// setMaxFrame applies the peer's SETTINGS_MAX_FRAME_SIZE, capped at this
// end's own [AdvancedConfig.MaxFrameSize].
//
// The peer's value is a ceiling it will accept, not a size this end must
// use (RFC 9113 §4.2). Taken as is, a peer advertising 16 MiB made one DATA
// frame — and the round buffer sized by it, which is retained for the
// connection's life — as large as its window allowed: 4 MiB in one frame was
// reproduced. The cap keeps that buffer bounded by this end's configuration.
func (w *h2Writer) setMaxFrame(n int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.maxFrame = min(n, w.cfg.Advanced.MaxFrameSize)
}

// stop ends the write side once everything already queued has gone out.
func (w *h2Writer) stop() {
	w.mu.Lock()
	w.stopping = true
	w.wakeAll()
	w.mu.Unlock()
}

// failure reports what ended the write side, if anything did.
func (w *h2Writer) failure() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

// setErr records a write failure and releases everyone waiting on the write
// side. Called with the lock held.
//
// It closes the socket too. Nothing this end can say will reach the peer once
// a write has failed, and leaving the read side open means the reader goes on
// parsing frames and handing batches to a responder whose every hand-off fails
// — busy work for a connection that is already over, until the read side times
// out on its own. Closing makes the reader's next read fail, which is the
// signal it already knows how to unwind on.
func (w *h2Writer) setErr(err error) {
	if w.err == nil {
		w.err = err
		closeConn(w.conn)
	}
	for _, j := range w.jobs {
		w.settle(j, w.err)
	}
	for _, j := range w.inflight {
		w.settle(j, w.err)
	}
	w.jobs, w.inflight = nil, nil
}

// writeAll puts one round on the socket under the rule every protocol
// writes by (writeBound): WriteTimeout is a time without
// WriteProgressBytes of progress, not a bound on the round.
func (w *h2Writer) writeAll(buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	return writeBoundOf(w.cfg).write(w.conn.SetWriteDeadline, w.conn.Write, buf)
}
