package quic

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// Stream is one QUIC stream, read and written as bytes.
//
// Data arrives out of order in general — each STREAM frame carries its offset
// — so a stream holds what it cannot yet deliver and returns it when the gap
// fills. Retransmissions overlap what was already delivered as a matter of
// course, and are merged rather than refused.
//
// The two directions fail independently, as RFC 9000 §2.4 draws them: a
// RESET_STREAM from the peer abandons what it was sending and surfaces to
// [Stream.Read]; a STOP_SENDING from the peer — or a local [Stream.Reset] —
// abandons what this end was sending and surfaces to [Stream.Write].
type Stream struct {
	// Locking: the receive side (reassembly, the read buffer, the peer's
	// reset) lives under the stream's own lock; the send side (offsets,
	// credit, this end's reset) lives under the connection's, which
	// serialises every packet written. The lock order is c.mu → s.mu:
	// Conn.maybeRemoveLocked takes s.mu (via Stream.endState) while holding
	// c.mu, so s.mu must never be held while taking c.mu.

	id   StreamID
	conn *Conn

	mu    sync.Mutex
	ready chan struct{}
	rasm  reassembly
	buf   []byte // ordered bytes waiting for Read; unused in batch mode
	fin   bool
	finAt uint64
	recvQ recvQuota
	// readReset records a RESET_STREAM from the peer: the request was
	// abandoned, and a reader learns it as an error rather than as an end of
	// file — a caller that cannot tell the two apart hands a truncated body
	// to whoever asked for it.
	readReset bool
	readCode  uint64
	recvDone  bool // FIN fully reassembled, or reset: nothing more will come
	// readEnded says the end — the FIN's last delta, or the reset — has been
	// handed to the reader's side: the delta is in buf, or the batch callback
	// has returned. Read reports EOF or the reset on this flag, never on
	// recvDone: deliver sets recvDone under mu on the read loop *before* the
	// delta reaches buf, and a Read looping between the two would see an
	// empty buf and a finished stream, and return EOF with the last frame's
	// bytes still in flight. The stream leaves the connection's table on this
	// flag too (maybeRemoveLocked), for the same reason: retired on recvDone,
	// a CloseWrite between the two would drop the last delta, which the
	// hand-off looks the stream up to deliver.
	readEnded bool
	// endTaken says the application is done with the receive side: a Read
	// took the last byte or returned the end — EOF or the reset — or it
	// called StopSending. It is
	// RFC 9000 §3.2's "Data Read" (or "Reset Read"), and what a stream the
	// peer opened waits for before its MAX_STREAMS slot is granted back.
	endTaken bool
	// readDeadline is when a parked Read gives up (SetReadDeadline); zero
	// means never. The connection's timer loop wakes the stream when it
	// matures (Conn.streamDeadline).
	readDeadline time.Time

	// The send side, under conn.mu.
	writeOff   uint64
	sendQ      sendQuota
	writeReset bool // this end sent RESET_STREAM, or the peer sent STOP_SENDING
	writeCode  uint64
	sendClosed bool // FIN or RESET_STREAM sent: the peer knows this side's size
	dataRecvd  bool // "Data Recvd" found once (streamDataRecvdLocked): terminal, kept
	queued     bool // waiting in the accept queue (Conn.acceptQ), under conn.mu
	// writeDeadline is when a Write parked on credit or the congestion
	// window gives up (SetWriteDeadline); zero means never.
	writeDeadline time.Time
	// writeTimeout, when positive, gives each write its own writeDeadline,
	// that long from when it takes mu (SetWriteTimeout). Read without mu.
	writeTimeout atomic.Int64
	// dlIdx is where the read (0) and the write (1) deadline stand in
	// Conn.deadlines, plus one; zero while that deadline is not armed.
	dlIdx [2]int
	// credit is where a Write waits for this stream's credit
	// (waitForStreamCreditLocked), on conn.mu; nil until the first wait.
	// It is also where it waits for the connection's credit
	// (waitForConnCreditLocked), queued in the connection's list of such
	// writers by creditPrev and creditNext while creditQueued.
	credit                 *sync.Cond
	creditPrev, creditNext *Stream
	creditQueued           bool
	// sendParked counts the writers parked for this stream's own credit,
	// under conn.mu (Conn.parkOnCreditLocked).
	sendParked int

	// earlyRefusal is the flag of the 0-RTT offer the stream was opened
	// under (Conn.earlyRefusal), nil for a stream opened outside one: once
	// the server refuses it, every Read, Write, Reset and StopSending
	// returns ErrEarlyDataRejected (refused), and none sends anything under
	// the identifier, which the next stream opened takes again. Set by
	// newStream and never changed; the flag is atomic, so that neither side
	// needs the other's lock to see it.
	earlyRefusal *atomic.Bool
}

// refused reports that the stream was opened in 0-RTT and the server refused
// it (rejectEarlyLocked).
func (s *Stream) refused() bool {
	return s.earlyRefusal != nil && s.earlyRefusal.Load()
}

// ID reports the stream's identifier. Its two low bits say who opened it and
// whether it is bidirectional (RFC 9000 §2.1).
func (s *Stream) ID() StreamID { return s.id }

// StreamID identifies a stream within a connection (RFC 9000 §2.1): its
// least significant bit says which end opened it, the next one whether it
// is unidirectional. A type of its own so that an identifier and a byte
// count, both 62-bit integers on the wire, cannot be swapped in a call:
// [Conn.ReleaseStreamBytes](n, id) does not compile.
type StreamID uint64

// count is how many streams of id's kind it takes to reach id — the
// stream's number within its kind, plus one (RFC 9000 §2.1: the two low
// bits name the kind, the rest number the streams of it). The limits of
// MAX_STREAMS are counts of this kind.
func (id StreamID) count() uint64 { return uint64(id>>2) + 1 }

// nthStream is the identifier of the nth stream, from 1, of kind's kind
// (its two low bits).
func nthStream(n uint64, kind StreamID) StreamID { return StreamID((n-1)<<2) | kind&0x03 }

// sendOnly says the stream is unidirectional and this end opened it (RFC
// 9000 §2.1): the peer never writes on it.
func (s *Stream) sendOnly() bool {
	return s.id&0x02 != 0 && (s.id&1 == 0) == s.conn.isClient
}

func newStream(c *Conn, id StreamID) *Stream {
	s := &Stream{id: id, conn: c, ready: make(chan struct{}, 1), earlyRefusal: c.earlyRefusal}
	if c.hasPeerParams {
		s.sendQ.max = initialStreamSendLimit(c.sendLimitsLocked(), id, c.isClient)
	}
	s.recvQ = newRecvQuota(initialStreamRecvLimit(c.params.TransportParameters, id, c.isClient))
	// A unidirectional stream only ever carries bytes one way: the direction
	// that does not exist is born closed, so lifecycle accounting does not
	// wait forever for a FIN nobody can send.
	if id&0x02 != 0 {
		if (id&1 == 0) == c.isClient {
			s.recvDone, s.readEnded = true, true // this end opened it; the peer never writes
		} else {
			s.sendClosed = true // the peer opened it; this end never writes
		}
	}
	return s
}

// signal wakes a blocked Read without ever blocking itself.
func (s *Stream) signal() {
	select {
	case s.ready <- struct{}{}:
	default:
	}
}

// deliver files one STREAM frame's bytes. It returns the newly ordered delta
// appended to dst — the caller decides whether that lands in the read buffer
// or in a batch callback — along with whether the stream's receive side just
// finished, and how far the peer's high-water mark moved, which the caller
// charges against the connection's flow-control account.
//
// Errors are connection errors by design: a final size that moves, bytes past
// it, or bytes past the granted window are protocol violations on an
// authenticated packet.
func (s *Stream) deliver(f Frame, dst []byte) (delta []byte, finished bool, highGrowth uint64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	end := f.offset + uint64(len(f.Data))
	if s.fin && (end > s.finAt || (f.Fin && end != s.finAt)) {
		return dst, false, 0, &transportError{
			code: transportFinalSize,
			err:  fmt.Errorf("%w: stream %d grew past its declared final size", ErrQUIC, s.id),
		}
	}
	// §4.5's other direction: a FIN that declares a final size below bytes
	// already received retracts data the peer provably sent. Without this, a
	// short FIN would mark the stream finished at the shorter size and
	// silently drop the bytes past it — abandon has the equivalent check for
	// RESET_STREAM.
	if f.Fin && end < s.recvQ.highest {
		return dst, false, 0, &transportError{
			code: transportFinalSize,
			err:  fmt.Errorf("%w: stream %d declared a final size below bytes already received", ErrQUIC, s.id),
		}
	}
	if f.Fin {
		s.fin, s.finAt = true, end
	}
	oldHigh := s.recvQ.highest
	if err := s.recvQ.receive(end); err != nil {
		return dst, false, 0, fmt.Errorf("stream %d: %w", s.id, err)
	}
	highGrowth = s.recvQ.highest - oldHigh

	if s.readReset {
		// Frames still in flight behind the peer's own reset: counted above,
		// carried nowhere. The final size already bounded them.
		return dst, false, highGrowth, nil
	}

	dst, err = s.rasm.addThenTake(f.offset, f.Data, dst)
	if err != nil {
		return dst, false, highGrowth, fmt.Errorf("stream %d: %w", s.id, err)
	}
	if s.fin && s.rasm.consumed >= s.finAt && !s.recvDone {
		s.recvDone = true
		finished = true
	}
	return dst, finished, highGrowth, nil
}

// keepForRead stores a delivered delta for [Stream.Read] and wakes it. Batch
// mode skips this: the callback is the consumer, and buffering a second copy
// for a Read nobody calls is memory spent on nothing.
//
// A stream the application has stopped reading ([Stream.StopSending] set
// endTaken) keeps nothing: RFC 9000 §3.5 has the bytes that arrive before
// the peer sees the STOP_SENDING "still counted toward connection and
// stream flow control, even though these frames can be discarded upon
// receipt" — counted they were, by receive; discarded they are here, and
// the count is reported back so the caller gives the connection window
// their credit at once, as a Read would have. Kept in the read buffer
// nobody drains, they would stay uncredited for the life of the
// connection: 24 streams abandoned with 16 KiB each in flight take 384 KiB
// off a 1 MiB window for good (measured).
// The end is signalled all the same: a Read parked before StopSending still
// has to learn of it.
func (s *Stream) keepForRead(delta []byte, finished bool) (dropped uint64) {
	s.mu.Lock()
	if s.endTaken {
		dropped = uint64(len(delta))
		s.recvQ.consumed += dropped // the stream's own window earns no grant: §3.3, "Recv" only
	} else {
		s.buf = append(s.buf, delta...)
	}
	if finished {
		s.readEnded = true
	}
	s.mu.Unlock()
	if finished || (dropped == 0 && len(delta) > 0) {
		s.signal()
	}
	return dropped
}

// endForRead marks the stream's end as handed over — a reset dispatched to
// the reader, or a finished stream whose batch callback has returned — and
// wakes a Read waiting on it.
func (s *Stream) endForRead() {
	s.mu.Lock()
	s.readEnded = true
	s.mu.Unlock()
	s.signal()
}

// Read returns what has arrived in order, blocking until something has.
//
// A stream the peer reset reports that reset as an error — never as an end of
// file, since a reader that cannot tell "the message is complete" from "the
// sender gave up" hands a truncated body to whoever asked for it. What it
// reports *first*, though, is whatever had already arrived in order: the
// bytes are real and were delivered before the sender changed its mind. Read
// to the error. A reset that arrives once Read has returned the last byte of
// a finished stream, or [io.EOF], changes nothing: the stream was complete
// and delivered (RFC 9000 §3.2, "Data Read"), and later Reads still return
// [io.EOF]. A connection that closes is reported the same way, after what
// had arrived: the bytes and the end carried by the packet that closed it
// come first, whether the Read was already waiting or came later.
//
// Without a deadline ([Stream.SetReadDeadline]) the wait is unbounded: the
// connection's idle timeout is what bounds a peer that went away, and a
// stream that is quiet because its producer is slow is not an error. With
// one, a Read that has nothing to deliver when it passes returns
// [os.ErrDeadlineExceeded], as a [net.Conn] does.
//
// A unidirectional stream this end opened ([Conn.OpenUniStream], or
// [Conn.OpenStreamsTo] with a local unidirectional identifier) has no receive side:
// Read refuses it with an error at once rather than waiting for bytes the
// peer may never send.
//
// A stream the peer opened gives its MAX_STREAMS slot back only once Read has
// taken its last byte or its reset, or [Stream.StopSending] said the rest
// will not be read (RFC 9000 §3.2): a stream accepted and left unread holds
// its slot, and the peer opens no stream in its place.
func (s *Stream) Read(p []byte) (int, error) {
	if s.sendOnly() {
		return 0, fmt.Errorf("%w: stream %d is unidirectional and this end opened it: nothing to read", ErrQUIC, s.id)
	}
	// closed is the connection's close seen once in the select below. The
	// close is reported only after one more look at the buffer and the end:
	// with s.ready and the close both pending, select picks at random, and
	// what the packet that closed the connection carried is already in
	// s.buf — framesIn closes only once that packet is dispatched.
	closed := false
	for {
		if s.refused() {
			return 0, ErrEarlyDataRejected
		}
		s.mu.Lock()
		if len(s.buf) > 0 {
			n := copy(p, s.buf)
			s.buf = s.buf[n:]
			if !s.conn.readTaken.Load() {
				s.conn.readTaken.Store(true)
			}
			grant, nextMax := s.grantLocked(uint64(n)) //nolint:gosec // G115: a byte count, positive
			// The last byte of a finished stream is its end taken: a
			// reader that knows where its message ends need not come back
			// for the EOF before the stream may retire.
			last := len(s.buf) == 0 && s.readEnded && !s.endTaken
			if last {
				s.endTaken = true
			}
			s.mu.Unlock()
			s.conn.creditConsumed(s.id, uint64(n), grant, nextMax) //nolint:gosec // G115: a byte count, positive
			if last {
				s.conn.retireTaken(s)
			}
			return n, nil
		}
		ended := s.readEnded
		abandoned, code := s.readReset, s.readCode
		deadline := s.readDeadline
		first := ended && !s.endTaken
		if first {
			s.endTaken = true
		}
		s.mu.Unlock()
		if first {
			s.conn.retireTaken(s)
		}
		if ended {
			if abandoned {
				return 0, fmt.Errorf("%w: stream %d was reset with code %#x", ErrQUIC, s.id, code)
			}
			return 0, io.EOF
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return 0, os.ErrDeadlineExceeded
		}
		if closed {
			return 0, errClosed
		}
		select {
		case <-s.ready:
		case <-s.conn.closed:
			closed = true
		}
	}
}

// Write sends bytes as STREAM frames, waiting for credit when the peer's
// flow-control grant or the congestion window is spent. The wait ends when
// credit arrives, the stream is reset by either end, the connection closes,
// or the write deadline passes ([Stream.SetWriteDeadline], reported as
// [os.ErrDeadlineExceeded] after the bytes that did go out). Without a
// deadline, a peer that stays healthy but never grants credit holds the
// writer, which is what transport flow control means.
func (s *Stream) Write(p []byte) (int, error) {
	return s.write(p, false)
}

// SetReadDeadline bounds every Read from now on, as [net.Conn] does: a Read
// still parked when t passes returns [os.ErrDeadlineExceeded], and so does
// every later one until the deadline is moved. The zero time removes it.
// Setting a deadline wakes a Read already parked, so the new bound applies
// to it too.
func (s *Stream) SetReadDeadline(t time.Time) error {
	t = onOwnClock(t)
	c := s.conn
	c.mu.Lock() // mu, then s.mu: the one order the two locks allow
	s.mu.Lock()
	s.readDeadline = t
	s.mu.Unlock()
	c.setStreamDeadlineLocked(s, false, t)
	c.mu.Unlock()
	s.signal()
	return nil
}

// SetWriteDeadline bounds every Write from now on: one parked on
// flow-control credit or the congestion window when t passes returns
// [os.ErrDeadlineExceeded] with the count of bytes already sent, and later
// ones return it at once until the deadline is moved; a stream that takes
// no more writes — its 0-RTT refused, reset or closed — says so first, as
// Read reports its end before its deadline. The zero time removes it.
// It is what lets a server stop waiting on a peer that keeps the
// connection alive but never grants credit.
//
// It wakes no one: a parked writer needs waking only once its deadline has
// passed, and the timer loop does that when the deadline matures — at once
// for a deadline already past, which moves the earliest one and kicks the
// loop. Waking every parked writer here would cost the n writers a peer
// starves of credit a wake-up each time any of their n streams sets its
// deadline, which the HTTP/3 server does before every write.
func (s *Stream) SetWriteDeadline(t time.Time) error {
	t = onOwnClock(t)
	c := s.conn
	c.mu.Lock()
	s.writeDeadline = t
	c.setStreamDeadlineLocked(s, true, t)
	c.mu.Unlock()
	return nil
}

// SetWriteTimeout gives each later [Stream.Write], [Stream.WriteFinal] and
// [Stream.CloseWrite] a write deadline of its own, d from when it starts,
// in place of the one [Stream.SetWriteDeadline] sets; zero turns it off,
// leaving the last deadline set. A write that times out after putting
// bytes on the stream reports them, as with a deadline, and the next one
// starts a timeout of its own.
//
// It takes no lock, where SetWriteDeadline takes the connection's: a server
// answering each request on its own stream, with a deadline before every
// write, queued for that lock behind the connection's writers (HTTP/3,
// 2026-11-17 profiles).
func (s *Stream) SetWriteTimeout(d time.Duration) {
	s.writeTimeout.Store(int64(d))
}

// SetDeadline sets both the read and the write deadline.
func (s *Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

// CloseWrite sends the FIN, which is what tells the peer a request or a
// response is complete.
func (s *Stream) CloseWrite() error {
	_, err := s.write(nil, true)
	return err
}

// WriteFinal writes p and then the FIN, as Write followed by CloseWrite
// does, in one call: the FIN rides the last STREAM frame of p, so a p that
// fits one packet leaves as one datagram where the two calls send two. It
// waits for credit as Write does and returns what Write returns; the FIN
// goes only once all of p has, so an error leaves the stream open for
// writing, as a failed Write does.
func (s *Stream) WriteFinal(p []byte) (int, error) {
	return s.write(p, true)
}

func (s *Stream) write(p []byte, fin bool) (int, error) {
	c := s.conn
	// Counted before the lock: this is what tells a writer already holding
	// mu that another one is on its way, so the 0-RTT packets of a burst of
	// writes coalesce into full datagrams instead of one each
	// (writePacketLocked). The writer that brings the count back to zero
	// flushes what they gathered.
	c.writersIn.Add(1)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeBeginLocked()
	if d := time.Duration(s.writeTimeout.Load()); d > 0 {
		t := time.Now().Add(d)
		s.writeDeadline = t
		c.setStreamDeadlineLocked(s, true, t)
	}
	// The packets one call builds leave together (batchLocked): a 4 KiB
	// write is four datagrams, and one system call carries the four.
	c.batching = true
	// What this write seals, about: its bytes and, per packet, a header, a
	// frame header and the AEAD tag.
	c.batchHint = len(p) + (len(p)/c.maxStreamChunk()+1)*64
	written, err := s.writeLocked(p, fin)
	// Whatever ended the write — done, failed, or woken by a MAX_DATA it
	// had no use for — the credit it leaves goes to the next parked writer.
	c.passCreditLocked()
	c.batching = false
	c.flushBatchLocked()
	if c.writersIn.Add(-1) == 0 {
		c.flushDatagramLocked()
	}
	c.sendOutLocked() // what this write queued leaves, with mu released
	c.writeEndLocked()
	return written, err
}

// sendableLocked reports why this end's sending direction takes no more
// bytes, or nil while it does: the early data was refused, the direction was
// abandoned by a reset, or it was closed. Checked before each frame is built
// and again after every wake from the congestion window, which releases mu
// (sendOpts.recheck). Callers hold conn.mu.
func (s *Stream) sendableLocked() error {
	switch {
	case s.refused():
		return ErrEarlyDataRejected
	case s.writeReset:
		return fmt.Errorf("%w: stream %d is reset (code %#x) and takes no more writes",
			ErrQUIC, s.id, s.writeCode)
	case s.sendClosed:
		return fmt.Errorf("%w: stream %d is closed for writing", ErrQUIC, s.id)
	}
	return nil
}

// pickedAheadErrLocked refuses what would send a frame of the stream's own —
// STREAM, RESET_STREAM, STOP_SENDING — while the peer, whose stream it is, has
// not opened it (Conn.pickedAheadLocked): the peer "MUST terminate the
// connection with error STREAM_STATE_ERROR" on a frame for a stream it has not
// created (RFC 9000 §19.8, §19.5). A connection that is ending says that
// instead, as it does to every send (sendPacketLocked): no peer will open the
// stream. Asked once per call, not per packet: a stream once opened stays so.
// Callers hold conn.mu.
func (s *Stream) pickedAheadErrLocked() error {
	if !s.conn.pickedAheadLocked(s.id) {
		return nil
	}
	if s.conn.draining || s.conn.closeSent {
		return errClosed
	}
	return fmt.Errorf("%w: stream %d is the peer's to open, and it has not: nothing may be sent on it yet", ErrQUIC, s.id)
}

// writeLocked is write's loop, run under mu with batching on.
func (s *Stream) writeLocked(p []byte, fin bool) (int, error) {
	written := 0
	c := s.conn
	// A deadline already passed fails the write before it sends anything,
	// as net.Conn does: the caller set it to stop, and stop includes the
	// writes that follow the one it interrupted. What the stream itself
	// says comes first, as Read reads it: refused, reset or closed, the
	// stream takes no write whatever the deadline.
	if err := s.sendableLocked(); err != nil {
		return 0, err
	}
	if err := s.pickedAheadErrLocked(); err != nil {
		return 0, err
	}
	if dl := s.writeDeadline; !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}
	for {
		if c.batchN == 0 {
			// A batch the last packet filled leaves now, with mu released:
			// what follows is checked after it, the stream's state first.
			c.sendOutLocked()
		}
		if err := s.sendableLocked(); err != nil {
			return written, err
		}
		rest := len(p) - written
		if rest == 0 && !fin {
			return written, nil
		}
		credit := min(s.sendQ.avail(), c.connSend.avail())
		n := min(rest, int(min(credit, uint64(c.streamChunkLocked(s))))) //nolint:gosec // G115: bounded by streamChunkLocked, an int
		if rest > 0 && n == 0 {
			// Out of flow-control credit. Say so once per limit — the peer
			// is entitled to know it is the bottleneck (§4.1) — then wait
			// for MAX_DATA / MAX_STREAM_DATA to arrive on the read loop.
			c.sendBlockedFramesLocked(s)
			if err := c.parkOnCreditLocked(s); err != nil {
				return written, err
			}
			continue
		}

		last := written+n >= len(p)
		// The frame is the packet's retransmission record (sendOpts.own),
		// so it lives until the peer acknowledges it, and is then handed
		// back for the next one (streamFrames). A type byte, three varints
		// of at most eight bytes.
		frame, spare := takeStreamFrame(1 + 3*8 + n)
		frame = varint.Append(frame, frameStream|streamOFF|streamLEN|boolBit(fin && last, streamFIN))
		frame = appendStreamID(frame, s.id)
		frame = varint.Append(frame, s.writeOff)
		frame = varint.Append(frame, uint64(n))
		frame = append(frame, p[written:written+n]...)
		// The credit is charged before the packet goes, not after: waiting
		// for the congestion window releases mu, and a writer on another
		// stream would read the same connection credit meanwhile and spend
		// it too — one packet past the peer's MAX_DATA, which it must answer
		// with FLOW_CONTROL_ERROR (RFC 9000 §4.1). A packet that does not
		// go gives its credit back.
		s.sendQ.sent += uint64(n)
		c.connSend.sent += uint64(n)
		c.passCreditLocked() // what this frame left is another writer's
		// sendableLocked again after every wake from the window: the wait
		// releases mu, and a STOP_SENDING read meanwhile would have ended
		// this direction and declared this very offset final
		// (sendOpts.recheck).
		opts := sendOpts{waitCwnd: true, own: true, spare: spare, deadline: &s.writeDeadline, recheck: s.sendableLocked}
		// A packet the socket refused after it was recorded is sent as far
		// as the stream goes (errSentUnwritten): recovery resends the frame
		// at this offset.
		if err := sentOrRecorded(c.sendPacketLocked(spaceApplication, frame, opts)); err != nil {
			c.refundSendLocked(&s.sendQ, uint64(n))
			if !s.refused() {
				// A refused 0-RTT started the connection's account over
				// (rejectEarlyLocked), this charge with it: refunding it
				// from the new account would wrap the counter and leave
				// the connection without credit for good.
				c.refundSendLocked(&c.connSend, uint64(n))
				c.passCreditLocked()
			}
			if errors.Is(err, errRefit) {
				continue // cut again for the datagram size now in force
			}
			return written, err
		}
		s.writeOff += uint64(n)
		written += n
		if last {
			if fin {
				s.sendClosed = true
				// A STREAM_DATA_BLOCKED still queued behind the window is
				// stale from here: "Data Sent" has no use for it, and it
				// may not leave from "Data Recvd" (§3.3).
				c.markControlStaleLocked()
				c.maybeRemoveLocked(s)
			}
			return written, nil
		}
	}
}

// streamFrames holds the buffers Stream.write builds its STREAM frames in,
// handed back when the peer acknowledges the packet (sentTracker.release):
// a buffer per packet sent would be a tenth of the bytes a 1000-row HTTP/3
// answer allocates. Only that path hands one back — a payload that left the
// record, lifted by a probe or queued after a loss, may still be read and
// is left to the garbage collector — and a pool rather than a list per
// connection: a response leaves whole before its first acknowledgement,
// so a list let go of when the record empties would never be reused, and one
// kept would stay on every idle connection.
var streamFrames = sync.Pool{New: func() any { return new(frameBuf) }}

// frameBuf is one STREAM frame's buffer: a Go size class above the frame
// of the largest Internet datagram (1,472 bytes of UDP payload over IPv4
// at a 1,500-byte MTU, less maxStreamChunk's margin). A frame for a larger
// datagram, which DPLPMTUD finds on loopback or a jumbo-frame path, is
// allocated on its own.
type frameBuf [1536]byte

// takeStreamFrame returns an empty buffer of at least n bytes' capacity,
// and whether it is streamFrames' to take back.
func takeStreamFrame(n int) ([]byte, bool) {
	if n > len(frameBuf{}) {
		return make([]byte, 0, n), false
	}
	return streamFrames.Get().(*frameBuf)[:0], true
}

// releaseStreamFrame hands back the buffer frame was built in by
// takeStreamFrame: frame starts at the buffer's first byte, so its capacity
// is the whole array.
func releaseStreamFrame(frame []byte) {
	streamFrames.Put((*frameBuf)(frame[:len(frameBuf{})]))
}

// Reset abandons this end's sending direction with an application error code
// (RFC 9000 §19.4).
//
// It is the per-stream error channel a multiplexed transport has and a
// sequential one does not: one request that cannot be served ends on its own
// stream, and the connection — with every other request in flight on it —
// carries on. To refuse a request whose body may still be arriving, pair it
// with [Stream.StopSending], which is the half that tells the peer to stop
// transmitting (RFC 9114 §4.1.1 uses both).
//
// The final size sent is what this end has written so far, which is what the
// peer needs to close its own flow-control accounting for the stream. A
// direction already finished — FIN sent and every byte acknowledged — has
// nothing left to abandon, and nothing is sent (RFC 9000 §3.3).
//
// A stream opened in 0-RTT that the server refused ([DialEarly]) is gone:
// Reset returns [ErrEarlyDataRejected] and sends nothing. The stream the
// connection opens next takes the refused one's identifier, and a frame
// sent under it would reach that stream.
//
// A code past 2^62-1, the most an error code can carry (RFC 9000 §20), is
// refused with an error before anything changes.
func (s *Stream) Reset(code uint64) error {
	if err := checkCode("Reset", code); err != nil {
		return err
	}
	c := s.conn
	c.mu.Lock()
	defer c.mu.Unlock()
	// Read under mu, which the refusal holds (rejectEarlyLocked): a Reset
	// that finds the flag clear runs before the identifier can be taken again.
	if s.refused() {
		return ErrEarlyDataRejected
	}
	if err := s.pickedAheadErrLocked(); err != nil {
		return err
	}
	if s.writeReset {
		return nil // already abandoned; saying so twice tells the peer nothing
	}
	if c.streamDataRecvdLocked(s) {
		return nil // finished and acknowledged: "Data Recvd", nothing may leave
	}
	s.writeReset, s.writeCode = true, code
	s.sendClosed = true
	c.noteResetLocked(s.id)
	frame := appendStreamFrame(nil, FrameResetStream, s.id, code, s.writeOff)
	err := c.sendPacketLocked(spaceApplication, frame, sendOpts{}) // ungated: see sendOpts.waitCwnd
	c.maybeRemoveLocked(s)
	c.wakeWritersLocked() // a writer of this stream on the window gives up
	s.wakeCreditLocked()  // and one on its credit or the connection's
	return sentOrRecorded(err)
}

// sentOrRecorded is a send's error as a caller sees it: a packet sealed and
// recorded whose datagram the socket refused (errSentUnwritten) is not one
// — recovery resends its frames when the loss is declared, and
// Stats.WriteFailures counts it, as for every other packet. Returned, it
// would end the connection under a caller that returns its error, the HTTP/3
// server's batch callback among them, for a refusal of the socket's
// surroundings (a lost route, a firewall), not of the peer.
func sentOrRecorded(err error) error {
	if errors.Is(err, errSentUnwritten) {
		return nil
	}
	return err
}

// StopSending asks the peer to stop transmitting on this stream (RFC 9000
// §3.5): the request it carries will not be served, so every byte still in
// flight is effort wasted at both ends. The peer answers with RESET_STREAM,
// which is what finally closes the receiving direction's accounting.
//
// Nothing is sent when there is nothing left to stop — the peer has reset
// the stream already, or its FIN has arrived whole — since §3.5 says
// STOP_SENDING "SHOULD only be sent for a stream that has not been reset
// by the peer" and the HTTP/3 server calls this after its own Reset, when
// either may well have happened; the application's intent is kept all the
// same. On a unidirectional stream this end opened the peer has no sending
// part to stop and would answer STREAM_STATE_ERROR (§19.5): an error, no
// frame. A code past 2^62-1, the most an error code can carry (§20), is
// refused the same way. On a stream opened in 0-RTT that the server refused
// ([DialEarly]), StopSending returns [ErrEarlyDataRejected] and sends
// nothing, as [Stream.Reset] does.
func (s *Stream) StopSending(code uint64) error {
	if err := checkCode("StopSending", code); err != nil {
		return err
	}
	c := s.conn
	if s.sendOnly() {
		return fmt.Errorf("%w: STOP_SENDING on stream %d, which this end opened send-only", ErrQUIC, s.id)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.refused() { // under mu, as in Reset
		return ErrEarlyDataRejected
	}
	if err := s.pickedAheadErrLocked(); err != nil {
		return err
	}
	// Stopping is how an application says it will not read the rest: the
	// peer's RESET_STREAM, when it comes, ends the receive side with
	// nothing left for the application to take (§3.2).
	s.mu.Lock()
	s.endTaken = true
	over := s.readReset || s.recvDone
	s.mu.Unlock()
	// The application has said it will not read the rest, so the bytes
	// already in the read buffer are forfeit — and the connection window
	// gets them back. Nothing else ever would: bytes delivered into the
	// buffer are credited by whoever reads them, and from here nobody
	// does. §4.1 has the connection-level debt survive the stream, so a
	// stream that ends with unread bytes and settles nothing takes that
	// much off the window for the life of the connection: sixteen streams of
	// 64 KiB with sixteen bytes read from each would exhaust a 1 MiB window —
	// 1 MiB received, 256 bytes given back — and leave the peer with no
	// credit on a connection that still answers. Batch mode
	// (CreditOnDelivery) credits on delivery and leaves nothing to settle.
	// A stream with nothing left to stop owes the same: its FIN arrived
	// whole with bytes nobody read, or the peer's RESET_STREAM, which
	// settles only the bytes never delivered (abandon), left some in the
	// buffer.
	if n := s.dropUnreadLocked(); n > 0 && c.connRecv.consume(n) {
		c.grants = appendFrame(c.grants, frameMaxData, c.connRecv.nextMax())
	}
	if over {
		c.maybeRemoveLocked(s)
		c.flushControlLocked()
		return nil
	}
	frame := appendStreamFrame(nil, FrameStopSending, s.id, code)
	err := c.sendPacketLocked(spaceApplication, frame, sendOpts{}) // ungated: see sendOpts.waitCwnd
	c.maybeRemoveLocked(s)
	c.flushControlLocked()
	return sentOrRecorded(err)
}

// abandon records a RESET_STREAM that arrived, releasing whoever is reading.
// It returns how far the peer's declared final size moved this stream's
// high-water mark, and how many bytes the application will now never consume
// — both owed to the connection-level flow-control account — and whether
// the reset was recorded: a copy of one already recorded is not, nor is a
// reset of a stream whose end the application has taken.
func (s *Stream) abandon(code, finalSize uint64) (highGrowth, neverConsumed uint64, recorded bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// §4.5: a RESET_STREAM that changes a known final size, or declares one
	// below bytes already received, is FINAL_SIZE_ERROR like deliver's two.
	if s.fin && finalSize != s.finAt {
		return 0, 0, false, &transportError{
			code: transportFinalSize,
			err:  fmt.Errorf("%w: stream %d reset to a different final size", ErrQUIC, s.id),
		}
	}
	if finalSize < s.recvQ.highest {
		return 0, 0, false, &transportError{
			code: transportFinalSize,
			err:  fmt.Errorf("%w: stream %d reset below bytes already received", ErrQUIC, s.id),
		}
	}
	if s.readReset {
		return 0, 0, false, nil
	}
	// Every byte up to the FIN was received and the application has taken
	// the end: a Read returned the last byte or io.EOF — RFC 9000 §3.2's
	// "Data Read", a terminal state — or StopSending gave the rest up, with
	// every byte received, where the same section lets "a RESET_STREAM
	// signal ... be suppressed". The final size was checked above and
	// matched; recorded, the reset would turn the io.EOF a Read already
	// returned into an error on the next.
	if s.recvDone && s.endTaken {
		return 0, 0, false, nil
	}
	oldHigh := s.recvQ.highest
	if err := s.recvQ.receive(finalSize); err != nil {
		return 0, 0, false, fmt.Errorf("stream %d: %w", s.id, err)
	}
	// The reset's final size is the stream's final size from here on, held
	// exactly as a FIN's: a later STREAM frame past it, a FIN elsewhere, or
	// a second RESET_STREAM naming another size is FINAL_SIZE_ERROR through
	// the checks above and deliver's: set by a FIN alone, a reset stream
	// would accept a larger reset or data beyond its end.
	s.fin, s.finAt = true, finalSize
	s.readReset, s.readCode = true, code
	s.recvDone = true
	// Only bytes never delivered to the application are settled here. Bytes
	// already delivered but not yet credited — this packet's own STREAM delta
	// when STREAM and RESET_STREAM share a packet, or bytes parked in the read
	// buffer — are credited by whoever consumes them (settleBatchConsumption,
	// Read draining to the reset error, or keepForRead dropping them on a
	// stream the application stopped). Counting them here too would
	// over-grant the connection window by exactly that delta.
	neverConsumed = finalSize - s.rasm.consumed
	s.recvQ.consumed += neverConsumed
	// The bytes parked past a gap are among them, and go with their credit:
	// kept until the application closes the stream, the memory would
	// outlive the window the connection just reopened, on every stream the
	// peer may open (deliver parks nothing once the stream is reset).
	s.rasm.release()
	s.signal()
	return finalSize - oldHigh, neverConsumed, true, nil
}

// onStopSendingLocked records the peer's refusal to keep reading: this end's
// sending direction is abandoned and answered with RESET_STREAM, as §3.5
// requires. stopped reports that this STOP_SENDING is what abandoned it — not
// a retransmission, nor one crossing this end's own reset — the one the
// application is told of. Runs on the read loop, under conn.mu.
//
// The stream is not retired here, though the direction it ends may be its
// last: the caller does it once the packet's stream data is dispatched.
// STREAM frames ahead of this one in the same packet are still in the
// caller's batch, and a stream retired now would drop them unread — a peer
// that sends its answer, its FIN and a STOP_SENDING together (nginx does)
// would leave the reader waiting for bytes that have arrived.
func (s *Stream) onStopSendingLocked(code uint64) (stopped bool) {
	if s.writeReset {
		return false
	}
	if s.conn.streamDataRecvdLocked(s) {
		// Everything was delivered and acknowledged before the peer asked
		// to stop: the direction is in "Data Recvd", from which §3.3 lets
		// nothing leave, and there is nothing to abandon or to tell.
		return false
	}
	s.writeReset, s.writeCode = true, code
	s.sendClosed = true
	s.conn.noteResetLocked(s.id)
	frame := appendStreamFrame(nil, FrameResetStream, s.id, code, s.writeOff)
	// Ungated (see sendOpts.waitCwnd), and at the read loop's best effort:
	// see handleStopSending.
	_ = s.conn.sendPacketLocked(spaceApplication, frame, sendOpts{})
	// The writer may be parked on the window, or on its stream's credit or
	// the connection's — both on the stream's cond — as Stream.Reset wakes it.
	s.conn.wakeWritersLocked()
	s.wakeCreditLocked()
	return true
}

// WasReset reports whether the stream was abandoned — by either end, in
// either direction — and with what code. When both directions were, each
// with a code, the receiving one's is returned: that of the peer's
// RESET_STREAM. The sending one's, that of the peer's STOP_SENDING or of
// this end's [Stream.Reset], is then in the text of the error [Stream.Write]
// returns, and a STOP_SENDING's in [Frame.Code] under [Conn.OnStreamFrames].
//
// A reset that arrives after Read returned the last byte of a finished
// stream, or [io.EOF] — or after [Stream.StopSending], once every byte had
// arrived — is not recorded, and WasReset does not report it: see
// [Stream.Read]. Under [Conn.OnStreamFrames], where no Read takes the end,
// a reset after the FIN of a stream whose sending side is still open is
// handed to the callback too, and WasReset reports it, unless StopSending
// was called. Once both directions are done the FIN's hand-off retires the
// stream: it has left the connection, and a later reset is ignored.
//
// What [Conn.OpenStreamsTo] returns for a stream that has left the connection
// reports no reset, however that stream ended: the connection keeps nothing
// of a closed stream. The [*Stream] held since before it closed still says.
func (s *Stream) WasReset() (uint64, bool) {
	s.mu.Lock()
	readReset, readCode := s.readReset, s.readCode
	s.mu.Unlock()
	if readReset {
		return readCode, true
	}
	c := s.conn
	c.mu.Lock()
	defer c.mu.Unlock()
	return s.writeCode, s.writeReset
}

// endState reports, under s.mu, whether the end has been handed to the
// reader's side (readEnded) and whether the application has taken it
// (endTaken).
func (s *Stream) endState() (handed, taken bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readEnded, s.endTaken
}

// grantLocked counts n bytes the application consumed against the stream's
// receive window and says whether that earned the peer a MAX_STREAM_DATA,
// with the limit it would carry. Consumption is always counted; the grant
// is withheld once the final size is known — a FIN or a RESET_STREAM has
// arrived — since the peer has nothing left to send on the stream: RFC 9000
// §3.3 has MAX_STREAM_DATA leave in the "Recv" state only, and §13.3 asks
// a receiver to stop sending it on entering "Size Known" or "Reset Recvd".
// The connection-level grant is the caller's and keeps flowing: that debt
// survives the stream (§4.1). Callers hold s.mu.
func (s *Stream) grantLocked(n uint64) (grant bool, nextMax uint64) {
	if grant = s.recvQ.consume(n) && !s.fin && !s.readReset; grant {
		nextMax = s.recvQ.nextMax()
	}
	return grant, nextMax
}

// deliveredSoFar is the offset the ordered prefix has reached, which is what
// a batch delta's Offset field reports.
func (s *Stream) deliveredSoFar() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rasm.consumed
}

func boolBit(b bool, bit uint64) uint64 {
	if b {
		return bit
	}
	return 0
}

// AcceptStream returns the next stream the peer opened. It has three ways
// out: the stream, once the peer opens one; ctx's error, verbatim, once ctx
// is cancelled or past its deadline — a graceful shutdown, a timeout, an
// abandoned request — so the caller can stop waiting without ending the
// connection; and an error once the connection ends. A stream already
// queued when ctx is already done may come out either way.
//
// The queue never blocks the connection's read loop. What bounds it is
// MAX_STREAMS: a stream the peer opened gives its slot back only once it has
// come out of here and been read to its end (see [Stream.Read]), so the
// queue holds at most the InitialMaxStreamsBidi plus InitialMaxStreamsUni
// streams this end announced, and a server that stops accepting leaves the
// peer waiting for credit while every stream already accepted carries on.
//
// [Listener.Accept] takes no context: it has the shape of net.Listener's
// Accept, and [Listener.Close] unblocks it without touching the connections
// already accepted. A connection has no such switch — the only thing above
// it that could wake its acceptors is [Conn.Close], which ends it — hence the
// context here.
//
// A stream the peer opened before the connection ended is still handed
// out, ahead of the error that says it ended: the peer's data on it has
// arrived — a [Conn.Shutdown] on its side waited for exactly that — so the
// queue is read first: a select that picked at random between the queue and
// the closed signal would hand the error one time in a hundred, and lose the
// stream.
func (c *Conn) AcceptStream(ctx context.Context) (*Stream, error) {
	for {
		c.mu.Lock()
		if len(c.acceptQ) > 0 {
			s := c.acceptQ[0]
			c.acceptQ[0] = nil
			c.acceptQ = c.acceptQ[1:]
			if len(c.acceptQ) > 0 {
				c.signalAccept() // another acceptor may be waiting
			}
			s.queued = false
			// Read through Conn.OpenStreamsTo before it was accepted, the stream
			// waited for this to retire.
			c.maybeRemoveLocked(s)
			if len(c.grants) > 0 {
				c.flushControlLocked()
			}
			c.mu.Unlock()
			return s, nil
		}
		c.mu.Unlock()
		select {
		case <-c.acceptReady:
		case <-c.closed:
			c.mu.Lock()
			empty := len(c.acceptQ) == 0
			c.mu.Unlock()
			if empty {
				return nil, errClosed
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// signalAccept wakes one waiting AcceptStream without ever blocking.
func (c *Conn) signalAccept() {
	select {
	case c.acceptReady <- struct{}{}:
	default:
	}
}

// OpenStream opens a bidirectional stream from this end, within what the
// peer's MAX_STREAMS grant allows (RFC 9000 §4.6). When the grant is spent
// it waits for the peer to raise it rather than refusing: a client that
// opens a stream per request would otherwise have to poll, and the peer
// grants more as soon as it retires a finished stream. The wait ends in one
// of three ways — the credit arrives and the stream comes out; the context
// ends and its error comes back verbatim, the connection untouched; the
// connection closes meanwhile and the error says so, whatever the context.
// A context that is already done still opens a stream when credit is at
// hand: only the wait is cancellable.
//
// On the way into the wait — or into the refusal, when a context already
// done finds no credit — this end tells the peer it is blocked with
// STREAMS_BLOCKED (§19.14), once per exhaustion of the limit rather than
// once per wake-up — the frame is a hint for the peer's accounting, not a
// retry. With [context.Background] the wait lasts as long as the peer
// withholds credit, which the idle timeout bounds: a peer that never grants
// and never speaks ends the connection, and the wait with it.
func (c *Conn) OpenStream(ctx context.Context) (*Stream, error) {
	return c.open(ctx, false)
}

// OpenUniStream opens a unidirectional stream from this end — one this end
// writes and the peer only reads — within the peer's MAX_STREAMS grant for
// unidirectional streams (RFC 9000 §4.6). It waits, gives up and reports
// exactly as [Conn.OpenStream] does: the credit arrives and the stream comes
// out; the context ends and its error comes back verbatim; the connection
// closes meanwhile and the error says so. STREAMS_BLOCKED of the
// unidirectional kind (§19.14) goes out once per exhaustion of the limit.
//
// The stream it returns refuses [Stream.Read] with an error rather than
// blocking: the peer never writes on it, so nothing could ever arrive. For
// a unidirectional stream whose number the application protocol fixes —
// HTTP/3's control stream is stream 3 — use [Conn.OpenStreamsTo], which picks
// by identifier and, rather than wait for credit, refuses one past the grant
// with [ErrStreamLimit].
func (c *Conn) OpenUniStream(ctx context.Context) (*Stream, error) {
	return c.open(ctx, true)
}

// open is the body of OpenStream and OpenUniStream: the two differ only in
// which counter and grant they read and in the identifier's type bit.
func (c *Conn) open(ctx context.Context, uni bool) (*Stream, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasPeerParams {
		return nil, fmt.Errorf("%w: opening a stream before the handshake delivered the peer's limits", ErrQUIC)
	}
	opened, limit := c.localStreamCountersLocked(uni)
	if *opened >= *limit {
		if err := c.waitStreamCreditLocked(ctx, uni); err != nil {
			return nil, err
		}
	}
	kind := StreamID(1)
	if c.isClient {
		kind = 0
	}
	if uni {
		kind |= 0x02
	}
	*opened++
	id := nthStream(*opened, kind)
	s := newStream(c, id)
	c.streams[id] = s
	return s, nil
}

// localStreamCountersLocked returns how many streams of the kind this end has
// opened and how many the peer allows, for open and its wait to read and
// advance the same pair. Callers hold c.mu.
func (c *Conn) localStreamCountersLocked(uni bool) (opened, limit *uint64) {
	if uni {
		return &c.openedUni, &c.peerMaxStreamsUni
	}
	return &c.openedBidi, &c.peerMaxStreamsBidi
}

// streamsBlockedStateLocked returns the flag that says STREAMS_BLOCKED went
// out for the limit of the kind of stream, and that limit, for the announce,
// the raise and the stale verdict to read the same pair. Callers hold c.mu.
func (c *Conn) streamsBlockedStateLocked(uni bool) (told *bool, limit *uint64) {
	if uni {
		return &c.uniBlockedTold, &c.peerMaxStreamsUni
	}
	return &c.bidiBlockedTold, &c.peerMaxStreamsBidi
}

// raisePeerMaxStreamsLocked takes limit as the peer's stream count for the
// kind of stream when it exceeds the one in force, and gives the
// announcement of the exhaustion back: the next refusal is a new one, which
// STREAMS_BLOCKED says again (announceStreamsBlockedLocked), and the frame
// of the old limit, queued or lost, does not go (staleLocked). It reports
// whether the limit rose. A MAX_STREAMS and the peer's transport parameters
// both raise it here, so neither can leave the flag behind. Callers hold c.mu.
func (c *Conn) raisePeerMaxStreamsLocked(uni bool, limit uint64) bool {
	told, cur := c.streamsBlockedStateLocked(uni)
	if limit <= *cur {
		return false
	}
	*cur = limit
	if *told {
		// The STREAMS_BLOCKED at the old limit may still wait behind the
		// congestion window, and must not leave after this raise (§13.3).
		*told = false
		c.markControlStaleLocked()
	}
	return true
}

// announceStreamsBlockedLocked tells the peer this end is held at its
// MAX_STREAMS for the kind of stream (RFC 9000 §4.6, §19.14), once per
// exhaustion, and the frame carries the limit in force. The frame is due,
// and goes again when its packet is lost, while the announcement stands:
// until the peer raises the limit (raisePeerMaxStreamsLocked) or a refused
// 0-RTT starts the counts over (rejectEarlyLocked) clears the flag. Callers
// hold c.mu.
func (c *Conn) announceStreamsBlockedLocked(uni bool) {
	told, limit := c.streamsBlockedStateLocked(uni)
	if *told {
		return
	}
	*told = true
	frame := uint64(frameStreamsBlocked)
	if uni {
		frame |= 1
	}
	c.control = appendFrame(c.control, frame, *limit)
	c.flushControlLocked()
}

// waitStreamCreditLocked parks under mu until the peer's grant for the
// kind of stream exceeds what this end has opened, the context ends, or
// the connection closes. The waits ride c.openers, which the MAX_STREAMS
// handler broadcasts when the limit rises and closeOnce on the way out; the
// context's expiry broadcasts too, under mu, so a Wait that has not yet
// parked cannot miss it. Called only once a wait is certain: the common
// path, credit at hand, pays nothing for the timer.
func (c *Conn) waitStreamCreditLocked(ctx context.Context, uni bool) error {
	stop := context.AfterFunc(ctx, func() {
		c.mu.Lock()
		c.openers.Broadcast()
		c.mu.Unlock()
	})
	defer stop()
	opened, limit := c.localStreamCountersLocked(uni)
	for *opened >= *limit {
		select {
		case <-c.closed:
			return errClosed
		default:
		}
		// Before the context's test: a caller that only tries, its context
		// already done, is blocked all the same, and §4.6 asks that the peer
		// hear of it.
		c.announceStreamsBlockedLocked(uni)
		if err := ctx.Err(); err != nil {
			return err
		}
		c.openers.Wait()
	}
	return nil
}

// ErrStreamLimit is what [Conn.OpenStreamsTo] returns for an identifier past the
// stream limit of its kind: for a stream this end would open, past the
// MAX_STREAMS the peer granted; for a stream the peer would open, past the
// limit this end announced. Nothing is registered for it.
var ErrStreamLimit = errors.New("quic: stream identifier past the stream limit")

// OpenStreamsTo returns the stream with this identifier, opening the bookkeeping
// for it if nobody has yet. It is how a server answers on the stream a
// request arrived on, and how it opens its own unidirectional streams (the
// HTTP/3 control stream). A stream that already closed comes back non-nil
// but refuses writes — answering on a stream the peer is done with is not
// an error worth a connection.
//
// Picking a stream by identifier is for streams whose numbers the
// application protocol already fixed — HTTP/3's control stream is stream 3
// — and for answering on streams the peer itself opened. Unlike
// [Conn.OpenStream], OpenStreamsTo does not wait for credit: an identifier this
// end would open past the peer's MAX_STREAMS grant, or one the peer would
// open past the limit this end announced, is refused with [ErrStreamLimit]
// and allocates nothing. The first refusal at the peer's grant also queues a
// STREAMS_BLOCKED frame carrying it (RFC 9000 §4.6), once until the peer
// raises the grant, as a waiting OpenStream does. The frame goes, and goes
// again when its packet is lost, until the peer raises the grant, whether
// lower identifiers of the kind are still free or not; a refusal at this
// end's own limit sends nothing. Within the grant, a local identifier used
// out of order opens every lower-numbered stream of its kind (RFC 9000
// §2.1).
//
// A stream of the peer's picked before the peer opens it is the one
// [Conn.AcceptStream] hands out later, and a Read on it waits for the peer.
// Until the peer opens it, [Stream.Write], [Stream.WriteFinal],
// [Stream.CloseWrite], [Stream.Reset] and [Stream.StopSending] return an
// error and send nothing: the peer ends the connection on a frame for a
// stream it has not opened (RFC 9000 §19.8).
func (c *Conn) OpenStreamsTo(id StreamID) (*Stream, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.streams[id]; s != nil {
		return s, nil
	}
	// Within what has been opened and absent from the table means closed
	// (see Conn.streams): a tombstone, deliberately not re-registered.
	count := id.count()
	uni := id&0x02 != 0
	localInitiated := (id&1 == 0) == c.isClient
	opened, limit := c.seenPeerBidi, c.localMaxStreamsBidi
	switch {
	case localInitiated && uni:
		opened, limit = c.openedUni, c.peerMaxStreamsUni
	case localInitiated:
		opened, limit = c.openedBidi, c.peerMaxStreamsBidi
	case uni:
		opened, limit = c.seenPeerUni, c.localMaxStreamsUni
	}
	if count <= opened {
		s := newStream(c, id)
		// Its sending side is over, with nothing left to abandon: writes are
		// refused and a Reset sends nothing. How it ended is not kept, so
		// neither side says it was reset.
		s.sendClosed, s.dataRecvd = true, true
		s.recvDone = true
		// Its end handed to the reader and taken already: a Read answers
		// io.EOF at once, rather than wait for an end nothing would signal,
		// and does not retire a stream the table no longer holds.
		s.readEnded, s.endTaken = true, true
		return s, nil
	}
	if count > limit {
		if localInitiated {
			// The peer's limit is what stopped this end (§4.6, §19.14): it is
			// told, as a waiting OpenStream tells it, whether or not lower
			// identifiers are free. For an identifier the peer would open, the
			// limit is this end's own, and the peer knows it.
			c.announceStreamsBlockedLocked(uni)
		}
		return nil, ErrStreamLimit
	}
	if !localInitiated {
		s := newStream(c, id)
		c.streams[id] = s
		return s, nil
	}
	// Using a local identifier out of order opens every lower-numbered
	// stream of its kind (RFC 9000 §2.1): they are registered so a frame the
	// peer may now legitimately send on one of them — MAX_STREAM_DATA,
	// STOP_SENDING — finds a stream and not an error, and so the table's
	// rule above stays true. The ones the caller never uses live until
	// the connection closes, which is the price of the caller's choice.
	first := opened
	if uni {
		c.openedUni = count
	} else {
		c.openedBidi = count
	}
	for n := first + 1; n <= count; n++ {
		nid := nthStream(n, id)
		c.streams[nid] = newStream(c, nid)
	}
	return c.streams[id], nil
}

// maybeRemoveLocked retires a stream once both directions are done: the
// receive side has handed its FIN or its reset to the reader (readEnded —
// not recvDone, which the read loop sets before the last delta is
// dispatched, and the dispatch finds the stream through this table), and
// the send side has said its final word (FIN or RESET_STREAM). Leaving the table is what marks
// the stream closed (see Conn.streams): frames still in flight for it are
// tolerated rather than reopening it, for as long as the connection lives.
// For peer-initiated streams the slot is granted back with MAX_STREAMS,
// which is what stops a long-lived connection dying of stream arithmetic.
//
// The send side is done once its FIN is sent, not acknowledged. A
// STOP_SENDING that arrives after that is tolerated like any other late
// frame: no RESET_STREAM answers it, and lost data of the stream is still
// sent again, where RFC 9000 §3.5 says an endpoint SHOULD send RESET_STREAM
// instead. That is chosen: answering needs the stream's final size, hence a
// record per closed stream or a scan of the packets in flight that a peer
// could ask for at will, to save at most what was in flight.
//
// A stream the peer opened retires later than that: once it has left the
// accept queue and the application has taken its end (endTaken) — RFC 9000
// §3.2's "Data Read", not "Data Recvd". Retiring on the FIN alone would grant
// the slot back while the stream still sits unaccepted, its bytes unread, so
// a peer opening unidirectional streams with a FIN faster than the
// application accepts them would be bounded by nothing MAX_STREAMS counts. In
// batch mode the callback is the consumer and has already returned when this
// runs, so the FIN is the end taken.
// Callers hold c.mu.
func (c *Conn) maybeRemoveLocked(s *Stream) {
	if !s.sendClosed {
		return
	}
	if c.streams[s.id] != s {
		// Already retired, or a stream the table no longer holds — one a
		// refused 0-RTT reset, whose identifier the next stream opened
		// took — whose retirement must not take that stream's entry.
		return
	}
	handed, taken := s.endState()
	if !handed {
		return // the read loop retires it once the end is dispatched
	}
	peerInitiated := (s.id&1 == 0) != c.isClient
	if peerInitiated && !c.batchMode && (s.queued || !taken) {
		return
	}
	if _, held := c.resetIDs[s.id]; peerInitiated && s.writeReset && held {
		// The RESET_STREAM this end answered with may still be in flight,
		// and it left ungated (onStopSendingLocked): granting the slot back
		// now would let a peer that never acknowledges open, finish and stop
		// stream after stream, each leaving one more tracked packet and
		// reset identifier, past the limit it was given. The slot waits
		// for the record to go (pruneResetIDsLocked retires the stream), so
		// what the peer's resets keep in flight is bounded by the stream
		// limit.
		return
	}
	delete(c.streams, s.id)
	c.dropStreamDeadlinesLocked(s)
	if peerInitiated { // grant the slot back
		c.returnStreamSlotLocked(s.id&0x02 != 0)
	}
}

// dropUnreadLocked gives up the bytes still in this stream's read buffer and
// reports how many there were, for the connection window. The stream's own
// window earns no grant for them: the application has just said it wants
// nothing more from this stream, and §3.3 has MAX_STREAM_DATA leave in the
// "Recv" state only. Callers hold conn.mu.
func (s *Stream) dropUnreadLocked() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := uint64(len(s.buf))
	if n == 0 {
		return 0
	}
	s.buf = nil
	s.recvQ.consumed += n
	return n
}

// retireTaken retires a stream whose end the application has just taken,
// and sends the MAX_STREAMS grant that may have earned. Called by
// Stream.Read with no locks held.
func (c *Conn) retireTaken(s *Stream) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maybeRemoveLocked(s)
	if len(c.grants) > 0 {
		c.flushControlLocked()
	}
}

// returnStreamSlotLocked grants a retired peer stream's slot back with
// MAX_STREAMS, an eighth of the initial limit at a time rather than one
// slot per stream. The grant leaves at once in a packet of its own
// (flushControlLocked), so one per stream would be one datagram per request
// on a connection serving small requests — measured at 1.0 per request over
// HTTP/3, as many as the responses. RFC 9000 §4.6 leaves when and how many
// to the implementation; returning an eighth at a time keeps the peer's
// credit within an eighth of what one-per-stream would give it, and the
// grant never waits on the peer saying it is blocked, which §4.6 forbids:
// it follows retirements alone. A limit under 8 still returns every slot.
//
// The batch holds only while the peer is far from the limit. Once it has
// opened to within a batch of it, every slot comes back at once: a peer
// keeping most of its streams open and cycling a few short ones would
// otherwise stay up to an eighth under the concurrency the limit announces
// — 90 kept open of 100, 10 short ones finished, and the 101st would wait on
// two more retirements. A server answering one small request at a time
// stays far from the limit, so its grants still go by the batch.
//
// The rule is read on both events that move the peer toward it: a
// retirement here, and the peer opening streams (grantHeldStreamSlotsLocked
// from streamFor). Read on retirements alone, slots retired while the peer is
// far from the limit would stay in the batch when it then opens up to the
// limit with none of its streams finishing — the case above, reached by the
// other road, with nothing left to release them, since §4.6 does not let a
// grant wait on STREAMS_BLOCKED.
//
// The limit is raised as the grant is queued, not when it leaves — the
// same choice as recvQuota.nextMax, with the same reason. Callers hold c.mu.
func (c *Conn) returnStreamSlotLocked(uni bool) {
	if uni {
		c.retiredUni++
	} else {
		c.retiredBidi++
	}
	c.grantHeldStreamSlotsLocked(uni)
}

// grantHeldStreamSlotsLocked grants the retired slots held back, when the
// batch is full or the peer has opened to within a batch of its limit
// (returnStreamSlotLocked). Callers hold c.mu.
func (c *Conn) grantHeldStreamSlotsLocked(uni bool) {
	limit, retired, seen, initial, typ := &c.localMaxStreamsBidi, &c.retiredBidi, c.seenPeerBidi, c.params.InitialMaxStreamsBidi, uint64(frameMaxStreams)
	if uni {
		limit, retired, seen, initial, typ = &c.localMaxStreamsUni, &c.retiredUni, c.seenPeerUni, c.params.InitialMaxStreamsUni, frameMaxStreams|1
	}
	batch := max(1, initial/8)
	if *retired == 0 || *retired < batch && *limit-seen >= batch {
		return
	}
	*limit += *retired
	*retired = 0
	c.grants = appendFrame(c.grants, typ, *limit)
}

// CreditPolicy says when the bytes a batch consumer receives through
// [Conn.OnStreamFrames] earn the peer new flow-control credit.
type CreditPolicy uint8

const (
	// CreditOnDelivery credits bytes as the callback receives them: the
	// transport settles flow control, and the consumer has nothing to do.
	CreditOnDelivery CreditPolicy = iota

	// CreditOnRelease moves crediting from the transport to the consumer:
	// delivered bytes earn the peer no new credit until the consumer calls
	// [Conn.ReleaseStreamBytes] for them — which it must, for every
	// delivered byte, or the peer's sending starves at the windows' initial
	// values. What it buys: the peer can never hold more unacknowledged
	// memory than the consumer admits to retaining, where crediting on
	// delivery re-opens the window for bytes the consumer still holds.
	CreditOnRelease
)

// OnStreamFrames registers a callback that receives each packet's stream
// deltas as a group, ordered within each stream by the transport.
//
// It is the seam an all-batch layer needs. [Conn.AcceptStream] gives streams
// one at a time, which is the ordinary shape and throws away what the
// network already knew: a datagram carried frames for several streams at
// once, and they belong together. A caller that wants a batch takes it here.
//
// # What the callback receives
//
// Stream frames ([Frame.IsStream]) carry ordered byte deltas: the transport has
// already reassembled retransmissions and reordering, so Data always extends
// the stream exactly where the previous delivery ended, and Fin marks the
// delta that completes the stream. Frames with Type FrameResetStream report
// a peer that abandoned the stream; whatever was assembled from it should be
// forgotten. A frame with Type FrameStopSending reports a peer that stopped
// reading a stream this end sends on: the transport has already abandoned
// the sending side and answered RESET_STREAM (RFC 9000 §3.5), so further
// writes fail, and [Frame.Code] is the peer's code: read it there, since
// [Stream.WasReset] gives the RESET_STREAM's when the peer sent both. It
// comes once per stream, in the packet's order, even in a packet that
// carries nothing else.
// Everything borrows the connection's buffers and is valid only
// for the call — the batch contract.
//
// # Registering switches the connection to batch mode
//
// The accept queue stops filling and per-stream read buffering stops: the
// callback is the consumer, and buffering a second copy for a Read nobody
// calls would hold window credit against memory nothing will release.
// [Stream.Read] on a stream that arrives after the switch gets no bytes: it
// waits for the stream's end or the connection's close.
// The switch is one-way, and mixing the modes is not supported: register
// before consuming anything, which is what ServeH3Conn does. A caller that
// Reads first and registers after gets what no Read took, per stream, as
// one delta each, with the stream's end — its FIN, or a FrameResetStream —
// when no Read took it either; arrival order across streams and
// STOP_SENDING are lost then. A stream already retired by then — one this
// end opened, done both ways — has left the connection, and what it holds
// stays for its Read.
//
// # What arrived first is not lost
//
// The read loop starts inside accept and [Dial], so packets can arrive
// before a caller has had a chance to register. Those deltas are held —
// bounded by the connection receive window, since none of them has been
// credited yet — and replayed here, in order, on the goroutine that
// registers. The replay settles flow control exactly as live delivery does:
// automatically, or not at all under [CreditOnRelease].
//
// # Credit
//
// credit says when delivered bytes earn the peer new flow-control credit:
// as the callback receives them ([CreditOnDelivery], the zero value), or
// only once the consumer releases them ([CreditOnRelease]). It applies to
// the replay above as to every later delivery.
//
// The callback runs on the connection's read goroutine and must not block on
// this connection — blocking is what stops the read loop, which is the
// back-pressure a caller wants and never a way to wait for something the
// read loop must deliver.
//
// An error the callback returns ends the connection, and [Conn.Err] reports
// it: it is for a peer that broke the protocol above, never a way to refuse
// one batch or one stream. The peer reads INTERNAL_ERROR in its
// CONNECTION_CLOSE, or CRYPTO_ERROR, 0x0100 plus the alert (RFC 9001
// §4.8), for an error that wraps a [crypto/tls.AlertError]; for a
// replayed batch as for a live one.
//
// It panics on a credit that is neither of the two, and on a nil f, before
// it changes anything: both are the caller's code, not data, and the switch
// being one-way, nil does not undo it.
func (c *Conn) OnStreamFrames(credit CreditPolicy, f func([]Frame) error) {
	if credit > CreditOnRelease {
		panic(fmt.Sprintf("quic: OnStreamFrames credit %d is neither CreditOnDelivery nor CreditOnRelease", credit))
	}
	if f == nil {
		panic("quic: OnStreamFrames needs a callback, and nil is none")
	}
	c.deliverMu.Lock()
	defer c.deliverMu.Unlock()
	c.mu.Lock()
	c.manualCredit = credit == CreditOnRelease
	c.mu.Unlock()
	c.onFrames = f
	held, lost := c.pending, c.pendingLost
	c.pending, c.pendingBytes = nil, 0
	c.mu.Lock()
	c.batchMode = true
	streams := make([]*Stream, 0, len(c.streams))
	for _, s := range c.streams {
		streams = append(streams, s)
	}
	c.mu.Unlock()

	// Read buffers stop here: nothing will Read them, and every byte in them
	// is either in held already or, when held was abandoned, about to be
	// replayed from them. Nothing is credited for them here — the replay
	// settles what it delivers, once.
	//
	// The end goes with them as the read side holds it: handed to it
	// (readEnded) and not yet taken by a Read, a FIN marks the bytes — or an
	// empty frame of its own, when a Read took every byte but not the end —
	// and a reset follows them as a RESET_STREAM. readEnded, not recvDone:
	// deliver sets recvDone before the last delta is dispatched, and the
	// registration may run between the two, holding deliverMu; the delta is
	// then handed after these frames, with its FIN, and a FIN here too would
	// close the stream short of it (TestARegistrationBetweenDeliverAndDispatchHandsTheFINOnce).
	// The frames carry no offset: frame.go keeps it for the transport, and
	// the caller reads the deltas in order.
	var leftovers []Frame
	for _, s := range streams {
		s.mu.Lock()
		end := s.readEnded && !s.endTaken && !s.sendOnly() // a stream with no receive side is born ended
		if fin := end && !s.readReset; len(s.buf) > 0 || fin {
			leftovers = append(leftovers, Frame{Type: frameStream, StreamID: s.id, Data: s.buf, Fin: fin, stream: s})
		}
		if end && s.readReset {
			leftovers = append(leftovers, Frame{Type: FrameResetStream, StreamID: s.id, value: s.readCode, stream: s})
		}
		s.buf = nil
		s.mu.Unlock()
	}
	// A Read that took bytes did so under its stream's lock before the loop
	// above took it, so the flag is visible now: held then repeats bytes a
	// Read already credited, and the buffers are the only faithful source.
	if lost || c.readTaken.Load() {
		c.pendingLost = true
		// Stable: a stream's bytes stay ahead of its reset.
		slices.SortStableFunc(leftovers, func(a, b Frame) int { return cmp.Compare(a.StreamID, b.StreamID) })
		held = nil
		if len(leftovers) > 0 {
			held = [][]Frame{leftovers}
		}
	}

	for _, batch := range held {
		if err := f(batch); err != nil {
			// The close the read loop sends for the same error (framesIn
			// returns it, and the loop aborts): a Close here would tell the
			// peer NO_ERROR, a clean goodbye for a refusal. abort takes mu
			// under deliverMu, the order the two always take.
			c.abort(err)
			return
		}
		c.settleBatchConsumption(batch)
	}
	// A stream whose end was just handed retires now, as the read loop
	// retires one whose end it dispatches (framesIn): the end arrived in
	// Read mode, where a stream the peer opened waits in the table for a
	// Read to take its end, and nothing else would retire it — its
	// MAX_STREAMS slot would never go back.
	c.mu.Lock()
	for _, batch := range held {
		for _, fr := range batch {
			if fr.Fin || fr.Type == FrameResetStream {
				if s := c.streams[fr.StreamID]; s != nil {
					c.maybeRemoveLocked(s)
				}
			}
		}
	}
	if len(c.grants) > 0 {
		c.flushControlLocked()
	}
	c.mu.Unlock()
}

// cloneFrames copies frames out of the buffers they borrow, which is what
// holding them past the call that parsed them requires. Their bytes share
// one allocation: a copy apiece cost a size class per frame, eight bytes for
// one, on top of the Frame — what holdPending charges is the Frame and its
// bytes, nothing more. A frame without bytes keeps a nil Data.
func cloneFrames(fs []Frame) []Frame {
	out := make([]Frame, len(fs))
	total := 0
	for i := range fs {
		total += len(fs[i].Data)
	}
	buf := make([]byte, 0, total)
	for i, f := range fs {
		if n := len(f.Data); n > 0 {
			buf = append(buf, f.Data...)
			f.Data = buf[len(buf)-n : len(buf) : len(buf)]
		} else {
			f.Data = nil
		}
		out[i] = f
	}
	return out
}
