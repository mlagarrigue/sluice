package httpstream

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/mlagarrigue/sluice"
)

// h2Applied is a batch the handler has answered, on its way back to the
// responder to be framed.
type h2Applied struct {
	b   h2Batch
	res []Response
	err error
}

// call runs the handler over one batch and sends what it returned to the
// responder. The reader starts it on a goroutine of its own, so that a batch
// that arrives while the handler is busy with another is not held behind it.
// A handler that waits on something per call — a gateway's window, a round
// trip — would otherwise pay that wait once per batch, in sequence: a stream
// that arrives during a call would wait for that call, then for its own,
// where HTTP/1.1 carries the same request on a connection of its own and
// waits once. Measured on the comparison study's unit scenario (a 2 ms
// gateway window, 8,000 requests per second, 256 and 1,024 connections), the
// HTTP/2 p99 is 0.96-1.06 times the HTTP/1.1 figure, against 1.35-1.63 with
// the calls in sequence, and the p50 0.96-1.00 against 1.12-1.22.
//
// The calls in flight on a connection are bounded by
// [Config.MaxConcurrentStreams], since each holds a stream slot; the send on
// out never blocks. Starting the goroutine costs 2.3% of a request answered
// alone, about half a microsecond on one core (BenchmarkH2FromNetHTTP/plain);
// reusing call goroutines is the known way down if that ever matters more
// than the p99 above.
func (s *h2Conn) call(b h2Batch, out chan<- *h2Applied) {
	answered := false
	defer func() {
		if !answered {
			// runtime.Goexit in the handler (a t.FailNow, say) runs the
			// deferred calls and ends this goroutine without a result;
			// apply's recover sees no panic. Left unanswered, the batch
			// keeps inFlight up for good: the connection never goes idle
			// and its stream slots never come back.
			closeBodies(b.reqs)
			out <- &h2Applied{b: b, err: errors.New("httpstream: the handler exited its goroutine without answering")}
		}
	}()
	s.peer.stamp(b.reqs)
	interim := stampInterim(b.reqs, func(i int) uint64 { return uint64(b.ids[i]) }, s)
	res, err := apply(b.ctx, s.handler, sluice.Batch[Request]{Items: b.reqs}, s.cfg.EarlyData)
	interim.close()
	closeBodies(b.reqs)
	if err != nil {
		reportFailure(s.cfg.logger(), err)
	}
	answered = true
	out <- &h2Applied{b: b, res: res, err: err}
}

// closeBodies ends the streamed bodies of a batch whose handler has
// returned: they are valid during the call and no longer.
func closeBodies(reqs []Request) {
	for i := range reqs {
		if body := reqs[i].body; body != nil {
			body.q.close()
		}
	}
}

// answer hands what the handler returned for one batch to the writer. It is
// the responder goroutine.
//
// The heads of a batch are framed into one buffer and queued together, so the
// writer can interleave their bodies rather than serve them in order — a
// large response holds no small one behind it. The buffer is the batch's own,
// an h2Sent: deliver returns once it is queued, so the next batch is answered
// while this one waits for credit, and the writer hands the buffer back once
// it has finished with every byte of it.
//
// It runs in this order: a handler failure turned into a 500 per request;
// each head framed into the batch's buffer, a refused one replaced by a 500
// or a reset; the jobs built over the buffer, each streamed answer given a
// streamer; the batch's context released, or left to the streamers; the
// batch delivered to the writer; the streamers started.
//
// Every request of b is answered once: by the writer, for a buffered answer,
// when its job leaves its hands; here for a stream reset because nothing
// could be framed; by its streamer for a streamed body, once it has ended.
func (s *h2Conn) answer(got *h2Applied) {
	b, res, err := got.b, got.res, got.err
	if err != nil {
		// The handler panicked, or answered a number of requests that does
		// not match what it was given. Neither is the peer's doing and
		// neither is a reason to lose the other streams on this connection:
		// each request of the batch is answered 500 and the connection
		// carries on, where a GOAWAY would make every request in flight pay
		// for one handler's bug.
		res = make([]Response, len(b.reqs))
		for i := range res {
			res[i] = transportError(500)
		}
	}

	// Header blocks are framed at the protocol's floor, not at the peer's
	// SETTINGS_MAX_FRAME_SIZE. The heads are framed here, on the responder,
	// and written later by the writer; a peer that lowers the setting in
	// between — it may, down to this floor — would receive HEADERS over its
	// new limit and end the connection with FRAME_SIZE_ERROR. DATA reads the
	// live value at write time, so only headers needed this. A block over
	// 16384 bytes is rare, and costs one CONTINUATION more when it happens.
	const maxFrame = defaultMaxFrameSize
	s.date = dateFor(time.Now())
	sent := s.w.sent()
	s.answers = s.answers[:0]
	for i, r := range res {
		method := b.reqs[i].Method
		status := r.Status
		if status == 0 {
			status = 200
		}
		_, noBody := noLengthAndBody(status, method)
		body, stream := r.Body, r.Stream
		if noBody {
			// A HEAD or 204/304 response states nothing it shouldn't, and
			// sends nothing it shouldn't either: the producer is never
			// pulled, the same way the HTTP/1.1 path never writes res.Body
			// for these.
			body, stream = nil, nil
		}
		a := h2Answer{id: b.ids[i], from: len(sent.out), body: body, stream: stream, job: -1}
		if rb := b.reqs[i].body; rb != nil {
			// A body the client may still be sending: RST_STREAM(NO_ERROR)
			// after the response tells it to stop (RFC 9113 §8.1).
			a.unread = rb.q.unread()
		}
		if stream != nil {
			a.length, a.trailers = r.ContentLength, r.Trailers
		}
		out, err := s.appendHead(sent.out, a.id, method, r, maxFrame)
		mid := len(out)
		if err == nil && r.Trailers != nil && !noBody && !r.streamed() {
			// A body in hand has its trailers framed now, behind its head:
			// a refusal is still a 500 rather than a reset.
			out, err = s.appendTrailers(out, a.id, r, maxFrame)
		}
		if err != nil {
			// A response this package will not put on the wire — an injected
			// header, a status no version of HTTP carries, a body and a
			// stream at once. The caller's bug, answered as one, on its own
			// stream and nobody else's.
			sent.out = sent.out[:a.from]
			a.body, a.stream = nil, nil
			a.trailers = nil
			r = transportError(500)
			if out, err = s.appendHead(sent.out, a.id, method, r, maxFrame); err != nil {
				// The peer's SETTINGS_MAX_HEADER_LIST_SIZE is under the
				// line's own two fields: the status alone, which fits
				// wherever any answer does.
				r = Response{Status: 500}
				out, err = s.appendHead(sent.out, a.id, method, r, maxFrame)
			}
			if err != nil {
				_ = s.w.reset(a.id, errInternalError) // and forgets it
				a.skip = true
				s.answers = append(s.answers, a)
				continue
			}
			if _, none := noLengthAndBody(r.Status, method); !none { // the 500's status, not the refused 204's or 304's
				a.body = r.Body
			}
			mid = len(out)
		}
		sent.out = out
		a.mid, a.to = mid, len(sent.out)
		s.answers = append(s.answers, a)
	}

	// Two passes, because appending to sent.out may move it: the heads are
	// sliced only once the buffer has stopped growing. A streamed answer
	// takes its streamer here, and its head job tells the streamer what
	// became of it: the jobs are read through sent only until deliver, from
	// where the writer may finish them all and hand sent to the next batch.
	pulls := s.pulls[:0]
	for i := range s.answers {
		a := &s.answers[i]
		if a.skip {
			continue
		}
		a.job = len(sent.jobs)
		var tail []byte
		if a.mid < a.to {
			tail = sent.out[a.mid:a.to]
		}
		j := h2Job{
			id:   a.id,
			head: sent.out[a.from:a.mid],
			data: a.body,
			tail: tail,
			end:  len(a.body) > 0 || tail != nil,
			// A response with neither a body nor a stream carries END_STREAM
			// on its head, so it closes the stream without a DATA frame.
			closes:     a.stream == nil,
			resetAfter: a.unread,
		}
		if a.stream != nil {
			st := s.streamer()
			st.id, st.stream, st.length, st.trailers, st.unread = a.id, a.stream, a.length, a.trailers, a.unread
			j.notify = &st.head
			pulls = append(pulls, st)
		}
		sent.jobs = append(sent.jobs, j)
	}
	s.pulls = pulls
	if b.ctx != nil {
		if len(pulls) == 0 {
			// Nothing of the batch is still being pulled: its context ends
			// now, as its buffered answers go to the writer.
			defer s.calls.release(b.ctx, b.ids)
		} else {
			// A producer may read the batch's context while it is pulled:
			// the last streamer of the batch to finish ends it.
			b.ctx.pulled.Store(int32(len(pulls))) //nolint:gosec // G115: at most MaxConcurrentStreams, 4096
			for _, st := range pulls {
				st.ctx, st.ids = b.ctx, b.ids
			}
		}
	}
	failed := s.w.deliver(sent) != nil

	// The streamed ones leave the responder: each is pulled on a goroutine
	// of its own (h2Streamer.loop), once its head is out — its DATA may not
	// overtake its HEADERS — so a producer that takes its time holds no
	// other answer of the connection, and the responder goes on to the next
	// batch at once. A producer still never runs ahead of the socket: what
	// is held is one batch per stream (see h2Writer.extend), and, since the
	// writer waits for credit instead of refusing, a streamed response may
	// be any size the peer is willing to receive.
	k := 0
	for i := range s.answers {
		a := &s.answers[i]
		switch {
		case a.skip:
			s.answered()
		case a.stream != nil:
			st := pulls[k]
			k++
			if failed {
				st.done()
				continue
			}
			st.start()
		}
	}
	clear(s.pulls) // the streamers are theirs now, or back on the free list
}

// answered counts one request as answered: its stream no longer counts
// against [Config.MaxConcurrentStreams] on this end's side, and the
// responder rechecks whether a drained connection is done.
func (s *h2Conn) answered() {
	s.answeredSinceDrain.Store(true)
	s.inFlight.Add(-1)
	select {
	case s.settled <- struct{}{}:
	default:
	}
}

// appendHead frames a response's HEADERS, and its CONTINUATION frames if the
// block does not fit one. s.date is the batch's Date value, set by answer.
func (s *h2Conn) appendHead(dst []byte, id uint32, method []byte, r Response, maxFrame int) ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	status := r.Status
	if status == 0 {
		status = 200
	}
	if err := checkStatus(status); err != nil {
		return nil, err
	}
	noLength, noBody := noLengthAndBody(status, method)
	block := appendHPACKStatus(s.block[:0], status)
	// listSize is RFC 9113 §6.5.2's measure — names and values uncompressed,
	// plus 32 per field — of what this block decodes to at the peer.
	listSize := uint64(len(":status") + 3 + 32)
	dated, err := datedBy(r.Headers)
	if err != nil {
		return nil, err
	}
	if !dated {
		// RFC 9110 §6.6.1's Date, as the h1 writer adds it and where: on
		// every final response the handler did not date itself, first after
		// :status. The static table names the field (entry 33); the value
		// is the batch's, formatted once.
		block = appendHPACKInt(block, hpackDateIndex, 4, 0x00)
		block = appendHPACKString(block, s.date)
		listSize += uint64(len("date")+len(s.date)) + 32
	}
	s.names = s.names[:0]
	for _, h := range r.Headers {
		// h.Name and h.Value stay []byte into appendHPACK: a string binding
		// here allocates twice per response field on the encode hot path.
		// A name the handler spelled in HTTP/1.1 case goes on the wire
		// lowercase (RFC 9113 §8.2.1), from a copy: the handler's bytes are
		// borrowed, never written. lowerName is one pass over the name,
		// which is what the refusal it replaces cost.
		name := lowerName(h.Name, &s.names)
		// The h1 writer's octet rule: HPACK carries any byte, and a name
		// with a space or a colon is a second field at the first hop that
		// re-serialises this response toward HTTP/1.1.
		if !isToken(name) {
			return nil, fmt.Errorf("%w: response header %q is not a token", ErrMalformed, h.Name)
		}
		if hasCRLF(h.Value) {
			return nil, ErrHeaderInjection
		}
		if hasFieldControl(h.Value) {
			return nil, fmt.Errorf("%w: the value of %q holds a control character", ErrMalformed, h.Name)
		}
		if err := checkResponseField(name); err != nil {
			return nil, err
		}
		// The output half of §8.2.2's rule, mirrored on the input half
		// above: a response generated with a connection-specific field is
		// malformed, and a conformant client MUST reject it — so a handler's
		// HTTP/1.1 habit ("connection: close") must fail here, as the
		// caller's bug it is, rather than there, as the whole response.
		// Content-length is the h1 writer's refusal for the h1 writer's
		// reason: framing is this package's to state, and a second opinion
		// on it is the smuggling class arriving from the inside.
		// TE, whose §8.2.2 exception holds in a request alone, was refused
		// above by checkResponseField as a request's field.
		if connectionSpecific(name) {
			return nil, fmt.Errorf("%w: the connection-specific response field %q", ErrMalformed, h.Name)
		}
		if string(name) == "content-length" {
			return nil, fmt.Errorf("%w: content-length is set by the writer, not the caller", ErrMalformed)
		}
		// The h1 writer's refusal too: a Trailer on a response without
		// Trailers promises fields that never come.
		if string(name) == "trailer" {
			if r.Trailers == nil {
				return nil, fmt.Errorf("%w: trailer announced on a response without Trailers", ErrMalformed)
			}
			if bodilessStatus(status) {
				continue // announces what will not follow
			}
		}
		block = appendHPACK(block, name, h.Value)
		listSize += uint64(len(name)+len(h.Value)) + 32
	}
	if n, ok := statedLength(r, noLength, noBody); ok {
		var digits [20]byte
		v := strconv.AppendInt(digits[:0], n, 10)
		block = appendHPACK(block, "content-length", v)
		listSize += uint64(len("content-length")+len(v)) + 32
	}
	s.block = block
	// The peer's SETTINGS_MAX_HEADER_LIST_SIZE is advisory (§6.5.2), but a
	// peer that set it will likely refuse a longer block, and a refused
	// response is one the handler never hears about. Refused here instead,
	// it becomes the 500 a handler bug gets — the same treatment HTTP/3
	// gives the peer's MAX_FIELD_SECTION_SIZE.
	if limit := s.peerMaxHeaderList.Load(); limit > 0 && listSize > uint64(limit) {
		return nil, fmt.Errorf("%w: a header list of %d bytes, over the peer's %d limit",
			ErrMalformed, listSize, limit)
	}

	// A block larger than one frame goes out as HEADERS followed by
	// CONTINUATION, which is what those frames are for. END_HEADERS marks the
	// last piece and nothing else may be interleaved between them — the same
	// rule this server enforces on the way in.
	flags := byte(0)
	if noBody || (len(r.Body) == 0 && !r.streamed() && r.Trailers == nil) {
		flags |= flagEndStream
	}
	return appendHeaderFrames(dst, id, flags, block, maxFrame)
}

// appendTrailers frames a response's trailer section as a header block
// carrying END_STREAM (RFC 9113 §8.1), held to [checkTrailer] and to the
// peer's SETTINGS_MAX_HEADER_LIST_SIZE as the head is. Its fields go on the
// wire lowercase, from copies, as the head's do.
func (s *h2Conn) appendTrailers(dst []byte, id uint32, r Response, maxFrame int) ([]byte, error) {
	return s.appendTrailersWith(&s.h2Scratch, dst, id, r, maxFrame)
}

// appendTrailersWith is appendTrailers on scratch of the caller's: a
// streamer frames its trailers on its own goroutine, beside the responder.
// Nothing else it reads is the responder's — the encoder is stateless
// (hpack_encode.go), and the peer's limit is an atomic.
func (s *h2Conn) appendTrailersWith(sc *h2Scratch, dst []byte, id uint32, r Response, maxFrame int) ([]byte, error) {
	fields, err := r.trailers()
	if err != nil {
		reportPanic(s.cfg.logger(), err)
		return nil, err
	}
	block := sc.block[:0]
	var listSize uint64
	sc.names = sc.names[:0]
	for _, h := range fields {
		name := lowerName(h.Name, &sc.names)
		block = appendHPACK(block, name, h.Value)
		listSize += uint64(len(name)+len(h.Value)) + 32
	}
	sc.block = block
	if limit := s.peerMaxHeaderList.Load(); limit > 0 && listSize > uint64(limit) {
		return nil, fmt.Errorf("%w: a trailer list of %d bytes, over the peer's %d limit",
			ErrMalformed, listSize, limit)
	}
	return appendHeaderFrames(dst, id, flagEndStream, block, maxFrame)
}

// appendHeaderFrames frames one header block as HEADERS and as many
// CONTINUATION frames as maxFrame makes it need; flags are the HEADERS
// frame's, END_HEADERS aside, which lands on whichever frame is last.
func appendHeaderFrames(dst []byte, id uint32, flags byte, block []byte, maxFrame int) ([]byte, error) {
	var err error
	first, rest := block, []byte(nil)
	if len(block) > maxFrame {
		first, rest = block[:maxFrame], block[maxFrame:]
	} else {
		flags |= flagEndHeaders
	}
	if dst, err = appendH2Frame(dst, h2Frame{Type: frameHeaders, Flags: flags, StreamID: id, Payload: first}); err != nil {
		return nil, err
	}
	for len(rest) > 0 {
		n := min(len(rest), maxFrame)
		var f byte
		if n == len(rest) {
			f = flagEndHeaders
		}
		if dst, err = appendH2Frame(dst, h2Frame{Type: frameContinuation, Flags: f, StreamID: id, Payload: rest[:n]}); err != nil {
			return nil, err
		}
		rest = rest[n:]
	}
	return dst, nil
}

// h2Streamer pulls one streamed response on a goroutine of its own, so that
// a producer that takes its time holds no other answer of the connection —
// a later one, buffered or streamed, or one of the same batch. Pulled on the
// responder, a stream that keeps yielding would hold every response behind it
// for as long as it lasts, and WriteTimeout, which bounds the time without
// progress, would never step in: the stream is progressing. A browser has one
// HTTP/2 connection per origin, so it would hold the page.
//
// What it costs is the hand-off to its goroutine: the copy of each batch into
// the job is owed either way (h2Writer.extend). How many run at once is
// bounded by [Config.MaxConcurrentStreams], since each holds its stream's
// slot until answered. A producer that never returns keeps its goroutine, and
// the end of the connection waits for it.
//
// A streamer is recycled through the connection's free list with its
// buffers and its goroutine, which parks on wake between two answers: a
// goroutine started per response cost +88% on BenchmarkH2StreamBody
// (chunks=1, paired A/B), most of it the new goroutine's stack growing to
// what the pull needs, every time. The list holds no more streamers than
// are in use, and one (done): a burst gives back its goroutines and buffers
// as it ends, even while a long streamed answer keeps the connection from
// idling. It is trimmed to one with its buffers shed when the connection
// goes idle (trimStreamers), and emptied when it ends (stopStreamers).
type h2Streamer struct {
	s *h2Conn
	// wake starts the parked goroutine on the answer just set; closed, it
	// ends the goroutine.
	wake chan struct{}

	id       uint32
	stream   sluice.Stream[[]byte]
	length   int64
	trailers func() []Header
	unread   bool
	// ctx and ids are the handler batch's: the last streamer of the batch
	// to finish releases its context (batchCtx.pulled).
	ctx *batchCtx
	ids []uint32

	// head is what became of the answer's head job; the body is pulled only
	// once the head is out.
	head h2HeadOutcome

	// Two jobs, alternating — one may be queued or in flight while the
	// other, done, is ready to be reused with its buffer (see
	// h2Writer.extend for why two and never more) — the one the last batch
	// went to.
	jobs [2]h2Job
	cur  *h2Job
	// tail is the framed trailer section, held until finish has seen it
	// written; scratch is what framing it borrows.
	tail    []byte
	scratch h2Scratch
}

// streamer takes a streamer from the free list, or makes one.
func (s *h2Conn) streamer() *h2Streamer {
	s.streamersMu.Lock()
	var st *h2Streamer
	if n := len(s.streamers); n > 0 {
		st = s.streamers[n-1]
		s.streamers[n-1] = nil
		s.streamers = s.streamers[:n-1]
	}
	s.streamersOut++
	s.streamersMu.Unlock()
	if st == nil {
		st = &h2Streamer{s: s, wake: make(chan struct{}, 1)}
		go st.loop()
	}
	// Both jobs start free: done is what marks a job as reusable.
	st.jobs[0].done, st.jobs[1].done = true, true
	st.cur = nil
	st.head = h2HeadOutcome{}
	return st
}

// trimStreamers lets go of the streamers a burst left on the free list but
// one, once the connection is idle: each holds its jobs' buffers. The one
// kept sheds what a large body grew.
func (s *h2Conn) trimStreamers() {
	s.streamersMu.Lock()
	if len(s.streamers) > 1 {
		for _, st := range s.streamers[1:] {
			close(st.wake)
		}
		clear(s.streamers[1:])
		s.streamers = s.streamers[:1]
	}
	if len(s.streamers) == 1 {
		s.streamers[0].shed()
	}
	s.streamersMu.Unlock()
}

// shed drops the buffers of a streamer on the free list that are larger than
// an ordinary batch needs, as [h2Writer.shed] does for the writer's, once the
// connection is idle. Its jobs are done and no pull runs, so nothing else
// holds them; the next large body allocates again, once.
func (st *h2Streamer) shed() { st.trim(h2KeptOut) }

// trim drops the buffers of a streamer whose answer is over that are larger
// than bound. done trims to a round's budget at the end of every answer, so
// that what a producer's large batches grew — each job up to twice
// MaxWriteBufferBytes and a batch — is not kept for as long as the
// connection stays busy; shed trims further once it is idle.
func (st *h2Streamer) trim(bound int) {
	for _, b := range []*[]byte{&st.tail, &st.jobs[0].data, &st.jobs[1].data, &st.scratch.block, &st.scratch.names} {
		if cap(*b) > bound {
			*b = nil
		}
	}
}

// stopStreamers ends the goroutines of the streamers on the free list: the
// connection is over, and every streamer is back on it (see pulling).
func (s *h2Conn) stopStreamers() {
	s.streamersMu.Lock()
	for _, st := range s.streamers {
		close(st.wake)
	}
	clear(s.streamers)
	s.streamers = nil
	s.streamersMu.Unlock()
}

// start hands the answer just set to the streamer's goroutine.
func (st *h2Streamer) start() {
	st.s.pulling.Add(1)
	st.wake <- struct{}{} // never blocks: one wake per answer, taken before done
}

// loop is the streamer's goroutine: for each answer, the body once the head
// is out, then the streamer's end.
func (st *h2Streamer) loop() {
	for range st.wake {
		s := st.s
		if s.w.awaitHead(&st.head) == nil {
			st.body()
		}
		st.done()
		s.pulling.Done()
	}
}

// done ends the streamer's answer: its batch's context once it is the last
// of the batch, its stream counted as answered, the streamer back on the
// free list. Nothing of st is touched after that.
func (st *h2Streamer) done() {
	s := st.s
	s.w.quiesce(&st.jobs)
	// The writer holds neither job now, or has failed and reads them no more.
	st.trim(max(h2KeptOut, s.cfg.Advanced.MaxWriteBufferBytes))
	if st.ctx != nil && st.ctx.pulled.Add(-1) == 0 {
		s.calls.release(st.ctx, st.ids)
	}
	st.stream, st.trailers, st.ctx, st.ids = nil, nil, nil, nil
	s.streamersMu.Lock()
	s.streamersOut--
	s.streamers = append(s.streamers, st)
	// No more on the list than are in use, and one: what a burst used ends
	// with it, rather than when the connection next idles — which one
	// long streamed answer can put off for as long as it lasts. The ones
	// past the bound end their goroutine, st's own once loop returns here.
	for keep := max(1, s.streamersOut); len(s.streamers) > keep; {
		n := len(s.streamers) - 1
		close(s.streamers[n].wake)
		s.streamers[n] = nil
		s.streamers = s.streamers[:n]
	}
	s.streamersMu.Unlock()
	s.answered()
}

// body pulls a streamed response and hands each producer batch to the
// writer, which frames what has accumulated as however many DATA frames the
// credit and the round's budget allow.
//
// The hand-off copies the batch into the job's own buffer — the batch
// contract forbids retaining it — and returns without waiting for the wire:
// a batch that arrives while the writer is in a write joins the job still
// queued and leaves in the next write with it, and END_STREAM rides on the
// last DATA frame when the end catches that job in time. The producer still
// cannot run away: [h2Writer.extend] makes it wait once a queued job holds a
// round's budget of unframed bytes, and a stalled window stops the pull after
// [Config.WriteTimeout]. The batch that crosses the budget is appended
// whole, so a job holds under [AdvancedConfig.MaxWriteBufferBytes] plus one
// batch unframed, and under the budget again of bytes already framed that
// extend compacts away once there is a budget of them: under twice the
// budget plus a batch. The stream has two jobs that alternate, so it holds
// under twice that while its answer lasts; done trims each job back to the
// budget or h2KeptOut, whichever is more, when the answer ends, and shed to
// h2KeptOut when the connection idles. The batch is copied once, chunk by
// chunk, into the job.
//
// A hand-off that waited for the bytes to be written would cost a streamed
// response one write, two goroutine hand-offs and one TCP segment per batch
// plus one for the end: measured from the standard library's client over
// loopback, about 70 µs per batch of eight bytes (docs/benchmarks.md, "HTTP/2
// and HTTP/3, from a real client").
//
// A batch the writer refuses because the stream is gone stops the pull: that
// is a peer's RST_STREAM reaching a handler that is still working for it.
// Every batch, empty or not, is also checked against the stream's and the
// connection's state first, since an empty one is never handed to the writer
// and so could not be refused by it.
//
// st.unread is the request's streamed body left unread: the stream is reset
// with NO_ERROR once the response's end is written.
func (st *h2Streamer) body() {
	s, id, length := st.s, st.id, st.length
	stopped, wrong := false, false
	var sent int64
	perr := pull(st.stream, func(b sluice.Batch[[]byte]) bool {
		// Asked on every batch, empty ones included: an empty batch is never
		// handed to the writer, so neither a reset stream nor a dead
		// connection would otherwise reach a producer of cadence ticks. After
		// the peer's FIN alone the pull goes on while it writes: the peer may
		// still read, and a write to a peer that left fails.
		if s.readCut.Load() || !s.w.alive(id) {
			stopped = true // cut short: no END_STREAM may claim the body whole
			return false
		}
		if s.peerFIN.Load() && !hasBytes(b.Items) {
			// A cadence tick after the peer's FIN writes nothing that could
			// fail: the stream is given up, with CANCEL, rather than pulled
			// for a peer that may have left for good.
			_ = s.w.reset(id, errCancel)
			stopped = true
			return false
		}
		if overLength(&sent, length, b.Items) {
			// Past the declared length: the batch is not handed over, and
			// the stream is reset below rather than ended (RFC 9113 §8.1.1
			// makes the mismatch a malformed response).
			wrong = true
			return false
		}
		// Copied once, chunk by chunk, into the job under the writer's lock:
		// a batch of empty chunks only is cadence, not an end.
		if !hasBytes(b.Items) {
			return true
		}
		j, err := s.w.extend(id, st.cur, st.spare(), b.Items...)
		st.cur = j
		if err != nil {
			stopped = true
			return false
		}
		return true
	})
	if stopped {
		return
	}
	if perr != nil {
		reportFailure(s.cfg.logger(), perr)
	}
	if perr != nil || wrong || sent < length {
		// The producer panicked partway through its answer, or did not
		// yield the length it declared. Only its own stream pays: it is
		// reset, as the response that cannot be framed is, and the
		// connection carries on serving the others.
		_ = s.w.reset(id, errInternalError) // and forgets it
		return
	}
	var tail []byte
	if st.trailers != nil {
		var err error
		if tail, err = s.appendTrailersWith(&st.scratch, st.tail[:0], id, Response{Trailers: st.trailers}, defaultMaxFrameSize); err != nil {
			// The body is out: a refused trailer resets the stream, as a
			// producer that panicked does, so the client never reads the
			// answer as whole.
			_ = s.w.reset(id, errInternalError) // and forgets it
			return
		}
		st.tail = tail
	}
	// The end: END_STREAM on the trailers, on the last DATA frame still
	// queued, or on an empty one of its own — none costs credit, so the end
	// always goes out.
	_ = s.w.finish(id, st.cur, st.spare(), tail, st.unread)
}

// spare is the job of the pair the last batch did not go to.
func (st *h2Streamer) spare() *h2Job {
	if st.cur == &st.jobs[0] {
		return &st.jobs[1]
	}
	return &st.jobs[0]
}

// addWindow moves a flow-control window, refusing the overflow RFC 9113
// §6.9.1 makes an error rather than letting int32 wrap — a wrapped window
// reads as a peer that granted nothing, or as room it never granted.
//
// The window may legitimately go negative: a SETTINGS_INITIAL_WINDOW_SIZE
// that shrinks applies to streams already written to (§6.9.2).
func addWindow(cur, delta int32) (int32, error) {
	next := int64(cur) + int64(delta)
	if next > maxWindow || next < -maxWindow {
		return 0, fmt.Errorf("%w: %w: a window of %d falls outside ±%d",
			ErrH2Protocol, errFlowControl, next, maxWindow)
	}
	return int32(next), nil
}

// sendInterim is [Request.Interim] over HTTP/2: a HEADERS without
// END_STREAM on the request's stream, queued ahead of its final head. It is
// held to the peer's SETTINGS_MAX_HEADER_LIST_SIZE as the final head is.
func (s *h2Conn) sendInterim(sid uint64, status int, fields []Header) error {
	listSize := uint64(len(":status") + 3 + 32)
	for _, f := range fields {
		listSize += uint64(len(f.Name)+len(f.Value)) + 32
	}
	if limit := s.peerMaxHeaderList.Load(); limit > 0 && listSize > uint64(limit) {
		return fmt.Errorf("%w: an interim header list of %d bytes, over the peer's %d limit", ErrMalformed, listSize, limit)
	}
	return s.w.interim(uint32(sid), status, fields) //nolint:gosec // G115: an HTTP/2 stream id, stamped from a uint32
}

// hasBytes reports whether any chunk of a batch carries a byte.
func hasBytes(chunks [][]byte) bool {
	for _, c := range chunks {
		if len(c) > 0 {
			return true
		}
	}
	return false
}
