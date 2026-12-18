// Where to find what in this package's source. The package documentation
// (httpstream.go) says what it does; this says which file does it.
//
//	httpstream.go    Config, its defaults and their checks (resolve)
//	serve.go         Serve: the listener, its connections, the shutdown
//	server.go        Server: the three protocols behind one value
//	conn.go          HTTP/1.1: requests read off a connection, keep-alive
//	request.go       Request: the head as the handler sees it, its checks
//	interim.go       Request.Interim: a 1xx ahead of the final response
//	print.go         how a Server prints: no connection
//	body.go          a streamed request body; body_queue.go its HTTP/2
//	                 and HTTP/3 queue
//	response.go      Response: fields, trailers, checks; date.go the Date field
//	deadline.go      the read and write deadlines of a connection, its close
//	failure.go       a handler's panic or error reported, a connection's end
//	h2conn.go        HTTP/2: a connection, its windows, its errors
//	h2read.go        HTTP/2 in: frames read, streams assembled, resets counted
//	h2frame.go       HTTP/2 frames and their parsing
//	h2respond.go     HTTP/2 responder: the handler called, its answers encoded
//	h2write.go       HTTP/2 out: frames under flow control and deadlines
//	hpack*.go        HPACK (RFC 7541): decoder, encoder, tables; huffman.go
//	h3serve.go       HTTP/3: ServeH3Conn, a connection over a quic.Conn;
//	                 workers.go the goroutines its calls and writers reuse
//	h3conn.go        HTTP/3 requests assembled, and their errors
//	h3.go            HTTP/3 frames; h3uni.go the control and QPACK streams
//	h3response.go    HTTP/3 responses encoded; qpack_static.go QPACK's table
//	connreset_*.go   a connection reset by the peer told apart, per platform

package httpstream

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/mlagarrigue/sluice"
)

// Requests reads a connection as a stream of request batches, over HTTP/1.1
// alone: [Serve] also takes HTTP/2, [ServeH2Conn] and [ServeH3Conn] are the
// entry points of the two others.
//
// A batch is what arrived together: one read of the socket, parsed into as
// many complete requests as it held. A client that waits for each answer
// produces batches of one; a client that pipelines produces the batches this
// package exists to show. Nothing is ever waited for to fill a batch — the
// latency a gateway spends deliberately (see [github.com/mlagarrigue/sluice/gateway.Config.Within]) is not
// spent here, because the requests are already on the wire or they are not.
//
// Every field of every [Request] borrows the connection's read buffer, which
// is refilled after the batch is yielded. Retaining one requires a copy, the
// same rule as every other batch in this library.
//
// A client's Expect: 100-continue is answered here too, with the interim
// response 100 (Continue), sent before the body that follows is read —
// not something the caller asks for or sees.
//
// The stream ends when the client closes, when [Config.MaxRequestsPerConn] is
// reached, when a request says Connection: close, or when a deadline expires.
// A parse failure ends it too and is reported by [sluice.Source.Err]; the
// caller answers with a status and closes, since a stream whose framing is in
// doubt cannot be resynchronised. A configuration [Config] refuses is
// reported the same way, by a stream that yields nothing.
//
// [Config.ReadTimeout] and [Config.IdleTimeout] bound every read, and over
// TLS what it writes too: the handshake, which the first one drives, and the
// answer to a key update. A read still waiting a second past its deadline,
// since the client does not read, has the writes under way on c failed.
//
// The responses are the caller's to write on c, under write deadlines of its
// own, which the reads otherwise leave as they are. A 100 (Continue) replaces
// the one in force by its own, [Config.WriteTimeout], and leaves none: set
// one before each response. Over TLS, a deadline left in the past while the
// connection rests (SetWriteDeadline with the zero time lifts it) fails the
// answer to a key update, and with it every later write.
func Requests(c net.Conn, cfg Config) sluice.Source[Request] {
	cfg, err := cfg.resolve()
	if err != nil {
		return sluice.NewSource(func(func(sluice.Batch[Request]) bool) {}, func() error { return err })
	}
	r := &h1Conn{conn: borrow(c), cfg: cfg, borrowed: true}
	return sluice.NewSource(sluice.Stream[Request](r.stream), func() error { return r.err })
}

// newRequestReader is the reader of a connection [Serve] owns, with the
// shutdown's view of it attached. cfg is resolved.
func newRequestReader(c net.Conn, st *connState, cfg Config) sluice.Source[Request] {
	r := &h1Conn{conn: c, cfg: cfg, state: st}
	r.held, _ = c.(interface{ buffered() bool })
	return sluice.NewSource(sluice.Stream[Request](r.stream), func() error { return r.err })
}

// maxBuffer is the most one connection's request buffer may hold: a single
// request at its ceiling. What the peer watch reads ahead is bounded by the
// same figure (watchPeerThen), and a streamed body that grows its window
// leaves the old buffer to the requests that borrow from it, so a
// connection holds three at most (Config.MaxConns). It is also
// what bounds a batch — requests are batched when
// they fit in one buffer together, so a workload of small JSON calls batches
// well and one of megabyte uploads does not batch at all, which is the honest
// behaviour rather than a configurable that would let a client choose how
// much memory to occupy.
//
// The ceiling counts the four bytes the bounds leave out: the request line's
// CRLF, which MaxRequestLineBytes does not count, and the empty line RFC
// 9112 §2.2 lets come before it. Without them a request at every bound would
// be refused as filling the buffer. A chunked body's framing is not counted
// either: under BodyWhole, a full buffer gives back the framing of the
// chunks already validated (compactBody), so MaxBodyBytes bounds the
// decoded body however small its chunks.
func (c Config) maxBuffer() int {
	return 2 + c.MaxRequestLineBytes + 2 + c.MaxHeaderBytes + c.MaxBodyBytes
}

// h1Conn is one HTTP/1.1 connection's state: the socket, the buffer its
// requests are read from, and whether the last one left its body unread.
// h2Conn and h3Assembler are the same for HTTP/2 and HTTP/3.
type h1Conn struct {
	conn net.Conn
	cfg  Config
	buf  []byte
	n    int // bytes held in buf
	// base is the array buf is a window of: consume moves the window past
	// what was parsed instead of moving the rest of the buffer down, and
	// fill moves it down once, when there is no room after it.
	base   []byte
	served int
	err    error
	// readErr is an error a Read returned with bytes, kept for the next
	// fill (see there).
	readErr error

	// state is where this connection stands for Serve's shutdown — idle
	// between requests, busy once one has begun — and whether the shutdown
	// has begun. Nil when no Serve is behind this reader.
	state *connState
	// held is the connection's own view of bytes already read and put back
	// in front of it (a [prefixConn]): they are the start of a request even
	// while buf is empty, so the connection is not idle.
	held interface{ buffered() bool }

	// borrowed says the connection's write side is the caller's, as under
	// [Requests].
	borrowed bool

	// deadline is the current request's absolute read deadline, held fixed
	// once set rather than re-armed on every read. A sliding per-read
	// deadline is not a timeout on the request at all: a client sending one
	// byte every few seconds keeps re-arming it and holds the connection
	// forever, which is the slowloris attack the sliding version claims to
	// answer and does not. Zero means unset; it is set the first time a read
	// is needed for a request that has not fully arrived yet, and cleared
	// once that request's bytes are consumed.
	deadline time.Time

	// restBy is the deadline of the rest between two requests, fixed once as
	// deadline is: the empty line resting tolerates does not put it off.
	restBy time.Time

	// sent100 reports whether this pending request already got its interim
	// 100 Continue, so a client whose body keeps this connection in fill's
	// loop for several reads is not sent the line more than once.
	sent100 bool

	// batch, headers and bounds are reused across batches, like every other
	// accumulator in this library. headers is one flat arena for the whole
	// batch — the requests in a batch coexist, so each needs its own header
	// storage, and a slice per request would allocate per request. It is
	// [postgres.RowBlock] applied to a different wire protocol.
	batch   []Request
	headers []Header
	bounds  [][3]int // each request's span in headers: its headers, then its trailers

	// pending is what the last batch consumed, compacted at the start of the
	// next round rather than before that batch was yielded: its elements
	// borrow the buffer, and shifting the tail down over them while the
	// consumer still holds them is the aliasing bug the batch contract warns
	// about, arriving from inside the operator instead of from a caller.
	pending int

	// progress is how far the chunked body of the request still arriving
	// has been validated, so each read resumes the walk rather than
	// restarting it — see chunkProgress. It indexes buf, and consume keeps
	// it pointed at the same request as the buffer shifts under it.
	progress chunkProgress
	// head is how far the head at the front of buf, short of its blank
	// line, has been scanned (headScan); consume ends the scan.
	head headScan
	// shortParses counts the parses that found the request at the front of
	// buf short of its end. A head dripped a byte per read is parsed a
	// couple of times before its blank line arrives, whatever its length;
	// the tests hold next to that. Raised on the short path only.
	shortParses int

	// body is the streamed body of the batch just handed over, if it has
	// one: the next request cannot be read before it has ended.
	body *bodyStream
}

func (r *h1Conn) stream(yield func(sluice.Batch[Request]) bool) {
	if c, ok := r.conn.(*borrowedConn); ok {
		defer c.late.finish()
	}
	for {
		batch, ok := r.next()
		if !ok {
			return
		}
		if !yield(sluice.Batch[Request]{Items: batch}) {
			return
		}
		if body := r.body; body != nil {
			r.body = nil
			body.closed.Store(true)
			if !body.done {
				// Unread or broken, the body still stands between the
				// connection and its next request: nothing more is read.
				return
			}
		}
		if !r.keepAlive(batch) {
			return
		}
	}
}

// keepAlive reports whether the connection may serve another batch. The last
// request of the batch decides, since responses go back in order and anything
// after a Connection: close would have nobody to read it.
func (r *h1Conn) keepAlive(batch []Request) bool {
	if len(batch) == 0 || !batch[len(batch)-1].KeepAlive {
		return false
	}
	return r.served < r.cfg.MaxRequestsPerConn
}

// refused is a request the parser rejected, carrying the method it had read
// before rejecting — nil when the request line itself was the fault. The
// status written for it (see writeStatus) frames its body by that method:
// a HEAD gets none, RFC 9110 §9.3.2. It wraps the parser's error so
// statusFor keeps matching on it.
type refused struct {
	method []byte
	err    error
}

func (e refused) Error() string { return e.err.Error() }
func (e refused) Unwrap() error { return e.err }

// refusedMethod is the method a refused request had read, nil for any other
// error.
func refusedMethod(err error) []byte {
	if e, ok := errors.AsType[refused](err); ok {
		return e.method
	}
	return nil
}

// lineMethod is the method of a request refused before parseRequest read
// it — a line too long, a version not served, a fourth field — for the one
// method the answer depends on: a HEAD's refusal carries no body (RFC 9110
// §9.3.2). A prefix of the buffer, behind the one empty line RFC 9112 §2.2
// lets come first, not a second parse of the line; nil for anything else.
func lineMethod(buf []byte) []byte {
	buf = bytes.TrimPrefix(buf, []byte("\r\n"))
	if bytes.HasPrefix(buf, headMethod) && len(buf) > len(headMethod) && buf[len(headMethod)] == ' ' {
		return headMethod
	}
	return nil
}

// next fills the buffer and parses everything complete in it.
func (r *h1Conn) next() ([]Request, bool) {
	for {
		if r.pending > 0 {
			r.consume(r.pending)
			r.pending = 0
			// The previous request (or batch) is fully off the buffer, so
			// whatever comes next starts its own clock rather than inheriting
			// what was left of the last one.
			r.deadline, r.restBy = time.Time{}, time.Time{}
			r.sent100 = false
		}
		// Parse first: the previous read may have left whole requests behind
		// the one it completed, which is what pipelining looks like from here.
		// An empty buffer has nothing to parse, and a head an earlier read
		// left short of its blank line is scanned for it, not parsed again
		// (headPending): parsing it on every read cost the square of its
		// length for a peer that sends it a byte at a time.
		// The scan sits here, beside the read, and
		// not in parseBuffered or parseRequest, which a head whole in its
		// first read — the common case — reaches with nothing in front: a
		// check there measured +3% to +29% on BenchmarkReadPipelined.
		if r.n > 0 && !headStillShort(r.buf[:r.n], &r.cfg, &r.head) {
			batch, used, err := r.parseBuffered()
			if err != nil {
				r.err = err
				return nil, false
			}
			if len(batch) > 0 {
				r.pending = used
				r.served += len(batch)
				return batch, true
			}
			// Nothing taken: the front of the buffer is a request short of
			// its end, and if that is its head, how far it holds no blank
			// line.
			r.shortParses++
			noteShortHead(r.buf[:r.n], &r.cfg, &r.progress, &r.head)
		}
		if err := r.fill(); err != nil {
			r.err = err
			return nil, false
		}
	}
}

// parseBuffered takes as many complete requests as the buffer holds, stopping
// at the batch bound. Each turn of its loop runs in this order: parse the
// next request; on Expect: 100-continue, stop — sending the 100 when the
// request opens the batch; on an incomplete one, stop; on a body that
// streams, take that request alone and stop; on a refusal, stop before it,
// or return it when it opens the batch; otherwise take the request, and stop
// after one that closes the connection, spends its request budget, or
// speaks HTTP/1.0. The header views are cut from the arena last, once it
// can no longer move.
func (r *h1Conn) parseBuffered() (batch []Request, used int, err error) {
	r.batch, r.headers, r.bounds = r.batch[:0], r.headers[:0], r.bounds[:0]
	// A batch may not serve more than the connection has left, and it may
	// not carry a request beyond one that already said Connection: close —
	// both bounds are on how many requests this call may take, not just how
	// many fit in the buffer.
	limit := min(r.cfg.Advanced.MaxRequestsPerBatch, r.cfg.MaxRequestsPerConn-r.served)
	for len(r.batch) < limit {
		start := len(r.headers)
		if r.progress.at != used {
			// Saved for a request that is not this one — it cannot still be
			// pending, since the buffer only moves on by whole requests.
			r.progress = chunkProgress{}
		}
		req, n, arena, perr := parseRequest(r.buf[used:r.n], r.cfg, r.headers, &r.progress)
		r.headers = arena
		if errors.Is(perr, errIncomplete) || errors.Is(perr, errExpectContinue) {
			r.progress.at = used
		}
		if errors.Is(perr, errExpectContinue) {
			// Only when no earlier request of this pass is waiting for its
			// final response: an interim 100 written now would reach the
			// client *before* those finals, out of the order RFC 9112 §9.3
			// promises. Breaking with what is already parsed lets the caller
			// answer it; the next pass re-parses this request from the front
			// of the buffer with the batch empty, and sends the 100 then.
			if len(r.batch) > 0 {
				break
			}
			if !r.sent100 {
				if werr := r.write100Continue(); werr != nil {
					return nil, 0, werr
				}
				r.sent100 = true
			}
			break
		}
		if errors.Is(perr, errIncomplete) {
			break
		}
		if frame, ok := errors.AsType[streamBody](perr); ok {
			// A body that streams ends the batch: the next request lies
			// behind it. Requests parsed ahead are served first, and the next
			// pass hands this one over alone.
			if len(r.batch) > 0 {
				break
			}
			r.body = newBodyStream(r, req, frame, used+n)
			req.body = r.body
			r.bounds = append(r.bounds, [3]int{start, start + len(req.Headers), len(r.headers)})
			r.batch = append(r.batch, req)
			used += n
			if r.served+len(r.batch) >= r.cfg.MaxRequestsPerConn {
				r.batch[0].KeepAlive = false // the connection's budget ends here
			}
			break
		}
		if perr != nil {
			// A refused request costs itself, not the valid ones parsed
			// ahead of it in this pass: those are returned and served, and
			// the next pass re-parses the refused one from the front of the
			// buffer with the batch empty — then the error is the
			// connection's, and the caller answers it after the responses
			// that came before (RFC 9112 §9.3). Returning the error now
			// would throw away a batch the handler never saw.
			if len(r.batch) > 0 {
				break
			}
			method := req.Method
			if method == nil {
				method = lineMethod(r.buf[used:r.n])
			}
			return nil, 0, refused{method: method, err: perr}
		}
		r.bounds = append(r.bounds, [3]int{start, start + len(req.Headers), len(r.headers)})
		r.batch = append(r.batch, req)
		used += n
		if !req.KeepAlive {
			// The client said this is the last request on the connection;
			// anything buffered behind it would get an answer nobody reads.
			break
		}
		if (req.http10 || len(r.batch) == limit) && r.served+len(r.batch) >= r.cfg.MaxRequestsPerConn {
			// The connection's own request budget ended this batch, whether
			// or not it also happened to fill it: tell the client so it does
			// not pipeline into a socket that is about to close. Checking
			// limit < MaxRequestsPerBatch here would miss exactly the batches
			// that run full — the common case whenever MaxRequestsPerConn is
			// a multiple of MaxRequestsPerBatch, which the defaults are.
			// An HTTP/1.0 request ends its batch below whatever the limit,
			// so it takes the same test before it does: the response that
			// spends the budget says close whatever its version (RFC 9112
			// §9.6), rather than keep-alive followed by the server closing.
			r.batch[len(r.batch)-1].KeepAlive = false
			break
		}
		if req.http10 {
			// An HTTP/1.0 response that is streamed has no chunked coding to
			// end it, so its body runs to the connection's close (see
			// writeStreamedBatch) and nothing can follow it. Whether it is streamed
			// is the handler's choice, made after this batch is cut — so the
			// batch is cut here, rather than hand the handler requests whose
			// answers would be dropped after it acted on them. Pipelining
			// HTTP/1.0 keep-alive clients get batches of one, which is all
			// that is lost.
			break
		}
	}
	// The header views are taken now, not during the loop: appending to the
	// arena may move its backing array, so a sub-slice handed out earlier
	// would point at the array the next request outgrew.
	// Each view is capped at its own end, so a handler appending to one
	// request's fields cannot write over the next ones in the arena.
	for i, b := range r.bounds {
		r.batch[i].Headers = r.headers[b[0]:b[1]:b[1]]
		if b[2] > b[1] {
			r.batch[i].trailers = r.headers[b[1]:b[2]:b[2]]
		}
	}
	return r.batch, used, nil
}

// resting reports whether buf holds no part of a request: nothing, or the one
// empty line RFC 9112 §2.2 lets a client leave after a body, which
// parseRequest skips — the connection rests on the idle clock, not on a
// request's ReadTimeout.
func (r *h1Conn) resting() bool {
	return r.n <= 2 && string(r.buf[:r.n]) == "\r\n"[:r.n]
}

// errClosedMidRequest is a client closing in the middle of a request — an
// upload it cancelled, a timeout on its side (RFC 9112 §8). It is
// malformed for statusFor, so the client may still get its 400 (the MAY of
// §8), and an ordinary end for the log, as the Config.Logger doc names the
// peer's close: serveConn does not report it.
var errClosedMidRequest = errors.New("the connection closed mid-request")

// compactBody makes room in a full buffer whose front request is a chunked
// body under BodyWhole, its head accepted: the chunks validated so far give
// their framing back (compactChunked). It reports whether that freed
// anything.
func (r *h1Conn) compactBody() bool {
	p := &r.progress
	if !p.chunked || p.at != 0 || p.headersEnd > r.n {
		return false
	}
	gap := compactChunked(r.buf[p.headersEnd:r.n], r.cfg, p)
	r.n -= gap
	return gap > 0
}

// fill reads once, growing the buffer toward the ceiling but never past it.
func (r *h1Conn) fill() error {
	limit := r.cfg.maxBuffer()
	if r.n >= limit && !r.compactBody() {
		// The buffer is full and nothing in it parsed, so the request at its
		// front is larger than the bounds allow.
		return fmt.Errorf("%w: a request fills the %d-byte buffer without completing", ErrTooLarge, limit)
	}
	if len(r.buf) == r.n && len(r.buf) < len(r.base) {
		// The window has no room after it, and the array has some before:
		// the tail moves down, once.
		copy(r.base, r.buf[:r.n])
		r.buf = r.base
	}
	if len(r.buf) == r.n {
		grown := min(max(2*len(r.buf), 4<<10), limit)
		next := make([]byte, grown)
		copy(next, r.buf[:r.n])
		r.buf, r.base = next, next
	}

	// Two clocks, each fixed the first time it is needed and held there: the
	// rest while no part of a request has arrived, then the request — see the
	// field comment on deadline — so a request has exactly ReadTimeout to
	// arrive in full, not ReadTimeout since whenever it last sent a byte.
	idle := r.resting() && (r.held == nil || !r.held.buffered())
	by, wait := &r.deadline, r.cfg.ReadTimeout
	if idle {
		by = &r.restBy
		// Before the first request the connection is not resting between
		// two, it has not spoken: ReadTimeout is its bound, as in
		// sniffPreface. The close is still the idle one, with no 408.
		if r.served > 0 {
			wait = r.cfg.IdleTimeout
		}
	}
	if by.IsZero() {
		*by = time.Now().Add(wait)
	}
	if r.state != nil {
		if idle {
			// Marked before the shutdown is looked at, so that a shutdown
			// beginning between the two either sees the mark and closes
			// this connection, or is seen here — see connSet.drain.
			r.state.set(connIdle)
			if r.state.drainingNow() {
				return io.EOF // the shutdown reads no further request
			}
		} else {
			r.state.set(connBusy)
		}
	}
	if err := r.conn.SetReadDeadline(*by); err != nil {
		return err
	}

	var n int
	var err error
	if r.readErr != nil {
		err, r.readErr = r.readErr, nil
	} else {
		n, err = r.conn.Read(r.buf[r.n:])
		if n > 0 && err != nil {
			// io.Reader may return bytes and its error together: crypto/tls
			// does under TLS 1.2 when the client's close_notify sits behind
			// its last record. The bytes are parsed first, and the error is
			// the next read's — judged here it would find a whole request
			// still in the buffer and call it a close mid-request.
			r.readErr, err = err, nil
		}
	}
	r.n += n
	if r.state != nil && n > 0 {
		r.state.set(connBusy)
	}
	if err != nil {
		if idle && r.state != nil && r.state.drainingNow() {
			// Closed under this read by the shutdown, between requests: a
			// clean end, nothing was owed.
			return io.EOF
		}
		if errors.Is(err, io.EOF) {
			if r.resting() {
				return io.EOF // a clean close between requests
			}
			return fmt.Errorf("%w: %w", ErrMalformed, errClosedMidRequest)
		}
		if idle && isTimeout(err) {
			// Nobody is owed an answer: no request had started, so there is
			// nothing to say 408 about — see statusFor in serve.go.
			return fmt.Errorf("%w: %w", errIdleTimeout, err)
		}
		return err
	}
	return nil
}

// write100Continue answers a conformant client's Expect: 100-continue: it is
// waiting for this before it sends the body, and this package is waiting for
// the body — both sides blocking would be a deadlock broken only by the read
// deadline, well after RFC 9110 §10.1.1 says to send the interim response.
func (r *h1Conn) write100Continue() error {
	if err := r.conn.SetWriteDeadline(time.Now().Add(r.cfg.WriteTimeout)); err != nil {
		return err
	}
	_, err := r.conn.Write([]byte("HTTP/1.1 100 Continue\r\n\r\n"))
	if r.borrowed {
		// The caller's response, or what TLS writes under a read, may come
		// long after.
		_ = r.conn.SetWriteDeadline(time.Time{})
	}
	return err
}

// consume drops what was parsed, keeping the tail that has not been.
//
// The tail is not moved: the window starts past what was parsed, and fill
// moves it down to the front of the array when a read finds no room after
// it. Moved after every batch, a buffer full of small pipelined requests —
// grown once to maxBuffer, a client fills all of it in one read — would be
// copied once per 64 requests, a cost per request that grows with the buffer
// (BenchmarkReadPipelinedBuffer: a third of the time at 1 MiB).
func (r *h1Conn) consume(used int) {
	if r.base == nil {
		r.base = r.buf
	}
	if used == r.n {
		r.buf = r.base
	} else {
		r.buf = r.buf[used:]
	}
	r.n -= used
	r.head.n = 0
	// The pending request's saved walk indexes the buffer; it shifted down
	// with everything else. It cannot sit inside what was consumed — that
	// was whole requests, and a whole request clears its progress.
	if r.progress.at < used {
		r.progress = chunkProgress{}
	} else {
		r.progress.at -= used
	}
}
