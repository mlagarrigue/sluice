// Package gateway turns concurrent request/reply calls into batched stream
// processing: many goroutines call, one pipeline serves them a batch at a
// time, and each call is held until its reply comes back.
//
// It exists for one reason, and the reason is not CPU. A handler that answers
// one request per database round trip spends its life waiting on the network;
// sixty-four handlers answering the same shape of question could have waited
// once. The gateway is what lets them: calls accumulate for a bounded moment,
// the pipeline sees them as a batch, and one `= ANY($1)` answers all of them.
// Against ~500 µs of round trip, the machinery below is noise — which is the
// whole bargain, and the reason the library's per-element nanoseconds are
// the wrong figure to judge the web vertical by (measured, see docs/benchmarks.md).
//
//	gw := gateway.New(gateway.Config{Size: 64, Within: 2 * time.Millisecond},
//	    func(calls sluice.Stream[*gateway.Call[ID, Order]]) {
//	        calls(func(b sluice.Batch[*gateway.Call[ID, Order]]) bool {
//	            ids := make([]ID, b.Len())
//	            for i, c := range b.Items {
//	                ids[i] = c.In
//	            }
//	            orders, err := db.LoadAll(ids) // one round trip for the batch
//	            for i, c := range b.Items {
//	                if err != nil {
//	                    c.Fail(err)
//	                    continue
//	                }
//	                c.Reply(orders[i])
//	            }
//	            return true
//	        })
//	    })
//	defer gw.Shutdown(context.Background())
//
//	order, err := gw.Do(ctx, id) // from any goroutine, as many as you like
//
// # The element is the correlation
//
// A batched request/reply gateway has one hard problem: a reply must find its
// way back to the goroutine that asked. Carrying a correlation key alongside
// the data would make every stage responsible for preserving it, and a stage
// that regroups or reorders would silently strand a caller. So the element
// handed to the pipeline is the call itself — [Call] carries the input and
// the private channel its answer goes back through. Nothing to preserve,
// nothing to match up: replying to the element replies to the caller.
//
// The consequence is the rule to design pipelines by: **do not drop a call**.
// A [sluice.Filter] that removes an element removes a caller's only chance of
// an answer, and that caller then waits for its context to expire. This is
// what the library's diagnostics model is for — an element travels with its
// problems attached and keeps moving — so reject by replying with a
// rejection, never by filtering.
//
// # Failure is not left hanging
//
// What is guaranteed is that no caller waits on a pipeline that is
// gone. If the pipeline panics, or returns while calls are outstanding, every
// caller is released at once with that cause — [ErrPipelinePanicked], or
// [ErrNoReply] — and later calls are refused with the same. The cost of
// dropping a call is therefore bounded by the caller's context deadline while
// the pipeline lives, and by nothing at all once it does not.
//
// A gateway suits many callers, not one caller in a hurry: [Config.Within]
// says what a window costs, and why a client that pipelines over net/http
// gets the worst of it.
//
// The guide: docs/guide/web.md (Grouping calls with gateway).
package gateway

import (
	"context"
	"errors"
	"log/slog"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mlagarrigue/sluice"
)

// ErrClosed reports a call submitted to a gateway that is closed or closing,
// or accepted before and left unanswered when the pipeline ended as asked.
// Do returns it once Shutdown has begun — or the pipeline's own error, when
// that came first. Answer it as a service shutting down answers, 503, and
// submit nothing more to this gateway.
var ErrClosed = errors.New("gateway: closed")

// ErrNoReply reports a call the pipeline consumed without answering — it was
// filtered out, or the pipeline stopped mid-batch. It is a wiring mistake in
// the pipeline, surfaced rather than left to the caller's deadline when the
// gateway can tell.
//
// The gateway deliberately does not check, batch by batch, that every call
// came back answered. Returning from a yield means the batch was accepted
// downstream, not that it was handled:
// [github.com/mlagarrigue/sluice/parallel.Async] and
// [github.com/mlagarrigue/sluice/parallel.Unordered] return as soon as a
// worker has taken it, with the replies still to come. A check there would
// fail calls the pipeline is about to answer, and the real answer arriving
// afterwards would panic as a second one — so composing a fan-out inside the pipeline, which is exactly
// what a batched gateway wants, would be broken by the convenience.
var ErrNoReply = errors.New("gateway: the pipeline consumed the call without replying")

// ErrPipelinePanicked reports a pipeline that panicked. Every caller the
// gateway releases gets this same error, and callers are not the same tenant
// — so the panic value, which can quote a fragment of whatever element was
// being processed, is deliberately not in it. A handler that relays
// err.Error() to its client must not be a channel between tenants. The
// value and its stack go to [Config.Logger] instead.
//
// The gateway does not restart: its pipeline's state is whatever the panic
// left, and a new pipeline would need the caller's code to build it. A
// service that wants to keep serving builds a new gateway with [New] and
// routes to it; [Gateway.Shutdown] on the dead one returns this error.
var ErrPipelinePanicked = errors.New("gateway: the pipeline panicked")

// Config states how calls are grouped. Both bounds are the caller's: there is
// no batch size that suits every workload and no latency ceiling that suits
// every client.
type Config struct {
	// Size is the largest number of calls handed to the pipeline at once. It
	// is required and positive: there is no batch size that suits every
	// request path, and the library's default of a thousand is far too large
	// for one.
	Size int

	// Within is how long the first call of a batch may wait for company. It
	// is required and positive, except under Eager, where it must be zero: a
	// gateway with no ceiling would hold the only call of a quiet second
	// until a batch it will never fill.
	//
	// It bounds the gathering, not the queueing. The window starts when the
	// run loop takes the first call of a batch, and the loop takes nothing
	// while it is inside the pipeline: with a pipeline that serves a batch
	// before returning, a call arriving during a long batch waits out the
	// rest of that batch first, then Within. So the latency the gateway adds
	// is Within on top of whatever the batch ahead still takes — a fan-out
	// inside the pipeline
	// ([github.com/mlagarrigue/sluice/parallel.Unordered]) is what returns
	// the loop to gathering quickly. Pick Within against the round trip it
	// saves: 2 ms of waiting to turn 64 round trips into one is a bargain,
	// 200 ms is not. The fan-out is unordered rather than an ordered one,
	// because nothing downstream of a request/reply gateway cares which
	// batch finishes first — every call carries its own way back. Reply
	// inside the function the fan-out runs, never downstream of it: what a
	// fan-out hands on leaves only when its source yields again, so a reply
	// made there waits for another call to come in.
	//
	// A client that pipelines gets the worst of the window. The batch is
	// formed from calls that coincide, and over net/http two requests
	// pipelined on one connection never do: the standard server reads a
	// connection's requests strictly in sequence, so the second is not read
	// until the first has been answered. Each call therefore reaches Do
	// alone, waits out the whole of Within with nobody to join, and pays
	// that latency for a batch of one. Measured (TestTransportBatchingMatrix,
	// with a 500 µs backend round trip and Within at 2 ms): 32 requests
	// pipelined on one connection cost **32 round trips and 108 ms**, against
	// 2 trips and 27 ms for the same 32 requests on separate connections.
	// What removes it is a transport that hands over what arrived together —
	// [github.com/mlagarrigue/sluice/net/httpstream] — and [Gateway.DoBatch]
	// is how such a transport submits its batch in one motion, joining the
	// same window every other caller shares. If the clients pipeline over
	// net/http, the wait is pure cost: keep Within small, set Eager, or leave
	// the gateway out.
	Within time.Duration

	// Eager sends a batch as soon as the run loop holds a call, with every
	// call already queued behind it, instead of holding the first for
	// Within. Batches then form while the pipeline works: a call that
	// arrives while a batch is being served waits for that batch, and
	// leaves with everyone who arrived meanwhile. At low traffic a call
	// goes alone and pays no wait; as the backend slows, more calls arrive
	// per batch served and the batches grow by themselves, up to Size —
	// with no threshold to cross, so nothing oscillates. This is how
	// PostgreSQL's group commit fills a flush.
	//
	// It batches only while the pipeline is busy: a pipeline that returns
	// from its yield before serving the batch
	// ([github.com/mlagarrigue/sluice/parallel.Unordered]) batches once all
	// its workers are busy, not before. Within must be
	// zero under Eager: there is no window.
	Eager bool

	// Logger receives the pipeline's panic — its value and the stack it was
	// raised on, at the error level — before the callers are released with
	// [ErrPipelinePanicked]. Nil means [slog.Default]. The value goes to the
	// log and never into the error: the log is the operator's, the error is
	// handed to every tenant.
	Logger *slog.Logger
}

// Validate reports what [New] would refuse in c — a Size that is not
// positive, a Within that is not positive (or not zero under Eager) — and
// nil when it would accept it. New panics on it, since a
// configuration written in the code is a programmer's mistake; one read at
// deployment, from the environment or a file, is checked with Validate
// before the program starts serving, and refused as an error.
func (c Config) Validate() error {
	var errs []error
	if c.Size <= 0 {
		errs = append(errs, errors.New("gateway: Config.Size must be positive — it is the largest batch the pipeline sees"))
	}
	switch {
	case c.Eager && c.Within != 0:
		errs = append(errs, errors.New("gateway: Config.Within must be zero under Eager — an eager gateway holds no call for company"))
	case !c.Eager && c.Within <= 0:
		errs = append(errs, errors.New("gateway: Config.Within must be positive — it is the latency ceiling calls are held under"))
	}
	return errors.Join(errs...)
}

// Call is one request travelling through the pipeline, and the way back to
// the goroutine waiting for it.
//
// Exactly one of [Call.Reply] or [Call.Fail] answers a call; both are safe to
// use from any goroutine, and answering twice panics, since a second answer
// means the pipeline believes two things about one request.
type Call[In, Out any] struct {
	// In is what the caller submitted.
	In In

	reply    chan result[Out]
	answered sync.Once
}

type result[Out any] struct {
	out Out
	err error
}

// Reply answers the call with a value.
func (c *Call[In, Out]) Reply(out Out) { c.answer(result[Out]{out: out}) }

// Fail answers the call with an error. A nil err is replaced by [ErrNoReply]
// rather than reported as success, since "failed with no reason" is a bug
// worth seeing and a silent success is not.
func (c *Call[In, Out]) Fail(err error) {
	if err == nil {
		err = ErrNoReply
	}
	c.answer(result[Out]{err: err})
}

func (c *Call[In, Out]) answer(r result[Out]) {
	first := false
	c.answered.Do(func() {
		first = true
		c.reply <- r // buffered to one: this never blocks
	})
	if !first {
		panic("gateway: call answered twice")
	}
}

// Gateway batches concurrent calls into one pipeline.
//
// The zero value is not usable; build one with [New] and release it with
// [Gateway.Shutdown].
type Gateway[In, Out any] struct {
	in     chan *Call[In, Out]
	size   int
	within time.Duration
	eager  bool
	logger *slog.Logger // where the pipeline's panic is reported

	// closing is closed by Shutdown to stop the run loop. The call channel
	// itself is never closed: Do sends on it from arbitrary goroutines, and a
	// send racing a close would panic in the caller — a library killing its
	// user's goroutine for calling two of its own methods.
	closing   chan struct{}
	closeOnce sync.Once
	drained   chan struct{} // closed when the pipeline goroutine has returned

	// closed flips before closing or drained does, and is what Do consults on
	// its fast path. An atomic rather than a field under mu: the check is
	// fail-fast only — correctness is carried by the drained cases of Do's
	// selects — so it needs no lock, and taking one would put a point every
	// caller passes through in front of the channel send. fatal stays under
	// mu; it is only read once closed is observed.
	closed atomic.Bool

	mu    sync.Mutex
	fatal error // set when the pipeline died; every later call fails with it
}

// maxPrealloc bounds the calls New and each batch make room for before any
// comes: 65536, half a MiB of pointers. Past it a batch grows as its calls
// arrive, so a Size of any magnitude costs what is submitted.
const maxPrealloc = 1 << 16

// New starts a gateway serving calls through pipeline.
//
// pipeline is a terminal consumer: it receives the stream of batched calls and
// answers each one. It runs on its own goroutine, started here and released by
// [Gateway.Shutdown], so a gateway that is never shut down leaks that goroutine —
// treat it as the long-lived object it is, one per route or per service, built
// at startup rather than per request.
//
// New panics if pipeline is nil, or on any configuration [Config.Validate]
// refuses: a Size that is not positive, and a Within that is not positive —
// or, under Eager, one that is not zero, since an eager gateway holds no
// call for company.
func New[In, Out any](cfg Config, pipeline func(sluice.Stream[*Call[In, Out]])) *Gateway[In, Out] {
	if pipeline == nil {
		panic("gateway: New requires a non-nil pipeline")
	}
	if err := cfg.Validate(); err != nil {
		panic(err.Error())
	}
	size := cfg.Size

	g := &Gateway[In, Out]{
		// Buffered to one batch, up to maxPrealloc: submission is the one place
		// every caller meets, and an unbuffered channel makes each one a
		// rendezvous with the single run loop — a goroutine switch per call,
		// which measured as the gateway's throughput ceiling well before the
		// backend was.
		// The buffer lets callers hand over and leave, and the loop collect
		// in bulk. It does not weaken the latency ceiling: a call waiting in
		// the buffer is a call the loop has not started timing, and the loop
		// drains it on its next turn.
		in:      make(chan *Call[In, Out], min(size, maxPrealloc)),
		size:    size,
		within:  cfg.Within,
		eager:   cfg.Eager,
		logger:  cfg.Logger,
		closing: make(chan struct{}),
		drained: make(chan struct{}),
	}

	go g.run(pipeline)
	return g
}

// run drives the pipeline and guarantees that every call it took in is
// answered, whatever the pipeline does — including panicking.
func (g *Gateway[In, Out]) run(pipeline func(sluice.Stream[*Call[In, Out]])) {
	defer close(g.drained)

	// Three ways this returns, and they are not the same news for a caller:
	// Shutdown asked it to, the pipeline gave up on its own, or the pipeline
	// panicked. Only the first is ordinary.
	asked := false

	defer func() {
		var err error
		switch r := recover(); {
		case r != nil:
			// Not fmt.Errorf("...: %v", r): this error is handed to every
			// waiting and future caller, and the panic value can carry another
			// caller's data. See ErrPipelinePanicked. The log is the
			// operator's, and is written before die releases anyone: a
			// caller that sees the error can find its cause already there.
			// The stack is taken here, still on the panicking goroutine with
			// the pipeline's frames under this one.
			logger := g.logger
			if logger == nil {
				logger = slog.Default()
			}
			logger.Error("gateway: the pipeline panicked; every call now fails with ErrPipelinePanicked",
				"panic", r, "stack", string(debug.Stack()))
			err = ErrPipelinePanicked
		case asked:
			err = ErrClosed
		default:
			err = ErrNoReply
		}
		g.die(err)
		// Nothing is swept here, and nothing needs to be: closing drained —
		// the deferred call above, which runs last — releases every caller
		// still waiting, whether it is queued or already handed to a pipeline
		// that will never answer it. See Do.
	}()

	pipeline(func(yield func(sluice.Batch[*Call[In, Out]]) bool) {
		// The gateway batches from its own channel rather than composing
		// window.CoalesceWithin over a one-call-per-batch source: that
		// operator exists to put a deadline on an arbitrary upstream stream,
		// and doing so costs it a goroutine and a channel hand-off. Here the
		// channel and the goroutine already exist, so the same select does the
		// job with neither.
		b := &batcher[In, Out]{g: g, yield: yield, buf: make([]*Call[In, Out], 0, min(g.size, maxPrealloc))}
		// Created stopped, with no drain: since Go 1.23 (and this module
		// requires 1.26) Stop guarantees no stale value is left in C, so the
		// old `if !Stop() { <-C }` idiom has nothing to drain.
		b.timer = time.NewTimer(time.Hour)
		b.timer.Stop()
		defer b.timer.Stop()

		for {
			select {
			case c := <-g.in:
				if !b.add(c) {
					return
				}
			case <-b.timer.C:
				if !b.flush() {
					return
				}
			case <-g.closing:
				asked = true
				b.drainClosing()
				return
			}
		}
	})
}

// batcher is the run loop's batch being formed: the calls held, the timer of
// the Within ceiling, and the pipeline's yield. Each of the loop's three
// regimes — the window, Eager, the close — is one of its methods.
type batcher[In, Out any] struct {
	g     *Gateway[In, Out]
	yield func(sluice.Batch[*Call[In, Out]]) bool
	buf   []*Call[In, Out]
	timer *time.Timer
}

// add takes one call in and reports whether the pipeline still accepts
// batches.
func (b *batcher[In, Out]) add(c *Call[In, Out]) bool {
	if b.g.eager {
		// Everyone who arrived while the last batch was served leaves with
		// this call, and nobody waits for more.
		b.buf = append(b.buf, c)
		b.takeReady()
		return b.flush()
	}
	if len(b.buf) == 0 {
		// The ceiling is on how long a call waits, so it runs from the first
		// call of the batch, not the last.
		b.timer.Reset(b.g.within)
	}
	b.buf = append(b.buf, c)
	return len(b.buf) < b.g.size || b.flush()
}

// takeReady adds the calls already queued, up to a full batch, without
// waiting for any.
func (b *batcher[In, Out]) takeReady() {
	for len(b.buf) < b.g.size {
		select {
		case c := <-b.g.in:
			b.buf = append(b.buf, c)
		default:
			return
		}
	}
}

// drainClosing serves what is held, then takes whatever is already queued
// behind it rather than making those callers wait for their deadlines to
// learn the gateway shut.
func (b *batcher[In, Out]) drainClosing() {
	if !b.flush() {
		return
	}
	for {
		select {
		case c := <-b.g.in:
			b.buf = append(b.buf, c)
			if len(b.buf) == b.g.size && !b.flush() {
				return
			}
		default:
			b.flush()
			return
		}
	}
}

// flush hands the held calls to the pipeline as one batch and reports whether
// it accepted them.
func (b *batcher[In, Out]) flush() bool {
	if len(b.buf) == 0 {
		return true
	}
	b.timer.Stop()
	ok := b.yield(sluice.Batch[*Call[In, Out]]{Items: b.buf})
	// No "did they all answer?" sweep here, deliberately. Returning from
	// yield means the batch was accepted downstream, not that it was handled:
	// an asynchronous operator — [parallel.Async], [parallel.Unordered] —
	// returns as soon as a worker has taken it, with the replies still to
	// come. Checking here would fail calls the pipeline is about to answer
	// correctly, and the answer that followed would then panic as a second
	// one. The only safe moment is after the pipeline returns, and by the
	// architecture's S6 that is after every worker it started has stopped.
	//
	// A fresh slice per batch, because the batch may now outlive this call:
	// an asynchronous operator holds it while the loop moves on, and the
	// batch contract says a retained batch must be copied — here the copy is
	// simply not reusing the buffer.
	b.buf = make([]*Call[In, Out], 0, min(b.g.size, maxPrealloc))
	return ok
}

// sweepIn discards calls parked in the buffered channel after the run loop
// has returned, so their payloads are not pinned for as long as the gateway
// value stays reachable. The callers were already released through drained.
//
// It must only run once drained is closed — before that, the run loop is the
// channel's consumer and a sweep would steal live calls. It runs on every
// path that observes drained: Shutdown, and both of Do's drained cases, the
// latter because a Do racing the stop can park its call after Shutdown's
// sweep has come and gone.
func (g *Gateway[In, Out]) sweepIn() {
	for {
		select {
		case <-g.in:
		default:
			return
		}
	}
}

// die records the fatal error and stops accepting calls.
func (g *Gateway[In, Out]) die(err error) {
	g.mu.Lock()
	if g.fatal == nil {
		g.fatal = err
	}
	g.mu.Unlock()
	g.closed.Store(true)
}

// Do submits a call and waits for its answer.
//
// It is safe to call from any number of goroutines, which is the point. The
// wait ends when the pipeline answers, when ctx is cancelled or expires, or
// when the gateway is closed — whichever comes first. A ctx with no deadline
// is a caller choosing to wait indefinitely for a pipeline that may never
// answer; give it one. Cancelling ctx ends the wait, not the work: a call
// already submitted is still executed by the pipeline, so in must own its
// memory rather than borrow a buffer the caller reuses — see
// [Gateway.DoBatch].
func (g *Gateway[In, Out]) Do(ctx context.Context, in In) (Out, error) {
	var zero Out

	// One atomic load on the fast path. The check is fail-fast only: a Do that
	// races past it is still released by the drained cases of both selects.
	if g.closed.Load() {
		return zero, g.fatalErr(ErrClosed)
	}

	c := &Call[In, Out]{
		In:    in,
		reply: make(chan result[Out], 1),
	}

	// Submission races with Shutdown, which is why the gateway's channel is
	// never closed by it: the drained signal says the pipeline is gone, and
	// each caller it releases sweeps what is still queued (sweepIn).
	select {
	case g.in <- c:
	case <-ctx.Done():
		return zero, ctx.Err()
	case <-g.drained:
		g.sweepIn()
		return zero, g.fatalErr(ErrClosed)
	}

	select {
	case r := <-c.reply:
		return r.out, r.err
	case <-ctx.Done():
		// The pipeline may still answer later; the reply channel is buffered
		// so that answer goes nowhere and blocks nobody.
		return zero, ctx.Err()
	case <-g.drained:
		// The pipeline is gone, so nobody is left to answer this call. It is
		// released now rather than at its deadline — which is what replaces
		// the gateway tracking outstanding calls in a registry, and what makes
		// the "did they all answer?" sweep unnecessary and unsafe.
		//
		// This call may be the one sitting in the buffer — the send above can
		// win its race against drained closing — so the sweep runs here, on
		// the path where the orphan is created. Shutdown's own sweep cannot be
		// complete: it may have already run when this send lands.
		g.sweepIn()
		// The reply is checked first: an answer written just before the
		// pipeline returned is a real answer, and both channels being ready
		// would otherwise make it a coin toss.
		select {
		case r := <-c.reply:
			return r.out, r.err
		default:
		}
		return zero, g.fatalErr(ErrNoReply)
	}
}

// Shutdown stops the gateway and waits for the pipeline to finish, or for
// ctx to end, whichever comes first: the contract of
// [net/http.Server.Shutdown].
//
// Calls already accepted are answered: with their result if the pipeline gets
// to them, with [ErrClosed] if it ends as asked without answering them, with
// [ErrNoReply] if it stops on its own first, with [ErrPipelinePanicked] if it
// panics. Calls submitted once Shutdown
// has begun fail with [ErrClosed]. When ctx ends first, Shutdown returns ctx's
// error and stops waiting, nothing more: the pipeline runs on until it
// returns, and each call still waiting is released then or when its own ctx
// ends. That is what lets the caller go on to close the connection a blocked
// pipeline waits on — the close that unblocks it — which web.Shutdown does
// with the closers after the gateway. Shutdown is idempotent and safe to call
// from any goroutine.
//
// A gateway has no Close. In this library Close is the forced stop — of
// [net/http.Server], of httpstream's Server, of a QUIC connection — and a
// gateway has none to offer: its stop waits for its pipeline. A test or a
// one-shot program that means to wait without a bound writes
// gw.Shutdown(context.Background()), which reads as what it does.
func (g *Gateway[In, Out]) Shutdown(ctx context.Context) error {
	g.closeOnce.Do(func() {
		g.closed.Store(true)
		close(g.closing)
	})
	select {
	case <-g.drained:
	case <-ctx.Done():
		return ctx.Err()
	}
	g.sweepIn()

	g.mu.Lock()
	defer g.mu.Unlock()
	if errors.Is(g.fatal, ErrClosed) {
		return nil // the ordinary end: the pipeline stopped because it was asked to
	}
	return g.fatal
}
