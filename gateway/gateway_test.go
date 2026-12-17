package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/parallel"
)

// echo is the trivial pipeline: answer every call with a value derived from
// its input, so a wrong answer is a correlation bug rather than a wrong
// computation.
func echo(calls sluice.Stream[*Call[int, string]]) {
	calls(func(b sluice.Batch[*Call[int, string]]) bool {
		for _, c := range b.Items {
			c.Reply(fmt.Sprintf("v%d", c.In))
		}
		return true
	})
}

func TestGatewayDo(t *testing.T) {
	gw := New(Config{Size: 4, Within: 10 * time.Millisecond}, echo)
	defer func() { _ = gw.Shutdown(context.Background()) }()

	got, err := gw.Do(context.Background(), 7)
	if err != nil {
		t.Fatalf("Do returned %v", err)
	}
	if got != "v7" {
		t.Errorf("got %q, want %q", got, "v7")
	}
}

// The point of the gateway: concurrent calls reach the pipeline as one batch.
// With a deadline far away, only the size can trigger the flush, so the batch
// the pipeline sees must be exactly Size — no scheduling luck involved.
func TestGatewayBatchesConcurrentCalls(t *testing.T) {
	const size = 4
	seen := make(chan int, 16)
	gw := New(Config{Size: size, Within: time.Hour},
		func(calls sluice.Stream[*Call[int, string]]) {
			calls(func(b sluice.Batch[*Call[int, string]]) bool {
				seen <- b.Len()
				for _, c := range b.Items {
					c.Reply(fmt.Sprintf("v%d", c.In))
				}
				return true
			})
		})
	defer func() { _ = gw.Shutdown(context.Background()) }()

	var wg sync.WaitGroup
	for i := range size {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := gw.Do(ctx, i); err != nil {
				t.Errorf("Do(%d) returned %v", i, err)
			}
		})
	}
	wg.Wait()

	select {
	case n := <-seen:
		if n != size {
			t.Errorf("the pipeline saw a batch of %d, want %d — calls were not grouped", n, size)
		}
	default:
		t.Fatal("the pipeline saw no batch at all")
	}
}

// Every caller must receive the answer to its own call and no other. This is
// the correlation guarantee, and the reason the element carries its own way
// back.
func TestGatewayCorrelatesUnderConcurrency(t *testing.T) {
	const callers = 200
	gw := New(Config{Size: 16, Within: 2 * time.Millisecond}, echo)
	defer func() { _ = gw.Shutdown(context.Background()) }()

	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := range callers {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			got, err := gw.Do(ctx, i)
			if err != nil {
				errs <- fmt.Errorf("Do(%d): %w", i, err)
				return
			}
			if want := fmt.Sprintf("v%d", i); got != want {
				errs <- fmt.Errorf("Do(%d) = %q, want %q — a reply went to the wrong caller", i, got, want)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// A lone call must not wait for a batch that will never fill: the deadline is
// the ceiling, and it is what makes the gateway usable on a quiet service.
func TestGatewayFlushesOnDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const within = 40 * time.Millisecond
		gw := New(Config{Size: 1000, Within: within}, echo)
		defer func() { _ = gw.Shutdown(context.Background()) }()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		start := time.Now()
		if _, err := gw.Do(ctx, 1); err != nil {
			t.Fatalf("Do returned %v", err)
		}
		elapsed := time.Since(start)
		if elapsed < within {
			t.Errorf("answered after %v, want at least the %v deadline", elapsed, within)
		}
		if elapsed > 2*time.Second {
			t.Errorf("answered after %v — the deadline did not flush the batch", elapsed)
		}
	})
}

// A pipeline that drops a call leaves its caller with no answer, and while
// the pipeline lives nobody can tell a dropped call from a slow one — so the
// caller's context is what ends the wait. This is the cost the package
// documentation states, pinned here so it stays a stated cost rather than a
// discovered one.
func TestGatewayDroppedCallWaitsForItsDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gw := New(Config{Size: 1, Within: 10 * time.Millisecond},
			func(calls sluice.Stream[*Call[int, string]]) {
				// The mistake the documentation warns against: filtering a call
				// out instead of replying with a rejection.
				kept := sluice.Filter(calls, func(c *Call[int, string]) bool { return c.In != 0 })
				kept(func(b sluice.Batch[*Call[int, string]]) bool {
					for _, c := range b.Items {
						c.Reply("kept")
					}
					return true
				})
			})
		defer func() { _ = gw.Shutdown(context.Background()) }()

		short, cancelShort := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancelShort()
		if _, err := gw.Do(short, 0); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("got %v, want DeadlineExceeded — a dropped call ends at its deadline", err)
		}

		// A call the pipeline does keep is still answered normally, and the
		// gateway is unharmed by the dropped one.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if got, err := gw.Do(ctx, 5); err != nil || got != "kept" {
			t.Errorf("Do(5) = %q, %v; want \"kept\", nil", got, err)
		}
	})
}

// A call outstanding when the pipeline dies must be released at once, not left
// on its deadline: that release is what replaces the per-batch sweep, and it
// is the guarantee the package makes in its place.
func TestGatewayOutstandingCallReleasedWhenPipelineDies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stuck := make(chan struct{})
		gw := New(Config{Size: 1, Within: 5 * time.Millisecond},
			func(calls sluice.Stream[*Call[int, string]]) {
				calls(func(b sluice.Batch[*Call[int, string]]) bool {
					<-stuck      // hold the call, answering nothing
					return false // then abandon the pipeline
				})
			})

		// A context far longer than the test: if the caller is released, it is
		// because the gateway released it, not because it timed out.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		done := make(chan error, 1)
		go func() {
			_, err := gw.Do(ctx, 1)
			done <- err
		}()

		synctest.Wait() // the call has reached the pipeline, which holds it
		close(stuck)    // the pipeline abandons it

		select {
		case err := <-done:
			if !errors.Is(err, ErrNoReply) {
				t.Errorf("got %v, want ErrNoReply", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the caller was left waiting for a pipeline that had returned")
		}
		_ = gw.Shutdown(context.Background())
	})
}

// The composition the gateway is meant to allow: a fan-out inside the
// pipeline, where yield returns before the replies are sent. A gateway that
// checked for unanswered calls per batch would break exactly this.
func TestGatewayWithAsyncPipeline(t *testing.T) {
	gw := New(Config{Size: 4, Within: 2 * time.Millisecond},
		func(calls sluice.Stream[*Call[int, string]]) {
			served := parallel.Unordered(calls, 4,
				func(b sluice.Batch[*Call[int, string]]) sluice.Batch[*Call[int, string]] {
					for _, c := range b.Items {
						c.Reply(fmt.Sprintf("v%d", c.In))
					}
					return sluice.Batch[*Call[int, string]]{}
				})
			served(func(sluice.Batch[*Call[int, string]]) bool { return true })
		})
	defer func() { _ = gw.Shutdown(context.Background()) }()

	const callers = 64
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := range callers {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			got, err := gw.Do(ctx, i)
			if err != nil {
				errs <- fmt.Errorf("Do(%d): %w", i, err)
				return
			}
			if want := fmt.Sprintf("v%d", i); got != want {
				errs <- fmt.Errorf("Do(%d) = %q, want %q", i, got, want)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// A panic in the pipeline must fail every call in flight and every later one,
// not leave a room full of goroutines waiting on deadlines. The bubble checks
// the latter: synctest.Test fails the test when one of its goroutines is still
// blocked once the function returns.
func TestGatewayPipelinePanicFailsCallers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The panic value quotes what was being processed — here, another
		// caller's data. It must not reach the error every caller shares.
		const secret = "tenant-acme card 4242"
		gw := New(Config{Size: 1, Within: 5 * time.Millisecond, Logger: slog.New(slog.DiscardHandler)},
			func(calls sluice.Stream[*Call[int, string]]) {
				calls(func(b sluice.Batch[*Call[int, string]]) bool {
					panic("pipeline boom: " + secret)
				})
			})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		_, err := gw.Do(ctx, 1)
		if !errors.Is(err, ErrPipelinePanicked) {
			t.Fatalf("err = %v, want ErrPipelinePanicked", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("the error handed to every caller carries the panic value: %v", err)
		}

		// Every later call fails at once with the same cause.
		if _, err := gw.Do(ctx, 2); !errors.Is(err, ErrPipelinePanicked) {
			t.Errorf("a call after the panic got %v, want ErrPipelinePanicked", err)
		}

		_ = gw.Shutdown(context.Background())
	})
}

// Shutdown answers what is queued, refuses what comes after, is idempotent, and
// releases the pipeline goroutine, which the bubble checks as above.
func TestGatewayShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gw := New(Config{Size: 8, Within: 5 * time.Millisecond}, echo)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := gw.Do(ctx, 1); err != nil {
			t.Fatalf("Do before Shutdown returned %v", err)
		}

		if err := gw.Shutdown(context.Background()); err != nil {
			t.Errorf("Shutdown returned %v, want nil", err)
		}
		if err := gw.Shutdown(context.Background()); err != nil {
			t.Errorf("second Shutdown returned %v, want nil — Shutdown is idempotent", err)
		}

		if _, err := gw.Do(ctx, 2); !errors.Is(err, ErrClosed) {
			t.Errorf("Do after the first Shutdown returned %v, want ErrClosed", err)
		}
	})
}

// A caller whose context expires gets its context's error, and the pipeline
// answering afterwards must block nobody.
func TestGatewayContextCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		gw := New(Config{Size: 1, Within: time.Millisecond},
			func(calls sluice.Stream[*Call[int, string]]) {
				calls(func(b sluice.Batch[*Call[int, string]]) bool {
					<-release // hold the batch past the caller's deadline
					for _, c := range b.Items {
						c.Reply("late")
					}
					return true
				})
			})

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()

		_, err := gw.Do(ctx, 1)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("got %v, want context.DeadlineExceeded", err)
		}

		close(release) // the pipeline answers a caller that is gone
		_ = gw.Shutdown(context.Background())
	})
}

// Answering twice is a pipeline believing two things about one request, and
// says so rather than letting the second answer vanish.
func TestGatewayDoubleAnswerPanics(t *testing.T) {
	c := &Call[int, string]{In: 1, reply: make(chan result[string], 1)}
	c.Reply("first")

	defer func() {
		if recover() == nil {
			t.Error("answering twice did not panic")
		}
	}()
	c.Reply("second")
}

// Fail with a nil error is a bug in the pipeline, not a success.
func TestGatewayFailNilBecomesNoReply(t *testing.T) {
	c := &Call[int, string]{In: 1, reply: make(chan result[string], 1)}
	c.Fail(nil)
	r := <-c.reply
	if !errors.Is(r.err, ErrNoReply) {
		t.Errorf("Fail(nil) produced %v, want ErrNoReply", r.err)
	}
}

func TestGatewayArgumentValidation(t *testing.T) {
	tests := []struct {
		name string
		f    func()
	}{
		{"nil pipeline", func() { New[int, string](Config{Within: time.Second}, nil) }},
		{"zero Within", func() { New(Config{}, echo) }},
		{"negative Within", func() { New(Config{Within: -time.Second}, echo) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			tt.f()
		})
	}
}

// A call parked in the buffer after the run loop has returned is a payload
// nobody will ever read, held for as long as the gateway value is reachable.
// Its caller was already released through drained, so discarding it is all
// that is left to do.
//
// This exercises the sweep directly. Reaching it through the race it exists
// for — a Do that passes the closed check and lands its send after the loop is
// gone — cannot be forced from a test without a hook inside Do, and a hook
// that only tests can reach is a worse thing to own than an untested branch.
func TestSweepInDiscardsWhatTheRunLoopWillNeverTake(t *testing.T) {
	g := New(Config{Size: 4, Within: time.Millisecond},
		func(calls sluice.Stream[*Call[int, int]]) {
			calls(func(b sluice.Batch[*Call[int, int]]) bool {
				for _, c := range b.Items {
					c.Reply(c.In)
				}
				return true
			})
		})
	if err := g.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	// The state the race produces: the loop is gone, and a call is in the
	// buffer with nobody to take it.
	g.in <- &Call[int, int]{In: 1, reply: make(chan result[int], 1)}
	if len(g.in) != 1 {
		t.Fatalf("the setup did not park a call: %d", len(g.in))
	}

	g.sweepIn()

	if n := len(g.in); n != 0 {
		t.Errorf("%d calls left in the buffer after the sweep", n)
	}
	// It returns on an empty channel rather than waiting for one more.
	g.sweepIn()
}

// New's documentation lists every panic, and each is raised at construction
// with a message naming what to fix; a usable configuration constructs.
func TestNewPanicsAsDocumented(t *testing.T) {
	pipeline := func(sluice.Stream[*Call[int, int]]) {}
	usable := Config{Size: 8, Within: time.Millisecond}
	for _, tc := range []struct {
		name     string
		cfg      Config
		pipeline func(sluice.Stream[*Call[int, int]])
		want     string
	}{
		{"nil pipeline", usable, nil, "non-nil pipeline"},
		{"zero Size", Config{Within: time.Millisecond}, pipeline, "Size must be positive"},
		{"negative Size", Config{Size: -1, Within: time.Millisecond}, pipeline, "Size must be positive"},
		{"zero Within", Config{Size: 8}, pipeline, "Within must be positive"},
		{"negative Within", Config{Size: 8, Within: -time.Millisecond}, pipeline, "Within must be positive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Validate refuses the same configurations with the same words,
			// as an error a deployment can report before it serves.
			if tc.pipeline != nil {
				if err := tc.cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("Validate = %v, want an error containing %q", err, tc.want)
				}
			}
			defer func() {
				msg, _ := recover().(string)
				if !strings.Contains(msg, tc.want) {
					t.Errorf("New panicked with %q, want a message containing %q", msg, tc.want)
				}
			}()
			New(tc.cfg, tc.pipeline)
		})
	}
	if err := usable.Validate(); err != nil {
		t.Errorf("a usable configuration: Validate = %v", err)
	}
	drain := func(s sluice.Stream[*Call[int, int]]) {
		s(func(sluice.Batch[*Call[int, int]]) bool { return true })
	}
	if err := New(usable, drain).Shutdown(context.Background()); err != nil {
		t.Errorf("a usable configuration: Shutdown = %v", err)
	}
}

// Shutdown stops waiting when its ctx ends, and only that: the gateway is
// closed to new calls at once, the pipeline it left runs on, and the call it
// holds is answered once the pipeline gets to it. A second Shutdown, without
// a deadline, then returns the ordinary end.
func TestShutdownStopsWaitingWhenItsContextEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		entered := make(chan struct{})
		var once sync.Once
		gw := New(Config{Size: 4, Within: time.Millisecond}, func(calls sluice.Stream[*Call[int, int]]) {
			calls(func(b sluice.Batch[*Call[int, int]]) bool {
				once.Do(func() { close(entered) })
				<-release
				for _, c := range b.Items {
					c.Reply(c.In * 2)
				}
				return true
			})
		})
		held := make(chan error, 1)
		go func() {
			_, err := gw.Do(context.Background(), 1)
			held <- err
		}()
		<-entered

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := gw.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown with the pipeline blocked returned %v, want context.DeadlineExceeded", err)
		}
		if _, err := gw.Do(context.Background(), 2); !errors.Is(err, ErrClosed) {
			t.Errorf("Do after Shutdown returned %v, want ErrClosed", err)
		}
		close(release)
		if err := <-held; err != nil {
			t.Errorf("the call the pipeline held ended with %v, want its answer", err)
		}
		if err := gw.Shutdown(context.Background()); err != nil {
			t.Errorf("Shutdown once the pipeline returned: %v", err)
		}
	})
}

// What is queued when the gateway closes leaves in full batches, as it would
// have open: closing changes when the calls are served, not how many share a
// batch.
func TestDrainClosingServesFullBatches(t *testing.T) {
	g := &Gateway[int, string]{in: make(chan *Call[int, string], 8), size: 4}
	var sizes []int
	b := &batcher[int, string]{g: g, timer: time.NewTimer(time.Hour), yield: func(batch sluice.Batch[*Call[int, string]]) bool {
		sizes = append(sizes, len(batch.Items))
		return true
	}}
	defer b.timer.Stop()
	for i := range 8 {
		g.in <- &Call[int, string]{In: i}
	}
	b.drainClosing()
	if !slices.Equal(sizes, []int{4, 4}) {
		t.Errorf("batches of %v at close, want [4 4]", sizes)
	}
}

// The queue holds a batch, so that callers hand over and leave while the loop
// is in the pipeline. A Size past any batch that can form is accepted, and
// costs the memory of the calls that come, not of Size.
func TestTheQueueHoldsABatchAndNoMoreThanItsBound(t *testing.T) {
	for _, tc := range []struct{ size, want int }{
		{1, 1}, {7, 7}, {maxPrealloc, maxPrealloc}, {maxPrealloc + 1, maxPrealloc}, {math.MaxInt, maxPrealloc},
	} {
		g := New(Config{Size: tc.size, Eager: true}, echo)
		if got := cap(g.in); got != tc.want {
			t.Errorf("Size %d: a queue of %d calls, want %d", tc.size, got, tc.want)
		}
		if v, err := g.Do(t.Context(), 1); err != nil || v != "v1" {
			t.Errorf("Size %d: Do = %q, %v", tc.size, v, err)
		}
		if err := g.Shutdown(t.Context()); err != nil {
			t.Errorf("Size %d: Shutdown: %v", tc.size, err)
		}
	}
}
