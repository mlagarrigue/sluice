package httpstream

import (
	"context"
	"io"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/net/quic"
)

// A burst of requests leaves the goroutines that served it idle for
// warmIdle, each holding the stack it grew (warmGoroutines). This is what an
// HTTP/3 connection costs for that second: conns connections each take a
// burst of burst requests at once, every response held until the whole burst
// has arrived so that as many run together as the burst is deep, and the
// process is read just after and once warmIdle has passed. The client is in
// the same process, so the absolute figures include its own; the difference
// between the two readings is what the pool alone holds, and is what is
// bounded. The figures are logged: the stacks are read before the collection
// that shrinks them, since that is what a process holds during the second.
func TestH3BurstLeavesBoundedIdleGoroutines(t *testing.T) {
	if testing.Short() {
		t.Skip("opens QUIC connections and waits out warmIdle")
	}
	if raceEnabled {
		t.Skip("the race detector's per-goroutine state is stack and heap the pool does not hold")
	}
	if testing.CoverMode() != "" {
		t.Skip("coverage instrumentation moves the stacks and the heap this compares")
	}
	const conns, burst = 8, 100
	payload := make([]byte, 2)
	base := runtime.NumGoroutine()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	stack0 := m.StackInuse
	heap0 := liveHeap()

	held := make([]*quic.Conn, conns)
	for i := range held {
		var mu sync.Mutex
		n, gate := 0, make(chan struct{})
		c, _, _ := startH3With(t, Config{BodyDelivery: BodyWhole, MaxConcurrentStreams: 256}, quic.DefaultConfig(), quic.DefaultConfig(), func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			out := make([]Response, b.Len())
			for i := range out {
				out[i] = Response{Status: 200, Stream: func(yield func(sluice.Batch[[]byte]) bool) {
					mu.Lock()
					n++
					g := gate
					if n == burst {
						n = 0
						gate = make(chan struct{})
						close(g)
					}
					mu.Unlock()
					<-g
					yield(sluice.Batch[[]byte]{Items: [][]byte{payload}})
				}}
			}
			return sluice.Batch[Response]{Items: out}
		})
		held[i] = c
	}
	rest := runtime.NumGoroutine() - base

	req := h3Request("GET", "/orders/7")
	errs := make(chan error, conns*burst)
	for _, c := range held {
		go func() {
			for range burst {
				s, err := c.OpenStream(t.Context())
				if err == nil {
					_, err = s.WriteFinal(req)
				}
				if err != nil {
					errs <- err
					continue
				}
				go func() {
					_, err := io.Copy(io.Discard, s)
					errs <- err
				}()
			}
		}()
	}
	for range conns * burst {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond) // the last calls have returned to the pool

	runtime.ReadMemStats(&m)
	goAfter, stackAfter := runtime.NumGoroutine()-base, int64(m.StackInuse)-int64(stack0)
	heapAfter := int64(liveHeap()) - int64(heap0)

	time.Sleep(warmIdle + 500*time.Millisecond)
	runtime.ReadMemStats(&m)
	goIdle, stackIdle := runtime.NumGoroutine()-base, int64(m.StackInuse)-int64(stack0)
	heapIdle := int64(liveHeap()) - int64(heap0)

	perConn := func(v int) float64 { return float64(v) / conns }
	t.Logf("per connection, just after the burst: %.1f goroutines, %d bytes of stack, %d of heap",
		perConn(goAfter), stackAfter/conns, heapAfter/conns)
	t.Logf("per connection, %v later: %.1f goroutines, %d bytes of stack, %d of heap",
		warmIdle+500*time.Millisecond, perConn(goIdle), stackIdle/conns, heapIdle/conns)
	t.Logf("per connection at rest, before the burst: %.1f goroutines", perConn(rest))

	// What the pool holds is the drop between the two readings, plus the
	// handful of goroutines of the burst itself that were still ending. The
	// budget is the bound chosen for warmMaxIdle written as a number, not
	// warmMaxIdle: a bound read from the constant would follow it up.
	const idleBudget, margin = 32, 4
	if held := perConn(goAfter - goIdle); held > idleBudget+margin {
		t.Errorf("a burst of %d left %.1f goroutines idle per connection, over %d plus %d", burst, held, idleBudget, margin)
	}
	if left := perConn(goIdle - rest); left > margin {
		t.Errorf("%.1f goroutines per connection are still there %v after the burst, %d at rest: the pool did not empty", left, warmIdle, int(perConn(rest)))
	}
}
