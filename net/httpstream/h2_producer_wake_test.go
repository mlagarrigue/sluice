package httpstream

import (
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

// countingLocker counts the times its mutex is taken back by a goroutine a
// condition woke: [sync.Cond.Wait] takes it through the condition's L.
type countingLocker struct {
	*sync.Mutex
	woken *atomic.Int64
}

func (l countingLocker) Lock() { l.Mutex.Lock(); l.woken.Add(1) }

// A producer parked behind a full job waits for room in that job. A peer
// that hands its credit out a byte at a time frames one byte per
// WINDOW_UPDATE, which makes room once, when the job falls under its bound,
// and not at each frame: every wake-up is a turn of every parked producer.
func TestH2CreditByTheByteWakesTheProducersOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const producers, grants = 32, 20
		w := newH2Writer(&countingConn{}, Config{MaxConcurrentStreams: producers}.mustResolve())
		var woken atomic.Int64
		w.cond = sync.NewCond(countingLocker{&w.mu, &woken})
		go w.run()
		release := parkProducers(t, w, producers)
		defer release()
		synctest.Wait()

		woken.Store(0)
		for range grants {
			if err := w.credit(1, 1); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		w.mu.Lock()
		left := w.windows[1]
		w.mu.Unlock()
		if left != 0 {
			t.Fatalf("witness: %d bytes of the credit were not written", left)
		}
		if n := woken.Load(); n == 0 || n > producers {
			t.Errorf("%d grants of one byte woke the %d producers %d times, want once each", grants, producers, n)
		}
	})
}
