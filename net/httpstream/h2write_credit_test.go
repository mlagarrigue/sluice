package httpstream

import (
	"testing"
	"testing/synctest"
	"time"
)

// A grant wakes the write goroutine when it opens a window that was shut,
// the connection's or a stream's, and not when the window was open already:
// every WINDOW_UPDATE of a peer that kept its windows open woke it for
// nothing.
func TestH2WriterWakesForAWindowThatOpens(t *testing.T) {
	for _, tc := range []struct {
		name         string
		conn, stream int32 // the windows before the grant
		grant        func(w *h2Writer) error
		want         int
	}{
		{"connection, shut", 0, 10, func(w *h2Writer) error { return w.creditConn(1) }, 1},
		{"connection, open", 1, 10, func(w *h2Writer) error { return w.creditConn(1) }, 0},
		{"stream, shut", 10, 0, func(w *h2Writer) error { return w.credit(1, 1) }, 1},
		{"stream, below zero and opened", 10, -5, func(w *h2Writer) error { return w.credit(1, 6) }, 1},
		{"stream, still shut", 10, -5, func(w *h2Writer) error { return w.credit(1, 5) }, 0},
		{"stream, open", 10, 1, func(w *h2Writer) error { return w.credit(1, 1) }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := testWriter(1)
				w.connWind, w.windows[1] = tc.conn, tc.stream
				woke, stop := 0, false
				go func() { // parked as the write goroutine parks
					w.mu.Lock()
					defer w.mu.Unlock()
					for {
						w.work.Wait()
						if stop {
							return
						}
						woke++
					}
				}()
				synctest.Wait()
				if err := tc.grant(w); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				w.mu.Lock()
				defer w.mu.Unlock()
				if woke != tc.want {
					t.Errorf("the grant woke the write goroutine %d times, want %d", woke, tc.want)
				}
				stop = true
				w.work.Signal()
			})
		})
	}
}

// gatedConn holds each write until the test lets it go.
type gatedConn struct {
	memConn
	gate chan struct{}
}

func (c *gatedConn) Write(p []byte) (int, error) {
	<-c.gate
	return c.memConn.Write(p)
}

// Data that runs out of window is written once the window opens, whenever
// the grant lands: while the write goroutine is parked, or while it is still
// writing the round that spent the window, before it looks again — where no
// one is there to be woken.
func TestH2WriterServesAGrantWheneverItLands(t *testing.T) {
	for _, window := range []string{"connection", "stream"} {
		for _, parked := range []bool{true, false} {
			name := window + ", while writing"
			if parked {
				name = window + ", while parked"
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					conn := &gatedConn{gate: make(chan struct{})}
					w := newH2Writer(conn, Config{}.mustResolve())
					w.connWind, w.windows[1] = 100, 100
					grant := func() error { return w.credit(1, 4) }
					if window == "connection" {
						w.connWind = 4
						grant = func() error { return w.creditConn(4) }
					} else {
						w.windows[1] = 4
					}
					j := &h2Job{id: 1, headSent: true, queued: true, data: []byte("abcdefgh"), end: true, closes: true, deadline: time.Now().Add(time.Minute)}
					w.jobs = []*h2Job{j}
					go w.run()
					synctest.Wait() // writing "abcd", the window spent
					if parked {
						conn.gate <- struct{}{}
						synctest.Wait()
					}
					if err := grant(); err != nil {
						t.Fatal(err)
					}
					close(conn.gate)
					synctest.Wait()
					w.mu.Lock()
					done, off := j.done, j.off
					w.mu.Unlock()
					if !done {
						t.Errorf("%d of 8 bytes framed after the grant, and the write goroutine parked", off)
					}
					w.stop()
					<-w.done
				})
			})
		}
	}
}
