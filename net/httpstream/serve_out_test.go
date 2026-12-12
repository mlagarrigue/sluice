package httpstream

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
)

// TestOutputBufferReturnsAboveTheRetainBound pipelines requests whose
// buffered answers, written together, outgrow outRetainMax, and reads the
// capacity serveConn keeps once each batch is written: never above the
// bound, on the all-buffered path and on the path where a streamed response
// follows the buffered ones. Without retainOut's bound the connection kept
// the largest batch's output until it closed, a cost MaxConns did not count.
func TestOutputBufferReturnsAboveTheRetainBound(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 2*outRetainMax)
	cases := []struct {
		name    string
		targets []string
	}{
		{"buffered", []string{"/big", "/big", "/big", "/big"}},
		{"streamed", []string{"/big", "/big", "/stream"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var kept []int
			hook := func(c int) {
				mu.Lock()
				kept = append(kept, c)
				mu.Unlock()
			}
			outRetainHook.Store(&hook)
			t.Cleanup(func() { outRetainHook.Store(nil) })

			server, client := net.Pipe()
			defer func() { _ = client.Close() }()
			if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { _ = server.Close() }()
				serveConn(t.Context(), &prefixConn{Conn: server}, nil, Config{}.mustResolve(), func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
					out := make([]Response, 0, b.Len())
					for _, r := range b.Items {
						if string(r.Target) == "/stream" {
							out = append(out, Response{Status: 200, Stream: func(yield func(sluice.Batch[[]byte]) bool) {
								yield(sluice.Batch[[]byte]{Items: [][]byte{[]byte("streamed")}})
							}})
							continue
						}
						out = append(out, Response{Status: 200, Body: big})
					}
					return sluice.Batch[Response]{Items: out}
				})
			}()

			var reqs strings.Builder
			for i, target := range tc.targets {
				reqs.WriteString("GET " + target + " HTTP/1.1\r\nHost: h\r\n")
				if i == len(tc.targets)-1 {
					reqs.WriteString("Connection: close\r\n")
				}
				reqs.WriteString("\r\n")
			}
			go func() { _, _ = io.WriteString(client, reqs.String()) }()
			n, err := io.Copy(io.Discard, client)
			if err != nil {
				t.Fatal(err)
			}
			<-done

			bigs := int64(strings.Count(strings.Join(tc.targets, " "), "/big"))
			if n < bigs*int64(len(big)) {
				t.Fatalf("read %d bytes, want at least %d: the large answers did not go out", n, bigs*int64(len(big)))
			}
			mu.Lock()
			defer mu.Unlock()
			if len(kept) == 0 {
				t.Fatal("no batch was written")
			}
			for i, c := range kept {
				if c > outRetainMax {
					t.Errorf("after batch %d the connection keeps a %d-byte output buffer, above outRetainMax (%d)", i, c, outRetainMax)
				}
			}
		})
	}
}

// backing is the address of buf's backing array, which two slices share
// exactly when they are the same buffer; buf has a capacity.
func backing(buf []byte) *byte { return &buf[:1][0] }

// pooled reports whether outPool hands back the backing array of buf. A pool
// may be emptied by the collector and, under the race detector, drops a Put
// at random, so a single miss proves nothing: the caller retries with fresh
// buffers.
func pooled(buf []byte) bool {
	want := backing(buf)
	for range 4 {
		p, _ := outPool.Get().(*[]byte)
		if p == nil {
			return false
		}
		if backing(*p) == want {
			return true
		}
	}
	return false
}

// TestRetainOutPoolsTheLargeBufferNotTheSmallOne gives retainOut buffers
// above the retain bound and reads the pool back: the buffer it pools is the
// large one, never the 4 KiB one that replaces it on the connection, and a
// buffer above outPoolMax is not pooled at all.
func TestRetainOutPoolsTheLargeBufferNotTheSmallOne(t *testing.T) {
	const attempts = 64 // a Put is dropped 1 time in 4 under -race
	t.Run("large", func(t *testing.T) {
		for range attempts {
			big := make([]byte, 0, 2*outRetainMax)
			kept := retainOut(big)
			if cap(kept) > outRetainMax {
				t.Fatalf("retainOut kept a %d-byte buffer, above outRetainMax", cap(kept))
			}
			if pooled(big) {
				return
			}
		}
		t.Fatalf("a buffer above outRetainMax never came back from outPool in %d tries", attempts)
	})
	t.Run("above the pool bound", func(t *testing.T) {
		for range attempts {
			huge := make([]byte, 0, outPoolMax+1)
			retainOut(huge)
			if pooled(huge) {
				t.Fatalf("a %d-byte buffer, above outPoolMax, was pooled", cap(huge))
			}
		}
	})
}

// drainOutPool empties outPool, so that what sizeOut returns comes from the
// test and not from whichever test left a buffer there.
func drainOutPool() {
	for outPool.Get() != nil {
	}
}

// TestSizeOutFitsTheBatch asks for the buffer of a batch whose answers
// outgrow outRetainMax. Whatever the pool holds, the buffer is empty and fits
// the whole batch, so the append that fills it never doubles: from an empty
// pool it is one allocation of about the batch's size; from a pool holding a
// buffer too small, that buffer is passed over; from a pool holding a larger
// one, that one is used. A batch under the bound keeps the connection's own
// buffer. (The pool may drop a Put, under -race: every case holds either way.)
func TestSizeOutFitsTheBatch(t *testing.T) {
	small := make([]byte, 0, 4<<10)
	res := make([]Response, 8)
	need := 0
	for i := range res {
		res[i] = Response{Status: 200, Body: make([]byte, 16<<10)}
		need += len(res[i].Body)
	}
	if got := sizeOut(small, res[:2]); backing(got) != backing(small) {
		t.Fatal("a batch under outRetainMax did not keep the connection's buffer")
	}
	for _, tc := range []struct {
		name    string
		pooled  int // capacity of the buffer left in the pool, 0 for none
		exactly bool
	}{
		{"empty pool", 0, true},
		{"pool holds a buffer too small", outRetainMax + 1, true},
		{"pool holds a larger buffer", 4 * need, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			drainOutPool()
			t.Cleanup(drainOutPool)
			if tc.pooled > 0 {
				left := make([]byte, 0, tc.pooled)
				outPool.Put(&left)
			}
			got := sizeOut(small, res)
			if len(got) != 0 || cap(got) < need {
				t.Fatalf("sizeOut gave len %d cap %d for a batch of %d body bytes", len(got), cap(got), need)
			}
			if tc.exactly && cap(got) > 2*need {
				t.Fatalf("sizeOut gave cap %d for a batch of %d body bytes: more than one allocation of the batch", cap(got), need)
			}
		})
	}
}

// TestLargeBatchesShareOneBuffer writes batches whose answers outgrow
// outRetainMax, one after the other on one connection, and reads which
// buffer each was written through: some batch reuses the buffer an earlier
// one returned. Before outPool, retainOut dropped it and every batch grew its
// own. The pool may miss (see pooled), hence a dozen batches rather than two.
func TestLargeBatchesShareOneBuffer(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 2*outRetainMax)
	var mu sync.Mutex
	seen := map[*byte]int{}
	hook := func(b []byte) {
		mu.Lock()
		seen[backing(b)]++
		mu.Unlock()
	}
	outSizeHook.Store(&hook)
	t.Cleanup(func() { outSizeHook.Store(nil) })

	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = server.Close() }()
		serveConn(t.Context(), &prefixConn{Conn: server}, nil, Config{}.mustResolve(), func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			out := make([]Response, b.Len())
			for i := range out {
				out[i] = Response{Status: 200, Body: big}
			}
			return sluice.Batch[Response]{Items: out}
		})
	}()

	const batches = 12
	rd := bufio.NewReader(client)
	for range batches {
		go func() { _, _ = io.WriteString(client, "GET / HTTP/1.1\r\nHost: h\r\n\r\n") }()
		resp, err := http.ReadResponse(rd, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	_ = client.Close()
	<-done

	mu.Lock()
	defer mu.Unlock()
	total := 0
	for _, n := range seen {
		total += n
	}
	if total != batches {
		t.Fatalf("%d large batches were sized, want %d", total, batches)
	}
	if len(seen) == total {
		t.Fatalf("each of the %d large batches was written through a buffer of its own: none came back from outPool", total)
	}
}
