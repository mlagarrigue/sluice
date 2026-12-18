package httpstream

import (
	"bytes"
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/internal/dgram"
	"github.com/mlagarrigue/sluice/net/quic"
)

// The HTTP/3 arm of TestAnH2StreamedBodyMustMove: a streamed body has
// ReadTimeout to deliver ReadProgressBytes. One byte of DATA per half
// ReadTimeout is cut; ReadProgressBytes per half ReadTimeout is read to the
// end.
func TestAnH3StreamedBodyMustMove(t *testing.T) {
	for _, tc := range []struct {
		name  string
		chunk int
		count int
		cut   bool
	}{
		{"drip", 1, 1 << 20, true},
		{"moving", 4 << 10, 8, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { testAnH3StreamedBodyMustMove(t, tc.chunk, tc.count, tc.cut) })
		})
	}
}

// testAnH3StreamedBodyMustMove runs under synctest, over an in-memory
// datagram pair, so the timeouts are the protocol's alone.
func testAnH3StreamedBodyMustMove(t *testing.T, chunk, count int, cut bool) {
	t.Helper()
	cfg := Config{ReadTimeout: 200 * time.Millisecond, MaxBodyBytes: 1024, MaxStreamedBodyBytes: 8 << 20}
	params := mustQUICConfig(cfg)
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	serverPC, clientPC := dgram.Pair()
	// The closing period runs out before the bubble's clock stops.
	defer time.Sleep(10 * time.Second)
	defer func() { _ = serverPC.Close(); _ = clientPC.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	served := make(chan struct{})
	go func() {
		defer close(served)
		conn, err := acceptOne(t, serverPC, h3ServerTLS(t), params)
		if err != nil {
			return
		}
		_ = ServeH3Conn(ctx, conn, cfg, func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			body, err := b.Items[0].ReadAll(nil, 1<<20)
			done <- result{len(body), err}
			return sluice.Batch[Response]{Items: []Response{{Status: 200}}}
		})
	}()
	conn, err := quic.Dial(t.Context(), clientPC, serverPC.LocalAddr(), h3ClientTLS(), quic.DefaultConfig())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	s, err := conn.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(append(h3Request("POST", "/"), h3DataHead(chunk*count)...)); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var sending sync.WaitGroup
	defer func() {
		close(stop)
		sending.Wait()
		_ = conn.Close()
		cancel()
		<-served
	}()
	sending.Go(func() {
		piece := bytes.Repeat([]byte("a"), chunk)
		for i := range count {
			var err error
			if i == count-1 {
				_, err = s.WriteFinal(piece)
			} else {
				_, err = s.Write(piece)
			}
			if err != nil {
				return
			}
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	})
	select {
	case r := <-done:
		switch {
		case cut && !errors.Is(r.err, os.ErrDeadlineExceeded):
			t.Errorf("a dripped body read %d bytes and ended with %v, want os.ErrDeadlineExceeded", r.n, r.err)
		case !cut && (r.err != nil || r.n != chunk*count):
			t.Errorf("a moving body read %d bytes and ended with %v, want %d and nil", r.n, r.err, chunk*count)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the handler is still waiting on the body")
	}
}
