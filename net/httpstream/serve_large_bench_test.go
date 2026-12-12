package httpstream

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
)

// BenchmarkServeH1LargeBatch is one pipelined batch of buffered answers per
// round trip, over loopback: what serveConn's output buffer costs when the
// answers of a batch, written together, stay under outRetainMax (32 KiB in
// all) and when they outgrow it, where the buffer goes back to outPool after
// the batch and the next batch borrows one sized to it. The 128 KiB case is
// the one a buffer grown by doubling and dropped each time slows the most
// (docs/benchmarks.md, "HTTP/1.1, a batch larger than the buffer kept").
func BenchmarkServeH1LargeBatch(b *testing.B) {
	for _, bc := range []struct{ answers, size int }{{8, 4 << 10}, {8, 16 << 10}, {64, 4 << 10}, {8, 128 << 10}} {
		b.Run(fmt.Sprintf("answers=%d/body=%dKiB", bc.answers, bc.size>>10), func(b *testing.B) {
			body := bytes.Repeat([]byte("x"), bc.size)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = Serve(ctx, ln, Config{ShutdownGrace: time.Second, MaxRequestsPerConn: 1 << 30}, func(_ context.Context, in sluice.Batch[Request]) sluice.Batch[Response] {
					out := make([]Response, in.Len())
					for i := range out {
						out[i] = Response{Status: 200, Body: body}
					}
					return sluice.Batch[Response]{Items: out}
				})
			}()
			b.Cleanup(func() { cancel(); <-done })
			c, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = c.Close() })

			// The length of one answer, read once: every other is the same.
			one := dialAnswerLen(b, ln.Addr().String(), bc.size)
			reqs := bytes.Repeat(roundTripRequest, bc.answers)
			in := make([]byte, one*bc.answers)
			b.ReportAllocs()
			b.SetBytes(int64(len(in)))
			for b.Loop() {
				if _, err := c.Write(reqs); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(c, in); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// dialAnswerLen is the length on the wire of one answer whose body is size
// bytes, header included.
func dialAnswerLen(b *testing.B, addr string, size int) int {
	b.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: h\r\n\r\n"); err != nil {
		b.Fatal(err)
	}
	var got []byte
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			b.Fatal(err)
		}
		got = append(got, buf[:n]...)
		if i := bytes.Index(got, []byte("\r\n\r\n")); i >= 0 {
			return i + 4 + size
		}
	}
}
