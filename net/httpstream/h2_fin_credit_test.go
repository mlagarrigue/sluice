package httpstream

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice"
)

// halfServer is the server's end of a connection whose client can close its
// sending side alone, as TCP's FIN does: the server reads from r, which
// ends in io.EOF once the client has closed it, and writes to the pipe.
type halfServer struct {
	net.Conn
	r *io.PipeReader
}

func (c *halfServer) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *halfServer) Close() error {
	_ = c.r.Close()
	return c.Conn.Close()
}

// halfClient is the client's end: it writes into the server's reader, and
// CloseWrite is its FIN.
type halfClient struct {
	net.Conn
	w *io.PipeWriter
}

func (c *halfClient) Write(p []byte) (int, error) { return c.w.Write(p) }

func (c *halfClient) CloseWrite() error { return c.w.Close() }

// A client that has closed its sending side can grant no more credit: no
// WINDOW_UPDATE can follow its FIN. A response that waits for window then, or
// would, is abandoned at once — reset with CANCEL — rather than held until
// WriteTimeout, which kept the connection, its writer and the producer of a
// streamed response for that long after the client was gone. A response
// that still has window, whole or streamed, is written to the end, its
// END_STREAM included: the client's FIN closes its
// side, not the connection.
func TestH2AResponseWaitingForWindowIsAbandonedAtThePeersFIN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const writeTimeout, big, piece = 10 * time.Second, 100 << 10, 16 << 10
		gate := make(chan struct{})
		handler := func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			out := make([]Response, b.Len())
			for i := range b.Items {
				if string(b.Items[i].Target) == "/finite" {
					// A streamed answer of three pieces, the last two held
					// until the FIN has been read.
					out[i] = Response{Status: 200, Stream: func(yield func(sluice.Batch[[]byte]) bool) {
						chunk := bytes.Repeat([]byte{'z'}, piece)
						if !yield(sluice.Batch[[]byte]{Items: [][]byte{chunk}}) {
							return
						}
						<-gate
						yield(sluice.Batch[[]byte]{Items: [][]byte{chunk, chunk}})
					}}
					continue
				}
				if string(b.Items[i].Target) == "/big" {
					out[i] = Response{Status: 200, Body: bytes.Repeat([]byte{'y'}, big)}
					continue
				}
				out[i] = Response{Status: 200, Stream: func(yield func(sluice.Batch[[]byte]) bool) {
					chunk := bytes.Repeat([]byte{'x'}, 4<<10)
					for yield(sluice.Batch[[]byte]{Items: [][]byte{chunk}}) {
					}
				}}
			}
			return sluice.Batch[Response]{Items: out}
		}
		pr, pw := io.Pipe()
		client, server := net.Pipe()
		served := make(chan struct{})
		var ended time.Time
		go func() {
			defer close(served)
			_ = ServeH2Conn(t.Context(), &halfServer{Conn: server, r: pr}, Config{WriteTimeout: writeTimeout}, handler)
			ended = time.Now()
		}()
		defer func() { _ = client.Close(); _ = server.Close(); _ = pr.Close() }()
		c := h2clientOn(t, &halfClient{Conn: client, w: pw})

		// Stream 1 spends its window and the connection's, and waits for
		// more; stream 3's answer is queued behind the connection's window.
		c.request(1, "GET", "/forever")
		c.flush()
		c.pump(func() bool { return len(c.got[1]) >= initialWindow || c.sawGoAway })
		c.request(3, "GET", "/big")
		c.flush()
		c.pump(func() bool { return c.heads[3] != nil || c.sawGoAway })
		if len(c.got[1]) < initialWindow || c.heads[3] == nil {
			t.Fatalf("witness: stream 1 carried %d bytes, stream 3's head arrived %v; want the window spent and the head out", len(c.got[1]), c.heads[3] != nil)
		}
		// Window for stream 3 and the connection; stream 5 streams a piece of
		// its answer and holds the rest; then the FIN.
		c.frame(h2Frame{Type: frameWindowUpdate, Payload: windowUpdatePayload(1 << 20)})
		c.frame(h2Frame{Type: frameWindowUpdate, StreamID: 3, Payload: windowUpdatePayload(1 << 20)})
		c.request(5, "GET", "/finite")
		c.flush()
		c.pump(func() bool { return len(c.got[5]) >= piece || c.sawGoAway })
		c.flush()
		fin := time.Now()
		_ = pw.Close()

		c.pump(func() bool { _, reset := c.resets[1]; return reset && c.ended[3] || c.sawGoAway })
		if code, reset := c.resets[1]; !reset || code != errCancel {
			t.Errorf("stream 1, waiting for window at the client's FIN, was not reset with CANCEL (reset %v, code %#x)", reset, code)
		}
		if len(c.got[3]) != big || !c.ended[3] {
			t.Errorf("stream 3, with window, carried %d bytes (ended %v) after the FIN, want %d", len(c.got[3]), c.ended[3], big)
		}
		close(gate)
		c.pump(func() bool { return c.ended[5] || c.sawGoAway })
		if len(c.got[5]) != 3*piece || !c.ended[5] {
			t.Errorf("stream 5, streamed with window, carried %d bytes (ended %v) after the FIN, want %d and END_STREAM", len(c.got[5]), c.ended[5], 3*piece)
		}
		go func() { _, _ = io.Copy(io.Discard, client) }()
		<-served
		if held := ended.Sub(fin); held >= writeTimeout {
			t.Errorf("the connection was held %v after the client's FIN, want it let go before WriteTimeout, %v", held, writeTimeout)
		}
	})
}

// A connection error is not the peer's FIN: the client is told GOAWAY, and a
// streamed answer still being pulled stops at its next batch, however much
// window the client granted. Taken for a FIN, the error let a producer that
// never ends go on writing to a client that keeps reading — tens of
// megabytes a second, on a connection this end had condemned.
func TestH2AConnectionErrorStopsAStreamedAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const bound = 1 << 20
		c := serveH2OnPipe(t, Config{}, func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			return sluice.Batch[Response]{Items: []Response{{Status: 200, Stream: func(yield func(sluice.Batch[[]byte]) bool) {
				chunk := bytes.Repeat([]byte{'x'}, 4<<10)
				for yield(sluice.Batch[[]byte]{Items: [][]byte{chunk}}) {
				}
			}}}}
		})
		c.request(1, "GET", "/forever")
		c.frame(h2Frame{Type: frameWindowUpdate, Payload: windowUpdatePayload(1 << 30)})
		c.frame(h2Frame{Type: frameWindowUpdate, StreamID: 1, Payload: windowUpdatePayload(1 << 30)})
		c.flush()
		c.pump(func() bool { return len(c.got[1]) > 0 || c.sawGoAway })
		if len(c.got[1]) == 0 {
			t.Fatal("witness: the streamed answer never started")
		}
		// DATA on stream 0 is a connection error (RFC 9113 §6.1).
		c.frame(h2Frame{Type: frameData, Payload: []byte("x")})
		c.flush()
		// Read by hand: pump's deadline is on the bubble's clock, which a
		// stream that never stops would never let move.
		buf := make([]byte, 64<<10)
		base := -1
		before := len(c.got[1])
		for {
			if base < 0 && len(c.got[1])-before > 8*bound {
				t.Fatalf("no GOAWAY after the connection error, %d bytes later", 8*bound)
			}
			n, err := c.conn.Read(buf)
			c.in = append(c.in, buf[:n]...)
			c.parse()
			if c.sawGoAway && base < 0 {
				base = len(c.got[1])
			}
			if base >= 0 && len(c.got[1])-base > bound {
				t.Fatalf("the stream carried over %d bytes after the GOAWAY of a connection error", bound)
			}
			if err != nil {
				break
			}
		}
		if !c.sawGoAway || goAwayCode(c.goAway) != errProtocolError {
			t.Errorf("the connection ended without GOAWAY(PROTOCOL_ERROR): GOAWAY %v, %x", c.sawGoAway, c.goAway)
		}
	})
}
