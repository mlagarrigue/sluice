package httpstream

import (
	"bufio"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/net/quic"
)

// trailersAfterStream reads the body through Stream to its end, then
// answers "<bytes>|" and the trailers Trailers returns as name=value.
// A trailer read before the end is an error: there is none to read yet.
// first, when set, is closed once the first piece has been read, so a test
// can send the end of the body only then, after the handler has the request.
func trailersAfterStream(first chan<- struct{}) Handler {
	return func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		out := make([]Response, b.Len())
		for i := range b.Items {
			r := &b.Items[i]
			if r.Trailers() != nil {
				out[i] = Response{Status: 500, Body: []byte("trailers before the body ended")}
				continue
			}
			src := r.Stream()
			n := 0
			for batch := range src.Stream() {
				if n == 0 && first != nil {
					close(first)
				}
				for _, p := range batch.Items {
					n += len(p)
				}
			}
			if err := src.Err(); err != nil {
				out[i] = Response{Status: 400, Body: []byte(err.Error())}
				continue
			}
			body := fmt.Appendf(nil, "%d|", n)
			for _, h := range r.Trailers() {
				body = append(append(append(append(body, ' '), h.Name...), '='), h.Value...)
			}
			out[i] = Response{Status: 200, Body: body}
		}
		return sluice.Batch[Response]{Items: out}
	}
}

// RFC 9112 §7.1.2: the trailer section of a streamed chunked body is read
// once the body has ended — after the request was handed over — and stays
// readable after the request pipelined behind it took the buffer's front.
// The end of the body arrives alone, once the handler has read the first
// piece: what it had read is dropped, the trailers lie at the front of the
// body's region, and the next request is moved down over them.
func TestTrailersHTTP1(t *testing.T) {
	first := make(chan struct{})
	addr, _ := serveTest(t, streamCfg(), trailersAfterStream(first))
	c := dial(t, addr)
	chunk := pattern(3000)
	if _, err := fmt.Fprintf(c, "POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s", len(chunk), chunk); err != nil {
		t.Fatal(err)
	}
	select {
	case <-first:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler got no piece of the body")
	}
	next := "POST /next HTTP/1.1\r\nHost: x\r\nX-Pad: " + strings.Repeat("p", 64) + "\r\nContent-Length: 0\r\n\r\n"
	if _, err := fmt.Fprint(c, "\r\n0\r\nX-Sum: 1\r\nX-Sig: a b\r\n\r\n"+next); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	if status, got := readResponse(t, br); !strings.Contains(status, "200") || got != "3000| X-Sum=1 X-Sig=a b" {
		t.Fatalf("streamed body: %s %q, want 200 \"3000| X-Sum=1 X-Sig=a b\"", status, got)
	}
	if _, got := readResponse(t, br); got != "0|" {
		t.Fatalf("the request behind it: %q, want \"0|\"", got)
	}
}

// RFC 9113 §8.1: the trailing HEADERS of a streamed body is read once the
// body has ended.
func TestTrailersHTTP2(t *testing.T) {
	first := make(chan struct{})
	addr, _ := serveH2(t, h2StreamCfg(), trailersAfterStream(first))
	c := dialH2(t, addr)
	c.frame(h2Frame{Type: frameHeaders, Flags: flagEndHeaders, StreamID: 1, Payload: headBlock("POST", "/", [2]string{"te", "trailers"})})
	c.data(1, pattern(1000), false)
	c.flush()
	select {
	case <-first:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler got no piece of the body")
	}
	c.data(1, pattern(500), false)
	trailers := literal(nil, "x-sum", "1")
	trailers = literal(trailers, "x-sig", "a b")
	c.frame(h2Frame{Type: frameHeaders, Flags: flagEndHeaders | flagEndStream, StreamID: 1, Payload: trailers})
	c.flush()
	if got, want := c.bodies(1)[1], "1500| x-sum=1 x-sig=a b"; got != want {
		t.Errorf("answered %q, want %q", got, want)
	}
}

// RFC 9114 §4.1: the trailing HEADERS frame of a streamed body is read once
// the body has ended.
func TestTrailersHTTP3(t *testing.T) {
	first := make(chan struct{})
	conn, _ := h3StreamServer(t, Config{MaxBodyBytes: 1024, MaxStreamedBodyBytes: 1 << 20}, trailersAfterStream(first))
	s := askH3Open(t, conn, appendH3Frame(h3Request("POST", "/"), h3Data, pattern(100)))
	select {
	case <-first:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler got no piece of the body")
	}
	rest := appendH3Frame(nil, h3Data, pattern(50))
	rest = appendH3Frame(rest, h3Headers, appendQPACK(nil, []Header{
		{Name: []byte("x-sum"), Value: []byte("1")},
		{Name: []byte("x-sig"), Value: []byte("a b")},
	}))
	if _, err := s.WriteFinal(rest); err != nil {
		t.Fatal(err)
	}
	if body, _ := readH3Body(t, s); body != "150| x-sum=1 x-sig=a b" {
		t.Errorf("answered %q, want %q", body, "150| x-sum=1 x-sig=a b")
	}
}

// Trailers that arrive with the head, the FIN one delivery later, go to the
// handler with the body it streams: nil until the body has ended, then the
// section, as when they follow the hand-over.
func TestTrailersHTTP3BesideTheHead(t *testing.T) {
	head := appendH3Frame(h3Request("POST", "/"), h3Data, []byte("ab"))
	trailers := appendH3Frame(nil, h3Headers, appendQPACK(nil, []Header{{Name: []byte("x-sum"), Value: []byte("1")}}))
	for _, tc := range []struct {
		name          string
		first, second []byte
	}{
		{"after the hand-over", head, trailers},
		{"beside the head", slices.Concat(head, trailers), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := streamingAssembler(Config{})
			batch, _, failed, err := a.Frames([]quic.Frame{streamFrame(0, tc.first, false)})
			if err != nil || len(failed) != 0 || batch.Len() != 1 {
				t.Fatalf("the head's delivery: %d requests, %v, %v", batch.Len(), failed, err)
			}
			r := batch.Items[0]
			if got := r.Trailers(); got != nil {
				t.Errorf("before the body has ended: %d trailers, want none", len(got))
			}
			if _, _, failed, err := a.Frames([]quic.Frame{streamFrame(0, tc.second, true)}); err != nil || len(failed) != 0 {
				t.Fatalf("the FIN's delivery: %v, %v", failed, err)
			}
			if body, err := r.ReadAll(nil, 1<<16); err != nil || string(body) != "ab" {
				t.Fatalf("body %q, %v, want \"ab\"", body, err)
			}
			got := r.Trailers()
			if len(got) != 1 || string(got[0].Name) != "x-sum" || string(got[0].Value) != "1" {
				t.Errorf("once the body has ended: trailers %q, want x-sum: 1", got)
			}
		})
	}
}

// Trailers of a streamed body are held to the rules every trailer section is
// (checkRequestTrailer), whether they arrive beside the head or after it was
// handed over: one that carries a connection-specific field or a
// pseudo-header has the stream refused with H3_MESSAGE_ERROR in its
// delivery — beside the head, before the request is handed over; after, not
// carried to the body, to reach the handler once the body ends.
func TestTrailersHTTP3BesideTheHeadAreChecked(t *testing.T) {
	head := appendH3Frame(h3Request("POST", "/"), h3Data, []byte("ab"))
	for _, field := range []Header{
		{Name: []byte("transfer-encoding"), Value: []byte("chunked")},
		{Name: []byte(":path"), Value: []byte("/other")},
		{Name: []byte("x-sum"), Value: []byte("1")}, // the witness: accepted
	} {
		trailers := appendH3Frame(nil, h3Headers, appendQPACK(nil, []Header{field}))
		witness := string(field.Name) == "x-sum"
		t.Run("beside the head, "+string(field.Name), func(t *testing.T) {
			a := streamingAssembler(Config{})
			batch, _, failed, err := a.Frames([]quic.Frame{streamFrame(0, slices.Concat(head, trailers), false)})
			if err != nil {
				t.Fatal(err)
			}
			if witness {
				if batch.Len() != 1 || len(failed) != 0 {
					t.Fatalf("witness: %d requests, %v; want the request handed over", batch.Len(), failed)
				}
				return
			}
			if batch.Len() != 0 || len(failed) != 1 || failed[0].Code != h3MessageError {
				t.Errorf("trailers carrying %s beside the head: %d requests, %v; want the stream refused with H3_MESSAGE_ERROR", field.Name, batch.Len(), failed)
			}
		})
		t.Run("after the hand-over, "+string(field.Name), func(t *testing.T) {
			a := streamingAssembler(Config{})
			batch, _, failed, err := a.Frames([]quic.Frame{streamFrame(0, head, false)})
			if err != nil || batch.Len() != 1 || len(failed) != 0 {
				t.Fatalf("the head's delivery: %d requests, %v, %v", batch.Len(), failed, err)
			}
			_, _, failed, err = a.Frames([]quic.Frame{streamFrame(0, trailers, true)})
			if err != nil {
				t.Fatal(err)
			}
			if witness {
				if len(failed) != 0 {
					t.Fatalf("witness: %v; want the trailers taken", failed)
				}
				return
			}
			if len(failed) != 1 || failed[0].Code != h3MessageError {
				t.Errorf("trailers carrying %s after the hand-over: %v; want the stream refused with H3_MESSAGE_ERROR", field.Name, failed)
			}
		})
	}
}

// One handler reads the trailers of a whole body and of a streamed one by
// the same code — ReadAll, then Trailers — because a handler written above
// this package does not know which mode its server was given.
func TestTrailersReadTheSameWayInBothModes(t *testing.T) {
	handler := func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		out := make([]Response, b.Len())
		for i := range b.Items {
			r := &b.Items[i]
			body, err := r.ReadAll(nil, 1<<16)
			if err != nil {
				out[i] = Response{Status: 400, Body: []byte(err.Error())}
				continue
			}
			got := fmt.Appendf(nil, "%d|", len(body))
			for _, h := range r.Trailers() {
				got = append(append(append(append(got, ' '), h.Name...), '='), h.Value...)
			}
			out[i] = Response{Status: 200, Body: got}
		}
		return sluice.Batch[Response]{Items: out}
	}
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"whole", Config{BodyDelivery: BodyWhole}},
		{"streamed", streamCfg()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := serveTest(t, tc.cfg, handler)
			c := dial(t, addr)
			if _, err := fmt.Fprint(c, "POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Sum: 1\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			if status, got := readResponse(t, bufio.NewReader(c)); !strings.Contains(status, "200") || got != "3| X-Sum=1" {
				t.Fatalf("%s %q, want 200 \"3| X-Sum=1\"", status, got)
			}
		})
	}
}

// An HTTP/1.1 trailer section passes the framing rules HTTP/2 and HTTP/3 hold
// a trailer to: a connection-specific field, or a TE but "trailers", is
// refused, whatever its case, where it was handed to the handler — a hop that
// would split a request on a Transfer-Encoding header would split it on the
// trailer. Both paths: the body whole in the read that brought the head
// (parseRequest), and the body streamed (bodyStream). An ordinary trailer is
// the control.
func TestAnHTTP1TrailerPassesTheTrailerCheck(t *testing.T) {
	for _, tc := range []struct {
		trailer string
		refused bool
	}{
		{"X-Sum: 1", false},
		{"Transfer-Encoding: chunked", true},
		{"connection: close", true},
		{"TE: gzip", true},
		{"TE: trailers", false},
	} {
		t.Run("whole "+tc.trailer, func(t *testing.T) {
			raw := []byte("POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + tc.trailer + "\r\n\r\n")
			_, _, _, err := parseRequest(raw, Config{BodyDelivery: BodyWhole}.mustResolve(), nil, nil)
			if (err != nil) != tc.refused {
				t.Errorf("parseRequest = %v, want refused %v", err, tc.refused)
			}
		})
		t.Run("streamed "+tc.trailer, func(t *testing.T) {
			first := make(chan struct{})
			addr, _ := serveTest(t, streamCfg(), trailersAfterStream(first))
			c := dial(t, addr)
			chunk := pattern(3000)
			if _, err := fmt.Fprintf(c, "POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s", len(chunk), chunk); err != nil {
				t.Fatal(err)
			}
			select {
			case <-first:
			case <-time.After(5 * time.Second):
				t.Fatal("the handler got no piece of the body")
			}
			if _, err := fmt.Fprint(c, "\r\n0\r\n"+tc.trailer+"\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			status, got := readResponse(t, bufio.NewReader(c))
			if refused := !strings.Contains(status, "200"); refused != tc.refused {
				t.Errorf("streamed body with the trailer %q: %s %q, want refused %v", tc.trailer, status, got, tc.refused)
			}
		})
	}
}
