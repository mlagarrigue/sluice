package httpstream

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/mlagarrigue/sluice"
)

// A 204 and a 304 end at their head, so no trailer section follows one: a
// Trailer field beside Trailers, which announces it, is left out on every
// protocol. A HEAD keeps it, since it states what the GET would (RFC 9110
// §9.3.2).
func TestATrailerIsNotAnnouncedOnAStatusWithoutABody(t *testing.T) {
	for _, tc := range []struct {
		status    int
		method    string
		announced bool
	}{{204, "GET", false}, {304, "GET", false}, {200, "GET", true}, {200, "HEAD", true}} {
		res := Response{
			Status:   tc.status,
			Headers:  []Header{{Name: []byte("trailer"), Value: []byte("x-a")}, {Name: []byte("x-b"), Value: []byte("1")}},
			Trailers: func() []Header { return []Header{{Name: []byte("x-a"), Value: []byte("1")}} },
		}
		method := []byte(tc.method)

		h1, err := appendStatusAndHeaders(nil, res, false, testDate)
		if err != nil {
			t.Fatalf("h1 %d %s: %v", tc.status, tc.method, err)
		}
		h2, err := newBenchH2Server(Config{}).appendHead(nil, 1, method, res, defaultMaxFrameSize)
		if err != nil {
			t.Fatalf("h2 %d %s: %v", tc.status, tc.method, err)
		}
		h2Fields, err := newHPACKDecoder(0, 0).Decode(nil, h2[frameHeaderSize:])
		if err != nil {
			t.Fatal(err)
		}
		h3, err := appendH3Response(nil, res, method, h3NoFieldSectionLimit, &h3Scratch{}, testDate)
		if err != nil {
			t.Fatalf("h3 %d %s: %v", tc.status, tc.method, err)
		}
		frames, _, _, err := parseH3Frames(nil, h3, 1<<20)
		if err != nil || len(frames) == 0 {
			t.Fatalf("h3 %d %s: %d frames, %v", tc.status, tc.method, len(frames), err)
		}
		h3Fields, err := testAssembler(Config{}).qpack.Decode(nil, frames[0].Payload)
		if err != nil {
			t.Fatal(err)
		}
		for proto, got := range map[string][2]bool{
			"h1": {bytes.Contains(h1, []byte("trailer: x-a")), bytes.Contains(h1, []byte("x-b: 1"))},
			"h2": {fieldIn(h2Fields, "trailer"), fieldIn(h2Fields, "x-b")},
			"h3": {fieldIn(h3Fields, "trailer"), fieldIn(h3Fields, "x-b")},
		} {
			if got[0] != tc.announced {
				t.Errorf("%s: a %d to a %s announces a trailer: %v, want %v", proto, tc.status, tc.method, got[0], tc.announced)
			}
			if !got[1] {
				t.Errorf("%s: a %d to a %s lost the field behind the Trailer", proto, tc.status, tc.method)
			}
		}
	}
}

func fieldIn(fields []Header, name string) bool {
	for _, f := range fields {
		if string(f.Name) == name {
			return true
		}
	}
	return false
}

// An HTTP/1.0 client never said it reads chunked, so no trailer section
// follows any response to it, buffered or streamed: the Trailer field beside
// Trailers announces what will not come and is left out, for a HEAD too,
// since the GET it stands for carries none either.
func TestATrailerIsNotAnnouncedToAnHTTP10Client(t *testing.T) {
	headers := []Header{{Name: []byte("trailer"), Value: []byte("x-a")}, {Name: []byte("x-b"), Value: []byte("1")}}
	trailers := func() []Header { return []Header{{Name: []byte("x-a"), Value: []byte("1")}} }
	for _, method := range []string{"GET", "HEAD"} {
		res := Response{Status: 200, Headers: headers, Trailers: trailers, Body: []byte("ok")}
		out, err := appendResponse(nil, []byte(method), false, true, nil, res, testDate)
		if err != nil {
			t.Fatalf("buffered %s: %v", method, err)
		}
		if bytes.Contains(out, []byte("trailer: x-a")) {
			t.Errorf("buffered %s to HTTP/1.0 announces a trailer:\n%s", method, out)
		}
		if !bytes.Contains(out, []byte("x-b: 1")) {
			t.Errorf("buffered %s to HTTP/1.0 lost the field behind the Trailer:\n%s", method, out)
		}
	}

	addr, _ := serveTest(t, Config{}, func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		return sluice.Batch[Response]{Items: []Response{{
			Status:   200,
			Headers:  headers,
			Trailers: trailers,
			Stream: func(yield func(sluice.Batch[[]byte]) bool) {
				yield(sluice.Batch[[]byte]{Items: [][]byte{[]byte("ok")}})
			},
		}}}
	})
	c := dial(t, addr)
	fmt.Fprint(c, "GET / HTTP/1.0\r\n\r\n")
	br := bufio.NewReader(c)
	readStatusLine(t, br)
	got := readHeaders(t, br)
	if v, ok := got["trailer"]; ok {
		t.Errorf("streamed GET to HTTP/1.0 announces a trailer: %q", v)
	}
	if got["x-b"] != "1" {
		t.Errorf("streamed GET to HTTP/1.0 lost the field behind the Trailer: %v", got)
	}
}
