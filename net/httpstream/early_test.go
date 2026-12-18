package httpstream

import (
	"bufio"
	"context"
	"fmt"
	"testing"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/net/quic"
)

// A request an intermediary received in early data carries Early-Data
// (RFC 8470 §5.1). Unless Config.EarlyData allows it, it is answered 425 in
// its place and never reaches the handler, which answers the rest of the
// batch in order; allowed, it is handled like the others. Any value of the
// field counts, an empty one too, as §5.1 has an invalid one read as "1",
// and so does a field sent twice, which §5.1 reads as a single "1" too.
func TestApplyAnswersEarlyDataWith425UnlessAllowed(t *testing.T) {
	batch := func() sluice.Batch[Request] {
		return sluice.Batch[Request]{Items: []Request{
			{Method: []byte("GET"), Target: []byte("/a")},
			{Method: []byte("POST"), Target: []byte("/b"), Headers: []Header{{Name: []byte("Early-Data"), Value: []byte("1")}}},
			{Method: []byte("GET"), Target: []byte("/c"), Headers: []Header{{Name: []byte("early-data"), Value: []byte("yes")}}},
			{Method: []byte("GET"), Target: []byte("/d"), Headers: []Header{{Name: []byte("early-data"), Value: []byte{}}}},
			{Method: []byte("POST"), Target: []byte("/e"), Headers: []Header{{Name: []byte("early-data"), Value: []byte{}}, {Name: []byte("Early-Data"), Value: []byte("1")}}},
		}}
	}
	var seen []string
	handle := func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		out := make([]Response, b.Len())
		for i, r := range b.Items {
			seen = append(seen, string(r.Target))
			out[i] = Response{Status: 200, Body: r.Target}
		}
		return sluice.Batch[Response]{Items: out}
	}
	getOnly := func(r *Request) bool { return string(r.Method) == "GET" }

	for _, tc := range []struct {
		name   string
		early  func(*Request) bool
		status []int
		seen   []string
	}{
		{"nothing allowed", nil, []int{200, 425, 425, 425, 425}, []string{"/a"}},
		{"GET allowed", getOnly, []int{200, 425, 200, 200, 425}, []string{"/a", "/c", "/d"}},
		{"everything allowed", func(*Request) bool { return true }, []int{200, 200, 200, 200, 200}, []string{"/a", "/b", "/c", "/d", "/e"}},
	} {
		seen = nil
		res, err := apply(context.Background(), handle, batch(), tc.early)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		for i, want := range tc.status {
			if res[i].Status != want {
				t.Errorf("%s: response %d is %d, want %d", tc.name, i, res[i].Status, want)
			}
		}
		if fmt.Sprint(seen) != fmt.Sprint(tc.seen) {
			t.Errorf("%s: the handler saw %v, want %v", tc.name, seen, tc.seen)
		}
		if tc.status[1] == 200 && string(res[1].Body) != "/b" {
			t.Errorf("%s: an answer left its position: %q", tc.name, res[1].Body)
		}
	}
}

// End to end on HTTP/1.1, pipelined: the 425 leaves in its place between the
// two answers the handler gave.
func TestServeAnswersEarlyDataWith425(t *testing.T) {
	addr, _ := serveTest(t, Config{}, echoTarget)
	c := dial(t, addr)

	fmt.Fprint(c, "GET /one HTTP/1.1\r\nHost: h\r\n\r\n"+
		"POST /two HTTP/1.1\r\nHost: h\r\nEarly-Data: 1\r\nContent-Length: 0\r\n\r\n"+
		"GET /three HTTP/1.1\r\nHost: h\r\n\r\n")
	r := bufio.NewReader(c)
	for _, want := range []struct{ status, body string }{
		{"HTTP/1.1 200 OK", "/one"},
		{"HTTP/1.1 425 Too Early", "425 Too Early\n"},
		{"HTTP/1.1 200 OK", "/three"},
	} {
		status, body := readResponse(t, r)
		if status != want.status || body != want.body {
			t.Errorf("got %q %q, want %q %q", status, body, want.status, want.body)
		}
	}
}

// End to end on HTTP/2 and HTTP/3: each hands Config.EarlyData to apply by a
// path of its own. The request without the field is the control.
func TestH2AnswersEarlyDataWith425(t *testing.T) {
	addr, _ := serveTest(t, Config{}, echoTarget)
	c := dialH2(t, addr)
	c.request(1, "GET", "/plain")
	c.request(3, "GET", "/early", [2]string{"early-data", "1"})
	c.flush()
	c.pump(func() bool { return c.ended[1] && c.ended[3] || c.sawGoAway })
	if got := h2Status(c.heads[1]); got != 200 {
		t.Fatalf("without Early-Data: %d, want 200", got)
	}
	if got := h2Status(c.heads[3]); got != 425 {
		t.Errorf("with Early-Data: %d, want 425", got)
	}
}

func TestH3AnswersEarlyDataWith425(t *testing.T) {
	conn, _, _ := startH3(t, quic.DefaultConfig(), echoTarget)
	f, _ := readH3FieldsAndBody(t, askH3(t, conn, h3Request("GET", "/plain")))
	if f[":status"] != "200" {
		t.Fatalf("without Early-Data: %q, want 200", f[":status"])
	}
	f, _ = readH3FieldsAndBody(t, askH3(t, conn, h3Request("GET", "/early", [2]string{"early-data", "1"})))
	if f[":status"] != "425" {
		t.Errorf("with Early-Data: %q, want 425", f[":status"])
	}
}

// The Config.EarlyData predicate is the operator's code, like the handler:
// its panic becomes an error of apply — a 500 on the connection — and a
// refusal in allowedEarly, where HTTP/3 asks it on the QUIC read callback.
// It ran outside call, the one place a panic was recovered, and ended the
// process on the connection's goroutine. The control is a panicking handler
// under a predicate that holds.
func TestAPanickingEarlyDataPredicateIsRecovered(t *testing.T) {
	batch := func() sluice.Batch[Request] {
		return sluice.Batch[Request]{Items: []Request{{Headers: []Header{{Name: []byte("early-data"), Value: []byte("1")}}}}}
	}
	panicking := func(context.Context, sluice.Batch[Request]) sluice.Batch[Response] { panic("handler") }
	if _, err := apply(t.Context(), panicking, batch(), func(*Request) bool { return true }); err == nil {
		t.Fatal("control: a panicking handler returned no error")
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("the predicate's panic escaped (%v): on a connection it ends the process", r)
		}
	}()
	if _, err := apply(t.Context(), nopHandler, batch(), func(*Request) bool { panic("predicate") }); err == nil {
		t.Error("apply: a panicking predicate returned no error")
	}
	if allowedEarly(batch().Items, func(*Request) bool { panic("predicate") }) {
		t.Error("allowedEarly: a panicking predicate allowed the batch")
	}
}
