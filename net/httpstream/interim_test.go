package httpstream

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/net/quic"
)

const earlyLink = "</app.css>; rel=preload; as=style"

// hinting answers /hint with a 103 carrying a Link, then a 200, and records
// what Interim returned for every request it saw, by target.
type hinting struct {
	mu   sync.Mutex
	errs map[string]error
	kept []Request // requests kept past their batch
}

func (h *hinting) handle(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
	out := make([]Response, b.Len())
	for i := range b.Items {
		r := &b.Items[i]
		err := r.Interim(103, []Header{{Name: []byte("Link"), Value: []byte(earlyLink)}})
		h.mu.Lock()
		if h.errs == nil {
			h.errs = map[string]error{}
		}
		h.errs[string(r.Target)] = err
		h.kept = append(h.kept, *r)
		h.mu.Unlock()
		out[i] = Response{Status: 200, Body: []byte("ok")}
	}
	return sluice.Batch[Response]{Items: out}
}

// get asks for /hint through a net/http client and reports the interim
// responses it saw before the final one.
func getHinted(t *testing.T, client *http.Client, url string) (interim []int, link string) {
	t.Helper()
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
		interim = append(interim, code)
		link = h.Get("Link")
		return nil
	}}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), "GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if body, _ := io.ReadAll(res.Body); res.StatusCode != 200 || string(body) != "ok" {
		t.Fatalf("final response %d %q", res.StatusCode, body)
	}
	return interim, link
}

// A 103 with its Link reaches a net/http client ahead of the 200, over
// HTTP/1.1 and over HTTP/2.
func TestInterimReachesTheClient(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		t.Run(proto, func(t *testing.T) {
			h := &hinting{}
			base := interopServer(t, Config{}, h.handle)
			var protocols http.Protocols
			if proto == "HTTP/2" {
				protocols.SetUnencryptedHTTP2(true)
			} else {
				protocols.SetHTTP1(true)
			}
			client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Protocols: &protocols}}
			defer client.CloseIdleConnections()
			interim, link := getHinted(t, client, base+"/hint")
			if len(interim) != 1 || interim[0] != 103 || link != earlyLink {
				t.Errorf("interim responses %v, Link %q: want one 103 with %q", interim, link, earlyLink)
			}
			if err := h.errs["/hint"]; err != nil {
				t.Errorf("Interim = %v", err)
			}
		})
	}
}

// Over HTTP/3, the 103 is a HEADERS frame of its own ahead of the final
// one, on the request's stream.
func TestInterimOverHTTP3(t *testing.T) {
	h := &hinting{}
	conn, _, _ := startH3(t, quic.DefaultConfig(), h.handle)
	var statuses []string
	var link string
	for _, f := range h3Ask(t, conn, h3Request("GET", "/hint")) {
		if f.Type != h3Headers {
			continue
		}
		fields, err := newQPACKDecoder(nil, 0).Decode(nil, f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		for _, fl := range fields {
			switch string(fl.Name) {
			case ":status":
				statuses = append(statuses, string(fl.Value))
			case "link":
				link = string(fl.Value)
			}
		}
	}
	if strings.Join(statuses, " ") != "103 200" || link != earlyLink {
		t.Errorf("heads %v, Link %q: want 103 then 200, the Link on the 103", statuses, link)
	}
}

// What Interim refuses: on HTTP/1.1 the second request of a pipelined
// batch, whose response waits behind the first; any request once its batch
// has returned; a status outside 102..199; a connection field; a request
// built by hand.
func TestInterimRefusals(t *testing.T) {
	h := &hinting{}
	base := interopServer(t, Config{}, h.handle)
	c, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "GET /first HTTP/1.1\r\nHost: x\r\n\r\nGET /second HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	for final := 0; final < 2; {
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		if res.StatusCode >= 200 {
			final++
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	t.Logf("requests seen %d, Interim answered %v", len(h.kept), h.errs)
	if len(h.kept) == 2 && h.kept[1].interim != nil && h.kept[0].interim == h.kept[1].interim {
		t.Fatal("the two pipelined requests share a sink: the second could send")
	}
	if err := h.errs["/second"]; len(h.kept) == 2 && h.errs["/first"] == nil && !errors.Is(err, ErrNoInterim) {
		t.Errorf("the second request of a pipelined batch: Interim = %v, want ErrNoInterim", err)
	}
	if err := h.kept[0].Interim(103, nil); !errors.Is(err, ErrNoInterim) {
		t.Errorf("after its batch returned: Interim = %v, want ErrNoInterim", err)
	}
	if err := (Request{}).Interim(103, nil); !errors.Is(err, ErrNoInterim) {
		t.Errorf("a request built by hand: Interim = %v, want ErrNoInterim", err)
	}
	for _, status := range []int{100, 101, 200} {
		if err := (Request{}).Interim(status, nil); !errors.Is(err, ErrMalformed) {
			t.Errorf("Interim(%d) = %v, want ErrMalformed", status, err)
		}
	}
	if _, err := interimFields([]Header{{Name: []byte("Connection"), Value: []byte("close")}}); !errors.Is(err, ErrMalformed) {
		t.Errorf("a connection field in an interim response: %v, want ErrMalformed", err)
	}
}

// An interim response the client's credit holds past WriteTimeout returns
// the write's own error: a slow client broke no rule of HTTP/3, which is
// what [ErrH3Protocol] would say.
func TestAnInterimThatCannotLeaveReturnsTheWriteError(t *testing.T) {
	clientParams := quic.DefaultConfig()
	clientParams.InitialMaxStreamDataBidiLocal = 8 // under the 103's frame
	sent := make(chan error, 1)
	conn, _, _ := startH3With(t, Config{WriteTimeout: 200 * time.Millisecond}, quic.DefaultConfig(), clientParams,
		func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			sent <- b.Items[0].Interim(103, []Header{{Name: []byte("Link"), Value: []byte(earlyLink)}})
			return sluice.Batch[Response]{Items: make([]Response, b.Len())}
		})
	askH3(t, conn, h3Request("GET", "/hint"))
	select {
	case err := <-sent:
		if !errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, ErrH3Protocol) {
			t.Errorf("Interim = %v, want the write's os.ErrDeadlineExceeded and not ErrH3Protocol", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Interim did not return")
	}
}

// An interim response larger than what the client accepts is the handler's,
// refused with [ErrMalformed] as its other fields are; the protocols'
// sentinels are for a client that broke the rules.
func TestAnInterimOverThePeersLimitIsTheHandlersError(t *testing.T) {
	long := []Header{{Name: []byte("link"), Value: []byte(strings.Repeat("a", 1<<15))}}
	w := newBenchH2Server(Config{}).w
	w.windows[1] = initialWindow
	for name, send := range map[string]func() error{
		"HTTP/2": func() error { return w.interim(1, 103, long) },
		"HTTP/3": func() error { return h3Interim{fieldSection: 1 << 10}.sendInterim(0, 103, long) },
	} {
		if err := send(); !errors.Is(err, ErrMalformed) || errors.Is(err, ErrH2Protocol) || errors.Is(err, ErrH3Protocol) {
			t.Errorf("%s: %v, want ErrMalformed and no protocol error", name, err)
		}
	}
}

// SETTINGS_MAX_HEADER_LIST_SIZE counts each field as its name, its value and
// 32 bytes (RFC 9113 §6.5.2), :status among them: an interim head at the
// client's limit leaves, one byte over is refused.
func TestAnH2InterimIsHeldToThePeersHeaderList(t *testing.T) {
	fields := []Header{{Name: []byte("link"), Value: []byte(earlyLink)}}
	size := uint32(len(":status") + len("103") + 32 + len("link") + len(earlyLink) + 32)
	s := newBenchH2Server(Config{})
	s.w.windows[1] = initialWindow
	s.peerMaxHeaderList.Store(size)
	if err := s.sendInterim(1, 103, fields); err != nil {
		t.Errorf("at the peer's limit of %d: %v", size, err)
	}
	queued := len(s.w.ctrl)
	s.peerMaxHeaderList.Store(size - 1)
	if err := s.sendInterim(1, 103, fields); !errors.Is(err, ErrMalformed) {
		t.Errorf("one byte over the peer's limit: %v, want ErrMalformed", err)
	}
	if len(s.w.ctrl) != queued {
		t.Errorf("a refused interim head queued %d bytes", len(s.w.ctrl)-queued)
	}
}

// A refused interim head does not take the table size update with it: the
// next header block still opens with it (RFC 7541 §4.2).
func TestARefusedInterimKeepsTheTableUpdateOwed(t *testing.T) {
	w := newBenchH2Server(Config{}).w
	w.windows[1] = initialWindow
	w.tableUpdate = true
	long := []Header{{Name: []byte("link"), Value: []byte(strings.Repeat("a", 1<<15))}}
	if err := w.interim(1, 103, long); !errors.Is(err, ErrMalformed) {
		t.Fatalf("an interim head past a frame: %v, want ErrMalformed", err)
	}
	if !w.tableUpdate {
		t.Error("the refused head took the owed table size update with it")
	}
	if err := w.interim(1, 103, nil); err != nil {
		t.Fatal(err)
	}
	if w.tableUpdate || len(w.ctrl) <= frameHeaderSize || w.ctrl[frameHeaderSize]&0xe0 != 0x20 {
		t.Errorf("the next head does not open with the table size update: % x", w.ctrl)
	}
}
