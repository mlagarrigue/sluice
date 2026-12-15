package httpstream

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
)

// RFC 9112 §3.2.2: a server uses the host information of an absolute-form
// request-target. An HTTP/1.0 request has no Host to substitute it into, so
// the authority becomes the Host: it is judged like one (RFC 9110 §4.2.1 and
// §4.2.4: an empty host or a userinfo is rejected) and the handler reads it.
func TestAbsoluteFormTargetOnHTTP10WithoutHostGivesTheHandlerItsAuthority(t *testing.T) {
	hosts := make(chan string, 8)
	addr, _ := serveTest(t, Config{}, func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		out := make([]Response, b.Len())
		for i := range b.Items {
			h := b.Items[i].Get("host")
			if h == nil {
				hosts <- "<none>"
			} else {
				hosts <- string(h)
			}
			out[i] = Response{Status: 200}
		}
		return sluice.Batch[Response]{Items: out}
	})
	ask := func(req string) string {
		t.Helper()
		c := dial(t, addr)
		fmt.Fprint(c, req)
		_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
		b, _ := io.ReadAll(c)
		_ = c.Close()
		line, _, _ := strings.Cut(string(b), "\r\n")
		return line
	}
	seen := func() string {
		select {
		case h := <-hosts:
			return h
		default:
			return "<handler not called>"
		}
	}

	// The control: HTTP/1.1 delivers the target's authority over the Host.
	if got := ask("GET http://a.example/x HTTP/1.1\r\nHost: other\r\nConnection: close\r\n\r\n"); !strings.Contains(got, " 200") {
		t.Fatalf("control: HTTP/1.1 absolute-form answered %q", got)
	}
	if h := seen(); h != "a.example" {
		t.Fatalf("control: HTTP/1.1 absolute-form delivered host %q, want a.example", h)
	}

	if got := ask("GET http://a.example/x HTTP/1.0\r\n\r\n"); !strings.Contains(got, " 200") {
		t.Errorf("a valid absolute-form target on HTTP/1.0 answered %q, want 200", got)
	} else if h := seen(); h != "a.example" {
		t.Errorf("HTTP/1.0 absolute-form: the handler read host %q, want the target's authority a.example", h)
	}
	for _, target := range []string{"http://u@h/x", "http://:80/x"} {
		if got := ask("GET " + target + " HTTP/1.0\r\n\r\n"); !strings.Contains(got, " 400") {
			t.Errorf("HTTP/1.0 %s answered %q (handler read host %q), want 400", target, got, seen())
		}
	}
}

// The host a handler reads is a view into the read buffer, shared with the
// target and the next request: appending to it must reallocate, whichever
// version substituted it.
func TestAbsoluteFormHostIsCappedForTheHandler(t *testing.T) {
	for name, raw := range map[string]string{
		"HTTP/1.1 substituted": "GET http://a.example/x HTTP/1.1\r\nHost: other\r\n\r\n",
		"HTTP/1.0 added":       "GET http://a.example/x HTTP/1.0\r\n\r\n",
	} {
		req, _, _, err := parseRequest([]byte(raw), Config{BodyDelivery: BodyWhole}.mustResolve(), nil, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		host := req.Get("host")
		if string(host) != "a.example" || cap(host) != len(host) {
			t.Errorf("%s: host %q has len %d cap %d, want a.example with cap == len", name, host, len(host), cap(host))
		}
	}
}

// Each request of a pipelined batch keeps its own Host: the substitution
// reads the fields of the request being parsed and no earlier one's.
func TestAbsoluteFormSubstitutionLeavesAnEarlierRequestOfTheBatchAlone(t *testing.T) {
	hosts := make(chan string, 8)
	addr, _ := serveTest(t, Config{}, func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		out := make([]Response, b.Len())
		for i := range b.Items {
			hosts <- string(b.Items[i].Get("host"))
			out[i] = Response{Status: 200}
		}
		return sluice.Batch[Response]{Items: out}
	})
	c := dial(t, addr)
	fmt.Fprint(c, "GET /1 HTTP/1.1\r\nHost: first\r\n\r\nGET http://second/2 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	_, _ = io.ReadAll(c)
	_ = c.Close()
	if a, b := <-hosts, <-hosts; a != "first" || b != "second" {
		t.Errorf("pipelined hosts were %q and %q, want first and second", a, b)
	}
}

// The Host an :authority becomes (HTTP/2 and HTTP/3) is capped as well: it
// views the same buffer as the fields after it.
func TestAuthorityBecomingHostIsCapped(t *testing.T) {
	buf := []byte("a.example:443/more-bytes-after-it")
	got, err := withAuthority(nil, buf[:len("a.example:443")], ErrMalformed)
	if err != nil || len(got) != 1 {
		t.Fatalf("withAuthority = %v, %v", got, err)
	}
	if h := got[0].Value; cap(h) != len(h) {
		t.Errorf("the Host from :authority has len %d cap %d, want cap == len", len(h), cap(h))
	}
}
