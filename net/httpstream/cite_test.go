package httpstream

import (
	"bytes"
	"strings"
	"testing"
)

// An error that quotes a value the peer sent goes through cite, cut to
// citeBytes and quoted, so that the peer chooses neither the size nor the
// bytes of the text the error carries to the log.
//
// Every refusal whose value the peer may make long, or fill with line feeds,
// is read here. The others quote a value already matched against a short
// list — a connection-specific field, http or https, a version of eight
// bytes — which leaves the peer nothing to choose.
func TestRefusalsCiteThePeersValues(t *testing.T) {
	const bound = 2*4*citeBytes + 256 // two quoted cuts and the sentence around them
	var (
		feeds   = bytes.Repeat([]byte("a\n"), 20000) // no token and no authority
		letters = bytes.Repeat([]byte("a"), 5000)    // a token and an authority
		digits  = bytes.Repeat([]byte("9"), 5000)
	)
	field := func(name string, value []byte) Header { return Header{Name: []byte(name), Value: value} }
	build := func(fields ...Header) error {
		_, _, err := buildRequest(fields, ErrH2Protocol)
		return err
	}
	// request is build behind the pseudo-headers of a GET.
	request := func(extra ...Header) error {
		return build(append([]Header{
			field(":method", []byte("GET")), field(":scheme", []byte("https")), field(":path", []byte("/")),
		}, extra...)...)
	}
	trailer := func(h Header) error { return checkRequestTrailer(h, ErrH2Protocol) }
	parse := func(lines ...string) error {
		_, _, _, err := parseRequest(req(lines...), Config{}.mustResolve(), nil, nil)
		return err
	}
	chunkSize := func(line []byte) error {
		_, err := parseChunkSize(line, 1<<20)
		return err
	}
	long := string(letters)

	for _, tt := range []struct {
		name string
		err  error
	}{
		{"an unknown pseudo-header", request(Header{Name: append([]byte(":"), feeds...)})},
		{"a pseudo-header after a regular field", request(field("x", []byte("v")), Header{Name: append([]byte(":"), feeds...)})},
		{"a name that is not lowercase", request(Header{Name: append([]byte("X"), feeds...)})},
		{"a name that is not a token", request(Header{Name: feeds})},
		{"a value with a control character", request(Header{Name: letters, Value: []byte{0}})},
		{"a host that is not an authority", request(field("host", []byte(long+"/")))},
		{"a content-length that is not a length", request(field("content-length", letters))},
		{"a content-length past the machine word", request(field("content-length", digits))},
		{"an :authority that is not one", request(field(":authority", feeds))},
		{"a host that is not the :authority", request(field(":authority", letters), field("host", digits))},
		{"a tunnel", build(field(":method", []byte("CONNECT")), field(":authority", feeds))},
		{"the asterisk form on another method", checkTarget(append([]byte("M"), feeds...), []byte("*"), ErrH2Protocol)},

		{"a pseudo-header in a trailer section", trailer(Header{Name: append([]byte(":"), feeds...)})},
		{"a trailer name that is not a token", trailer(Header{Name: feeds})},
		{"a trailer value with a control character", trailer(Header{Name: letters, Value: []byte{0}})},

		{"HTTP/1.1, a scheme", parse("GET "+long+"://h/ HTTP/1.1", "Host: h")},
		{"HTTP/1.1, a tunnel", parse("CONNECT "+long+" HTTP/1.1", "Host: h")},
		{"HTTP/1.1, a version", parse("GET / "+long, "Host: h")},
		{"HTTP/1.1, a field name", parse("GET / HTTP/1.1", "Host: h", long+"\n: v")},
		{"HTTP/1.1, a Host", parse("GET / HTTP/1.1", "Host: "+long+"/")},
		{"HTTP/1.1, a transfer coding", parse("POST / HTTP/1.1", "Host: h", "Transfer-Encoding: "+long+", chunked")},
		{"HTTP/1.1, a Content-Length", parse("POST / HTTP/1.1", "Host: h", "Content-Length: "+long)},
		{"a chunk size", chunkSize([]byte("z" + string(feeds)))},
		{"a chunk extension", chunkSize([]byte("5;" + string(feeds)))},
	} {
		if tt.err == nil {
			t.Errorf("%s: accepted", tt.name)
			continue
		}
		msg := tt.err.Error()
		if len(msg) > bound || strings.Contains(msg, "\n") {
			t.Errorf("%s: an error of %d bytes, raw line feed %v; want at most %d, quoted", tt.name, len(msg), strings.Contains(msg, "\n"), bound)
		} else if !strings.Contains(msg, " bytes)") {
			t.Errorf("%s: %q cites no cut value: another refusal answered", tt.name, msg)
		}
	}
}
