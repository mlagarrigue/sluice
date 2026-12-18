package httpstream

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
)

// Header is one field of a request or a response.
//
// Name and Value borrow the connection's read buffer on the way in, so they
// follow the batch contract: valid for the duration of the call that received
// the batch, copied if retained.
//
// Nothing else of the wire is carried — in particular not the never-indexed
// bit an HTTP/2 or HTTP/3 client may set on a field (RFC 7541 §6.2.3,
// RFC 9204 §4.5.4). The response encoders set that bit by name alone, on
// Set-Cookie, Authorization and Proxy-Authorization, and never index
// anything: a response is safe to send, but a program that relays a field
// it received under another name cannot preserve the bit, which RFC 9204
// §7.1.3 asks of an intermediary. This server is an origin, not a relay;
// the field that would carry the bit is the thing to add when a relay is
// built on it.
type Header struct {
	Name  []byte
	Value []byte
}

// Request is one parsed request. Every field borrows the read buffer — see
// [Header] — which is what makes parsing a request allocation-free.
type Request struct {
	// Method is the request's method as the client sent it, case included
	// ("GET"): a token (RFC 9110 §9.1), not checked against a list.
	Method []byte

	// Target is raw and origin-form: it begins with "/", the query is still
	// attached, and nothing has been percent-decoded — decoding before the
	// handler decides what a segment means is how two layers route one
	// request differently. The one other form is "*", on an OPTIONS request
	// only (RFC 9110 §7.1: the server as a whole, not a resource on it).
	//
	// What two layers could read differently is refused with a 400 on every
	// protocol: a control byte or a space, a "#" (origin-form carries no
	// fragment), a "%" not followed by two hex digits. Any other byte —
	// one outside RFC 3986's pchar such as "|", or raw UTF-8 — has one
	// reading and is passed on as it came; it is the handler's to refuse.
	// Dot segments ("." and "..") and a leading "//" are delivered as sent,
	// not normalised (docs/design/adr/0010).
	Target []byte

	// Headers is the request's field section, in the order the client sent
	// it.
	Headers []Header

	// trailers is a whole body's trailer section, read through
	// [Request.Trailers]; a streamed body keeps its own.
	trailers []Header

	// Body is the request's content, exactly the bytes the client sent once
	// the transfer coding is undone: a chunked body arrives joined, and
	// nothing else is decoded. A Content-Encoding (gzip, br) is the
	// handler's to read and to undo — the field stays in Headers and the
	// body stays compressed. The package neither decodes a coding nor
	// refuses one with a 415: it has no view on what a handler accepts, and
	// a second parser between the socket and the handler is what this
	// package exists not to be.
	//
	// Body is nil when the body arrives through [Request.Stream] instead.
	Body []byte

	// body is a streamed body's state, nil when the body is whole in Body:
	// one pointer, so that streaming costs the requests that do not stream
	// nothing but its copy.
	body *bodyStream

	// KeepAlive reports whether the connection may serve another request
	// after this one, per the version and the Connection header.
	KeepAlive bool

	// RemoteAddr is the address and port the request came from: the TCP
	// peer on HTTP/1.1 and HTTP/2, the UDP peer on HTTP/3 as it stood when
	// the batch was handed over (a QUIC connection may move). It is the
	// transport's peer, so behind a proxy it is the proxy; a forwarded
	// address is in the headers, and trusting it is the handler's decision.
	// The zero value means the listener's addresses are not IP addresses (a
	// Unix socket, a test pipe).
	RemoteAddr netip.AddrPort

	// TLS is the state of the TLS session that carried the request — version,
	// cipher suite, the protocol ALPN chose, the certificates a client
	// presented — or nil in clear text. It is shared by every request of the
	// connection and must not be modified. It is what mutual TLS authorises
	// on (PeerCertificates, VerifiedChains); that NegotiatedProtocol names
	// the HTTP version is a fact of the handshake, not something a handler
	// should branch on, since the request is the same whichever carried it.
	TLS *tls.ConnectionState

	// http10 marks a request parsed from an HTTP/1.0 request line. It is
	// unexported on purpose: the Handler contract promises a request never
	// says which protocol carried it, but the response writer has to know —
	// RFC 9112 §6.1 forbids Transfer-Encoding in a response unless the
	// request was HTTP/1.1, so a streamed answer to a 1.0 client is
	// close-delimited rather than chunked. KeepAlive cannot stand in for it:
	// a 1.0 request may ask for keep-alive.
	http10 bool

	// interim is what [Request.Interim] sends through, and sid the stream it
	// sends on: set by the connection for the length of the batch, nil for
	// a request that cannot have one.
	interim *interimBatch
	sid     uint64
}

// Get returns the value of the first header with this name, matched
// case-insensitively as HTTP requires, or nil.
//
// It scans rather than indexes: [Config.MaxHeaders] bounds the list at a few
// dozen, where a map would cost an allocation per request to save comparisons
// nobody measured.
func (r Request) Get(name string) []byte {
	for _, h := range r.Headers {
		if equalFold(h.Name, name) {
			return h.Value
		}
	}
	return nil
}

// fieldCount is how many fields a decoded block yields once its cookie
// crumbs are joined (RFC 9113 §8.2.3, RFC 9114 §4.2.1): a crumb after the
// first is part of one field, not a field. It is what [Config.MaxHeaders]
// bounds in a head; a trailer section, whose cookies are not joined, is
// counted field by field. In a head, a client that splits its cookie per
// pair — net/http's HTTP/2 transport does — stands where an HTTP/1.1 client
// sending the same cookie in one field stands, instead of 70 cookies being
// refused on HTTP/2 and HTTP/3 alone.
func fieldCount(fields []Header) int {
	crumbs := 0
	for _, h := range fields {
		if string(h.Name) == "cookie" {
			crumbs++
		}
	}
	if crumbs > 1 {
		return len(fields) - (crumbs - 1)
	}
	return len(fields)
}

// appendCrumb joins one more cookie crumb to the cookie's value with the
// delimiter RFC 9113 §8.2.3 and RFC 9114 §4.2.1 prescribe, "; ". The first
// crumb's bytes sit in the decoder's buffer next to the fields that follow,
// so the join takes a buffer of its own the first time (owned false) and
// grows that one afterwards.
func appendCrumb(cookie []byte, owned bool, crumb []byte) []byte {
	if !owned {
		cookie = append(make([]byte, 0, 2*(len(cookie)+2+len(crumb))), cookie...)
	}
	cookie = append(cookie, ';', ' ')
	return append(cookie, crumb...)
}

// hostFieldName is shared rather than built per request: the name is a
// constant, and it is the value that borrows the read buffer.
var hostFieldName = capped([]byte("host"))

// withAuthority delivers a request's authority under the one name a [Handler]
// can ask for whichever protocol carried it.
//
// The three transports name it differently — HTTP/1.1 sends a Host field,
// HTTP/2 and HTTP/3 a :authority pseudo-header — and a handler that has to
// know which one it is talking to has lost what taking a batch of requests
// was for. So an authority is delivered as "host", and [Request.Get] finds it
// the same way everywhere.
//
// A request carrying both must have them agree (RFC 9113 §8.3.1, RFC 9114
// §4.3.1): two hops reading a different authority out of one request is the
// routing half of the smuggling family, and the disagreement is refused here
// rather than resolved in favour of either. They agree when they differ in
// ASCII case only: the host and the "%" triplets are case-insensitive (RFC
// 3986 §3.2.2, §2.1), and a conformant intermediary that lowercases one of
// them must not get the request refused. A port on one side and none on the
// other stays a disagreement (docs/design/adr/0009). The value delivered is
// the :authority, as received, case and port included: RFC 9113 §8.3.1
// forbids reading the target from a Host beside it.
func withAuthority(regular []Header, authority []byte, protocolErr error) ([]Header, error) {
	if authority == nil {
		return regular, nil
	}
	for i, h := range regular {
		if !equalFold(h.Name, "host") {
			continue
		}
		if !bytes.EqualFold(h.Value, authority) {
			return nil, fmt.Errorf("%w: host %s and :authority %s name different hosts",
				protocolErr, cite(h.Value), cite(authority))
		}
		regular[i].Value = capped(authority)
		return regular, nil
	}
	return append(regular, Header{Name: hostFieldName, Value: capped(authority)}), nil
}

// connectionSpecific reports whether name — lowercase, as HTTP/2 and HTTP/3
// put it on the wire — is one of the fields RFC 9113 §8.2.2 and RFC 9114 §4.2
// forbid in any message of theirs: Connection, and the fields RFC 9110
// §7.6.1 gives connection-specific semantics. Their one exception, TE, is
// not in the list: it is allowed in a request alone, with the value
// "trailers" alone, which is each reader's check to make.
func connectionSpecific(name []byte) bool {
	switch string(name) {
	case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
		return true
	}
	return false
}

// checkHTTP1Trailer holds one HTTP/1.1 trailer field to the two rules of
// checkRequestTrailer that are about framing, its names compared without
// regard to case as HTTP/1.1 sends them: no connection-specific field and no
// TE but "trailers". The others are parseHeaderLine's already, and HTTP/1.1
// does not ask for lowercase. The same smuggling reason holds: a hop that
// would split a request on a Transfer-Encoding header would split it on the
// trailer, and HTTP/2 and HTTP/3 refused it where HTTP/1.1 handed it on.
func checkHTTP1Trailer(h Header) error {
	for _, name := range [...]string{"connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade"} {
		if equalFold(h.Name, name) {
			return fmt.Errorf("%w: the connection-specific field %s in a trailer section", ErrMalformed, cite(h.Name))
		}
	}
	if equalFold(h.Name, "te") && !equalFold(h.Value, "trailers") {
		return fmt.Errorf("%w: TE may only be \"trailers\"", ErrMalformed)
	}
	return nil
}

// checkRequestTrailer holds one received trailer field to the rules a
// request's header fields pass in buildRequest: no pseudo-header (RFC 9113
// §8.1, RFC 9114 §4.1), a lowercase token for a name and no control
// character in the value (RFC 9113 §8.2.1, RFC 9114 §4.2), no
// connection-specific field and no TE but "trailers" (RFC 9113 §8.2.2,
// RFC 9114 §4.2). A trailer reaches whatever reads the request last, so it
// is just as good a smuggling carrier as a header, and the same hop that
// would split a request on a Transfer-Encoding header would split it on the
// trailer. The error wraps protocolErr; the caller makes it the stream's,
// HTTP/2's PROTOCOL_ERROR or HTTP/3's H3_MESSAGE_ERROR.
func checkRequestTrailer(h Header, protocolErr error) error {
	if len(h.Name) == 0 {
		return fmt.Errorf("%w: an empty trailer name", protocolErr)
	}
	if h.Name[0] == ':' {
		return fmt.Errorf("%w: the pseudo-header %s in a trailer section", protocolErr, cite(h.Name))
	}
	if !isToken(h.Name) || !lowerASCII(h.Name) {
		return fmt.Errorf("%w: %s is not a trailer field name", protocolErr, cite(h.Name))
	}
	if !validFieldValue(h.Value) {
		return fmt.Errorf("%w: the trailer %s holds a control character", protocolErr, cite(h.Name))
	}
	if connectionSpecific(h.Name) {
		return fmt.Errorf("%w: the connection-specific field %s in a trailer section", protocolErr, cite(h.Name))
	}
	if string(h.Name) == "te" && !equalFold(h.Value, "trailers") {
		return fmt.Errorf("%w: TE may only be \"trailers\"", protocolErr)
	}
	return nil
}

// buildRequest turns the decoded field section of an HTTP/2 or HTTP/3 request
// into a [Request], applying the rules RFC 9113 §8.3 and RFC 9114 §4.3 state
// — one function for both, because the two sections are the same rules, and
// two copies of them can drift: a request one protocol refuses and the other
// delivers to the handler. The rules exist because a request that reaches an
// HTTP/1.1 hop unchecked is how a smuggled request is written.
//
// It reads in this order:
//
//  1. one pass over the fields: pseudo-headers first and each once, then
//     the regular fields held to the h1 octet rules, the connection-specific
//     fields refused, host and content-length once each, TE held to
//     "trailers", cookies joined;
//  2. CONNECT, refused as malformed or as a tunnel;
//  3. the pseudo-header values, held to the h1 request line's rules;
//  4. the authority, required for http and https and compared with host.
//
// Errors wrap protocolErr; the caller maps them to its own stream error. The
// regular fields are returned in fields' own storage, the pseudo-headers
// dropped; declared is the content-length the head stated, or -1. With an
// error, the Request carries the method alone, when it was read: the answer
// to a HEAD has no body, and fields, compacted as it is read, no longer
// holds it.
func buildRequest(fields []Header, protocolErr error) (_ Request, declared int, err error) {
	var method, path, scheme, authority []byte
	regular := fields[:0]
	declared = -1
	seenRegular, hostSeen := false, false
	cookie, cookieOwned := -1, false // the cookie field's index in regular, once seen; whether its value is a buffer of our own
	for _, h := range fields {
		// h.Name stays []byte throughout: binding string(h.Name) to a
		// variable allocates per field (verified with -gcflags=-m), while a
		// conversion feeding only a switch or comparison does not.
		if len(h.Name) == 0 {
			return Request{Method: method}, 0, fmt.Errorf("%w: an empty field name", protocolErr)
		}
		if h.Name[0] == ':' {
			if seenRegular {
				return Request{Method: method}, 0, fmt.Errorf("%w: pseudo-header %s after a regular field", protocolErr, cite(h.Name))
			}
			var dst *[]byte
			switch string(h.Name) {
			case ":method":
				dst = &method
			case ":path":
				dst = &path
			case ":scheme":
				dst = &scheme
			case ":authority":
				dst = &authority
			default:
				return Request{Method: method}, 0, fmt.Errorf("%w: unknown pseudo-header %s", protocolErr, cite(h.Name))
			}
			if *dst != nil {
				return Request{Method: method}, 0, fmt.Errorf("%w: %s appears twice", protocolErr, h.Name)
			}
			*dst = h.Value
			continue
		}
		seenRegular = true
		if !lowerASCII(h.Name) {
			return Request{Method: method}, 0, fmt.Errorf("%w: %s is not lowercase", protocolErr, cite(h.Name))
		}
		// The h1 parser's octet rules, applied to what HPACK or QPACK decoded
		// (RFC 9113 §8.2.1, RFC 9114 §4.1.2). Either can carry any byte, so
		// without these a name with an embedded colon or a value with CR LF
		// reaches the handler — and the first hop that re-serialises the
		// request toward HTTP/1.1 turns that value into a second request.
		if !isToken(h.Name) {
			return Request{Method: method}, 0, fmt.Errorf("%w: %s is not a header name", protocolErr, cite(h.Name))
		}
		if !validFieldValue(h.Value) {
			return Request{Method: method}, 0, fmt.Errorf("%w: the value of %s holds a control character", protocolErr, cite(h.Name))
		}
		if connectionSpecific(h.Name) {
			// Connection-specific fields have no meaning here and are how
			// one request becomes two HTTP/1.1 requests at the next hop.
			return Request{Method: method}, 0, fmt.Errorf("%w: the connection-specific field %s", protocolErr, cite(h.Name))
		}
		switch string(h.Name) {
		case "host":
			// The same rule as :authority below: a host that is not an
			// authority is malformed, not a request with an odd host. A
			// second one is malformed too, as two Host lines are a 400 on
			// HTTP/1.1 (RFC 9112 §3.2): withAuthority compares one host
			// with :authority, and a hop reading the other would route on
			// a host nothing checked (RFC 9113 §8.3.1, RFC 9114 §4.3.1).
			if hostSeen {
				return Request{Method: method}, 0, fmt.Errorf("%w: host appears twice", protocolErr)
			}
			hostSeen = true
			if !validAuthority(h.Value) {
				return Request{Method: method}, 0, fmt.Errorf("%w: host %s is not an authority", protocolErr, cite(h.Value))
			}
		case "te":
			// RFC 9113 §8.2.2: no value other than "trailers" — compared
			// without case, as RFC 9110 §10.1.4's ABNF string is.
			if !equalFold(h.Value, "trailers") {
				return Request{Method: method}, 0, fmt.Errorf("%w: TE may only be \"trailers\"", protocolErr)
			}
		case "content-length":
			// Remembered for the end of the stream, where the DATA sum is
			// known. A repeat is refused as the h1 parser refuses it: two
			// lengths on one request is the smuggling family's opening move.
			if declared >= 0 {
				return Request{Method: method}, 0, fmt.Errorf("%w: content-length appears twice", protocolErr)
			}
			n, over, ok := decimalLength(h.Value, math.MaxInt) // the caller's bound decides the rest
			switch {
			case !ok:
				return Request{Method: method}, 0, fmt.Errorf("%w: content-length %s is not a length", protocolErr, cite(h.Value))
			case over:
				return Request{Method: method}, 0, fmt.Errorf("%w: content-length %s", ErrTooLarge, cite(h.Value))
			}
			declared = n
		case "cookie":
			// RFC 9113 §8.2.3, RFC 9114 §4.2.1: a client may split its
			// cookie into crumbs, one field per pair, and they MUST be
			// joined by "; " before a generic server application sees them
			// — the handler here. Left apart, [Request.Get] would return
			// the first pair alone, and every session cookie behind it
			// would go missing on HTTP/2 and HTTP/3 only.
			if cookie >= 0 {
				regular[cookie].Value = appendCrumb(regular[cookie].Value, cookieOwned, h.Value)
				cookieOwned = true
				continue
			}
			cookie = len(regular)
		}
		regular = append(regular, h)
	}
	if cookieOwned {
		// The joined value grew in a buffer of its own, with room to spare:
		// capped, a handler's append reallocates like it does for any field.
		regular[cookie].Value = capped(regular[cookie].Value)
	}
	if string(method) == "CONNECT" {
		// RFC 9113 §8.5, RFC 9114 §4.4: a CONNECT carries :method and
		// :authority and omits :scheme and :path; one that does not is
		// malformed. Well formed, it is a request for a tunnel, which is
		// answered 501 like the router answers it (see errConnect). The
		// check comes before the rule below, which would reset it as a
		// request without :path, and it keeps a CONNECT with :path and
		// :scheme from reaching the handler.
		if scheme != nil || path != nil {
			return Request{Method: method}, 0, fmt.Errorf("%w: a CONNECT with :scheme or :path", protocolErr)
		}
		if authority == nil {
			return Request{Method: method}, 0, fmt.Errorf("%w: a CONNECT without :authority", protocolErr)
		}
		return Request{Method: method}, 0, fmt.Errorf("%w: a tunnel to %s", errConnect, cite(authority))
	}
	if method == nil || path == nil || scheme == nil {
		return Request{Method: method}, 0, fmt.Errorf("%w: a request without :method, :path and :scheme", protocolErr)
	}
	// Pseudo-header values compose the request line of any downstream
	// HTTP/1.1 hop, which is why RFC 9113 §10.3 and RFC 9114 §10.3 ask for
	// octet-level checks on them specifically: these are the same refusals
	// the h1 request line makes.
	if !isToken(method) {
		return Request{Method: method}, 0, fmt.Errorf("%w: :method is not a token", protocolErr)
	}
	if !isScheme(scheme) {
		return Request{Method: method}, 0, fmt.Errorf("%w: :scheme is not a URI scheme", protocolErr)
	}
	if err := checkTarget(method, path, protocolErr); err != nil {
		return Request{Method: method}, 0, err
	}
	if authority != nil && !validAuthority(authority) {
		return Request{Method: method}, 0, fmt.Errorf("%w: :authority %s is not an authority", protocolErr, cite(authority))
	}
	// RFC 9110 §4.2.1, RFC 9114 §4.3.1: a scheme with a mandatory authority
	// component needs :authority or host, as HTTP/1.1 needs Host (400).
	// Without this a handler routing on host would see it missing on two of
	// the three protocols only. Other schemes, which may have no authority at
	// all, are delivered as they came.
	if authority == nil && !hostSeen && (equalFold(scheme, "http") || equalFold(scheme, "https")) {
		return Request{Method: method}, 0, fmt.Errorf("%w: no :authority or host for scheme %s", protocolErr, cite(scheme))
	}
	regular, err = withAuthority(regular, authority, protocolErr)
	if err != nil {
		return Request{Method: method}, 0, err
	}
	return Request{Method: method, Target: path, Headers: regular, KeepAlive: true}, declared, nil
}

// checkTarget applies the request-target rule every protocol shares: the
// origin-form (RFC 9112 §3.2.1, RFC 9113 §8.3.1, RFC 9114 §4.3.1), or the
// asterisk-form on an OPTIONS request alone (RFC 9112 §3.2.4) — "*" names the
// server itself, which only OPTIONS may ask about, and any other method with
// it is a request for no resource. HTTP/1.1's absolute-form has been taken
// apart by absoluteForm before this, its authority bound for the Host; what
// is left is origin-form. The authority-form is CONNECT's alone, and a
// CONNECT is answered 501 before any target is looked at (errConnect): a
// server that routed a CONNECT on a path would tunnel to somewhere its
// authority said it would not.
//
// The octets are checked too: the target composes the request line of any
// downstream HTTP/1.1 hop (RFC 9113 §10.3, RFC 9114 §10.3), and HPACK or
// QPACK can carry any byte.
func checkTarget(method, target []byte, protocolErr error) error {
	if len(target) == 1 && target[0] == '*' {
		if string(method) != "OPTIONS" {
			return fmt.Errorf("%w: the asterisk-form target on a %s request", protocolErr, cite(method))
		}
		return nil
	}
	if len(target) == 0 || target[0] != '/' {
		return fmt.Errorf("%w: the target is neither origin-form nor absolute-form", protocolErr)
	}
	for i := 0; i < len(target); i++ {
		switch c := target[i]; {
		case c <= 0x20 || c == 0x7f:
			return fmt.Errorf("%w: the target holds a control character", protocolErr)
		case c == '#':
			// Origin-form has no fragment (RFC 9112 §3.2.1): a router that
			// cuts at "#" and one that does not would serve two paths.
			return fmt.Errorf("%w: the target holds a fragment", protocolErr)
		case c == '%':
			// RFC 3986 §2.1: a "%" begins two hex digits. A lone one is
			// decoded one way by one layer and left alone by the next.
			if i+2 >= len(target) || !isHex(target[i+1]) || !isHex(target[i+2]) {
				return fmt.Errorf("%w: a malformed percent-encoding in the target", protocolErr)
			}
			i += 2
		}
	}
	return nil
}

// absoluteForm takes an HTTP/1.1 absolute-form target apart (RFC 9112
// §3.2.2: a server MUST accept it, though most clients send it to a proxy
// only): "http://h:8080/x?q=1" yields the authority "h:8080" and the
// origin-form "/x?q=1", which is what [Request.Target] promises. A target
// that is already origin-form or asterisk-form is returned as it is, with no
// authority. The scheme is "http" or "https" without regard to case (RFC
// 9110 §4.2.3); any other scheme, or a target that is neither form, is
// refused — the authority-form among them, on a method other than CONNECT,
// which was answered before this. The authority, capped so that a handler
// appending to it cannot write over the target, is not judged here: it
// replaces the Host, and checkFraming holds it to the one rule a Host is held to, which refuses it
// empty (RFC 9110 §4.2.1) and with a userinfo (§4.2.4). On an HTTP/1.0
// request with no Host, parseRequest gives it the authority as its Host so
// that this rule reaches it.
//
// An empty path is "/" (RFC 9110 §4.2.1); "http://h" points at the "/" of
// its own "://", so no byte is written or allocated for it. "http://h?q=1"
// is the one shape with nothing contiguous to point at — the "/" has to be
// put in front of the query — and it allocates. Nothing in the buffer is
// rewritten: the parser is run again over the same bytes when a request
// arrives in pieces, and must read them the same way each time.
func absoluteForm(target []byte) (authority, path []byte, err error) {
	if len(target) == 0 || target[0] == '/' || target[0] == '*' {
		return nil, target, nil
	}
	sep := indexByte(target, ':')
	if sep < 0 || len(target) < sep+3 || target[sep+1] != '/' || target[sep+2] != '/' {
		return nil, nil, fmt.Errorf("%w: the target is neither origin-form nor absolute-form", ErrMalformed)
	}
	if scheme := target[:sep]; !equalFold(scheme, "http") && !equalFold(scheme, "https") {
		return nil, nil, fmt.Errorf("%w: the target's scheme %s is not http or https", ErrMalformed, cite(scheme))
	}
	rest := target[sep+3:]
	end := len(rest)
	for i, c := range rest {
		if c == '/' || c == '?' {
			end = i
			break
		}
	}
	authority, path = capped(rest[:end]), rest[end:]
	switch {
	case len(path) == 0:
		path = target[sep+2 : sep+3]
	case path[0] == '?':
		path = append(append(make([]byte, 0, 1+len(path)), '/'), path...)
	}
	return authority, path, nil
}

// authorityChar is RFC 3986 §3.2.2's reg-name alphabet: unreserved and
// sub-delims. The '%' of a percent-encoding is checked apart, with the two hex
// digits that must follow it. A userinfo's '@', a path's '/', a space and
// every control character are outside it, which is what makes the rule below
// a grammar check and not a list of things to refuse.
var authorityChar = func() (t [256]bool) {
	const allowed = "-._~!$&'()*+,;="
	for i := range 26 {
		t['a'+i], t['A'+i] = true, true
	}
	for i := range 10 {
		t['0'+i] = true
	}
	for i := range len(allowed) {
		t[allowed[i]] = true
	}
	return t
}()

// validAuthority says whether b is an authority a request may name: RFC 9110
// §7.2's uri-host [ ":" port ] — a registered name, an IPv4 address, or an IP
// literal in brackets, with a port of digits, possibly none. It is the one
// rule for HTTP/1.1's Host and HTTP/2's and HTTP/3's :authority, and it has
// the same shape on each because the three deliver the value under one name
// and a handler routes on it.
//
// The empty authority is refused: RFC 9114 §4.3.1 says so outright, RFC 9112
// §3.3 lets a server reject it, and a handler routing on a host that names
// nothing is a request that should have been refused. The userinfo RFC 3986
// allows is refused too (RFC 9113 §8.3.1 and RFC 9114 §4.3.1 forbid it, and
// RFC 9110's Host never had it): "u@h" delivered as a host is how a routing
// layer reads the host that follows the '@' while the one before it was
// looked at.
//
// The grammar is RFC 3986 §3.2.2's, whole: a reg-name's '%' starts two hex
// digits, and an IP literal is an IPv6 address or an IPvFuture. An IPv6
// address with a zone ("[fe80::1%25eth0]", the form RFC 6874 once added) is
// refused: RFC 9844 §3 withdrew that syntax from RFC 3986 altogether, and a
// zone means something only on the host that wrote it (RFC 4007), so one
// that arrives names a link this server cannot know.
func validAuthority(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	host := b
	if b[0] == '[' {
		end := indexByte(b, ']')
		if end < 0 || !validIPLiteral(b[1:end]) {
			return false
		}
		host = b[end+1:]
		if len(host) == 0 {
			return true
		}
		if host[0] != ':' {
			return false
		}
	}
	for i := 0; i < len(host); i++ {
		switch c := host[i]; {
		case c == ':' && i == 0 && b[0] != '[':
			// An empty reg-name before the port: RFC 9110 §4.2.1 has an
			// "http" URI with an empty host identifier rejected as
			// invalid, and ":80" names no host a handler could serve.
			return false
		case c == ':':
			for _, d := range host[i+1:] {
				if d < '0' || d > '9' {
					return false
				}
			}
			return true
		case c == '%':
			if i+2 >= len(host) || !isHex(host[i+1]) || !isHex(host[i+2]) {
				return false
			}
			i += 2
		case !authorityChar[c]:
			return false
		}
	}
	return true
}

// validIPLiteral says whether b, the inside of an authority's brackets, is
// RFC 3986 §3.2.2's IPv6address or IPvFuture: "v", hex digits, ".", then
// unreserved, sub-delims and ':'. The IPv6 address is parsed rather than
// matched character by character; a zone is refused (see validAuthority) and
// so is a bare IPv4 address, which needs no brackets.
func validIPLiteral(b []byte) bool {
	if len(b) > 0 && (b[0] == 'v' || b[0] == 'V') {
		dot := indexByte(b, '.')
		if dot < 2 || dot == len(b)-1 {
			return false
		}
		for _, c := range b[1:dot] {
			if !isHex(c) {
				return false
			}
		}
		for _, c := range b[dot+1:] {
			if !authorityChar[c] && c != ':' {
				return false
			}
		}
		return true
	}
	addr, err := netip.ParseAddr(string(b))
	return err == nil && addr.Is6() && addr.Zone() == ""
}

// isHex says whether c is one of RFC 3986's HEXDIG, in either case.
func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// tchar is RFC 9110's token character set, which both a method and a header
// name must be made of. Anything outside it is refused rather than
// normalised: normalising is how two hops come to disagree.
var tchar = func() (t [256]bool) {
	const special = "!#$%&'*+-.^_`|~"
	for i := range 26 {
		t['a'+i], t['A'+i] = true, true
	}
	for i := range 10 {
		t['0'+i] = true
	}
	for i := range len(special) {
		t[special[i]] = true
	}
	return t
}()

// isScheme reports whether b is a URI scheme as RFC 3986 §3.1 writes it:
// scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ). A token is wider
// ("a_b", "1x" pass it), and :scheme is a scheme, not a token (RFC 9113
// §8.3.1, RFC 9114 §4.3.1).
func isScheme(b []byte) bool {
	if len(b) == 0 || !isAlpha(b[0]) {
		return false
	}
	for _, c := range b[1:] {
		if !isAlpha(c) && (c < '0' || c > '9') && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func isAlpha(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

func isToken(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !tchar[c] {
			return false
		}
	}
	return true
}

// equalFold compares a header name against a constant, ASCII-case-insensitive.
// HTTP field names are ASCII by definition, so Unicode folding would be both
// wrong and slower.
func equalFold(got []byte, want string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		c, w := got[i], want[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if 'A' <= w && w <= 'Z' {
			w += 'a' - 'A'
		}
		if c != w {
			return false
		}
	}
	return true
}

// parseRequest reads one request out of the front of buf.
//
// It returns the number of bytes consumed, or errIncomplete when buf holds a
// prefix of a request and nothing is wrong with it yet. Every other error is
// terminal for the connection: the framing is in doubt, and there is no
// resynchronising a stream whose boundaries are unknown.
//
// A chunked body is decoded in place, so on success buf's consumed region may
// have been rewritten — see decodeChunked. Nothing past consumed is touched,
// which is what lets the next pipelined request parse from the same buffer.
//
// progress, when not nil, carries a chunked body's validated prefix from one
// call to the next, so a body that arrives over many reads is walked once
// rather than once per read, and for a Content-Length body the length the
// accepted head asked for, so the head is parsed once rather than once per
// read — see chunkProgress. The caller owns it and guarantees it belongs to
// the request at the front of buf.
func parseRequest(buf []byte, cfg Config, arena []Header, progress *chunkProgress) (req Request, consumed int, out []Header, err error) {
	out = arena
	start := len(arena)

	if err := resumeAcceptedBody(buf, cfg, progress); err != nil {
		return req, 0, out, err
	}

	// RFC 9112 §2.2: at least one empty line before the request-line is
	// ignored — the CRLF some clients send after a body. One, exactly: a
	// second is a request line with no method, as it always was.
	skipped := 0
	if len(buf) >= 2 && buf[0] == '\r' && buf[1] == '\n' {
		buf, skipped = buf[2:], 2
	}
	line, rest, ok := cutCRLF(buf, cfg.MaxRequestLineBytes)
	if !ok {
		if len(buf) > cfg.MaxRequestLineBytes+1 {
			return req, 0, out, fmt.Errorf("%w: over %d bytes", errRequestLineTooLong, cfg.MaxRequestLineBytes)
		}
		return req, 0, out, errIncomplete
	}
	consumed = skipped + len(buf) - len(rest)

	method, target, version, authority, err := splitRequestLine(line)
	if err != nil {
		return req, 0, out, err
	}
	req.Method, req.Target = capped(method), capped(target) // as a field is

	// HTTP/1.1 keeps the connection open unless told otherwise; HTTP/1.0
	// closes it unless told otherwise. Getting this backwards is a hang, not
	// a wrong answer, so the two versions are separated here rather than
	// folded into a default. A minor version above 1 is processed as 1.1
	// (RFC 9110 §6.2) and persists like it (RFC 9112 §9.3, "HTTP/1.1 (or
	// later)"); splitRequestLine has already refused every other major.
	http11 := version[7] != '0'
	req.KeepAlive = http11
	req.http10 = !http11

	out, n, err := parseHeaders(out, rest, cfg)
	if err != nil {
		return req, 0, out, err
	}
	// RFC 9112 §3.2.2: an origin server that receives an absolute-form
	// target MUST ignore the received Host and use the target's authority.
	// It is substituted here, before checkFraming judges the Host, so the
	// handler reads one host under one name whatever form the client chose,
	// and a missing Host on HTTP/1.1 is still the 400 §3.2 asks for. An
	// HTTP/1.0 request without a Host takes the authority as its Host: it is
	// the only host information the request has, and checkFraming judges it
	// like any other.
	if authority != nil {
		seen := false
		for i := start; i < len(out); i++ {
			if equalFold(out[i].Name, "host") {
				out[i].Value, seen = authority, true
			}
		}
		if !seen && !http11 {
			out = append(out, Header{Name: hostFieldName, Value: authority})
		}
	}
	// A view into the arena, taken after every append: appending may move the
	// backing array, so a sub-slice handed out mid-parse would dangle the way
	// a retained batch does. The caller re-slices once the batch is complete.
	req.Headers = out[start:]
	headersEnd := len(out)
	consumed += n
	rest = rest[n:]

	chunked, err := checkFraming(req, http11)
	if err != nil {
		return req, 0, out, err
	}
	if hasClose, hasKeepAlive := connectionOptions(req.Headers); hasClose {
		// "close" wins over "keep-alive" when both appear: honouring the
		// close is a MUST (RFC 9112 §9.6); honouring keep-alive never is.
		req.KeepAlive = false
	} else if hasKeepAlive {
		req.KeepAlive = true
	}

	if chunked {
		body, n, trailers, cerr := decodeChunked(rest, cfg, progress, consumed, out)
		if cfg.BodyDelivery == BodyStreamed && (errors.Is(cerr, errIncomplete) || errors.Is(cerr, ErrTooLarge)) {
			// Not whole in this read, or past what Body may hold: the body
			// streams, decoded as it arrives (bodyStream), and the head is
			// handed over now. The interim 100 a client may be waiting for is
			// sent when the handler first reads.
			if progress != nil {
				*progress = chunkProgress{}
			}
			return req, consumed, out, streamBody{chunked: true}
		}
		if cerr != nil {
			if errors.Is(cerr, errIncomplete) {
				expect := expectsContinue(req)
				if progress != nil {
					// The head is accepted: the next calls resume the body.
					progress.chunked, progress.expect = true, expect
				}
				if expect {
					return req, 0, out, errExpectContinue
				}
			}
			return req, 0, out, cerr
		}
		out = trailers
		// Capped at its length, as Headers below: the body is a view of the
		// read buffer, the requests pipelined behind it are views of the same
		// buffer handed to the same call, and a handler appending to the body
		// would otherwise write over them.
		req.Body = body[:len(body):len(body)]
		// The same views as Headers, after the same appends; capped, so a
		// handler appending to Headers cannot write over the trailers.
		req.Headers = out[start:headersEnd:headersEnd]
		if len(out) > headersEnd {
			req.trailers = out[headersEnd:]
		}
		return req, consumed + n, out, nil
	}
	length, err := contentLength(req, cfg)
	if err != nil {
		return req, 0, out, err
	}
	if cfg.BodyDelivery == BodyStreamed && (len(rest) < length || length > cfg.MaxBodyBytes) {
		return req, consumed, out, streamBody{length: length}
	}
	if len(rest) < length {
		expect := expectsContinue(req)
		if progress != nil {
			// The head is accepted: the next calls only wait for the body.
			*progress = chunkProgress{at: progress.at, need: consumed + length, expect: expect}
		}
		if expect {
			return req, 0, out, errExpectContinue
		}
		return req, 0, out, errIncomplete
	}
	if progress != nil && progress.need != 0 {
		*progress = chunkProgress{} // the body that was waited for is whole
	}
	req.Body = rest[:length:length] // capped, as the chunked body above
	return req, consumed + length, out, nil
}

// resumeAcceptedBody answers, without parsing the head again, a call on a
// request whose head an earlier call parsed and accepted and whose body is
// still short of its end: errIncomplete, or errExpectContinue when the head
// asked for the interim 100. Re-parsing the head on every read cost up to
// MaxRequestLineBytes + MaxHeaderBytes per byte of a body dripped one byte
// at a time, and the client nothing. It returns nil when the parse must
// run: no head accepted yet, or a body now whole or broken.
//
// For a Content-Length body, nothing before its last byte can change the
// answer. A chunked body's end is not known before it comes: its walk
// resumes from the chunks already validated, on a copy of the progress, and
// a body whole now, or broken, is left to the parse, which starts from the
// same progress.
func resumeAcceptedBody(buf []byte, cfg Config, progress *chunkProgress) error {
	switch {
	case progress == nil:
		return nil
	case progress.need > 0:
		if len(buf) >= progress.need {
			return nil
		}
	case progress.chunked && progress.headersEnd <= len(buf):
		resumed := *progress
		if _, _, _, err := walkChunks(buf[progress.headersEnd:], cfg, &resumed, false, nil); !errors.Is(err, errIncomplete) {
			return nil
		}
		*progress = resumed
	default:
		return nil
	}
	if progress.expect {
		return errExpectContinue
	}
	return errIncomplete
}

// connectionOptions scans every Connection field line as the comma-separated
// list RFC 9110 §7.6.1 says it is. The whole-value comparison this replaces
// missed "close" inside a list or on a second Connection line — a MUST NOT
// (RFC 9112 §9.6): the connection persisted, and requests pipelined behind
// the close would have been processed for a client that stopped reading.
func connectionOptions(headers []Header) (hasClose, hasKeepAlive bool) {
	for _, h := range headers {
		if !equalFold(h.Name, "connection") {
			continue
		}
		for v := h.Value; len(v) > 0; {
			var member []byte
			member, v = cutMember(v)
			switch {
			case equalFold(member, "close"):
				hasClose = true
			case equalFold(member, "keep-alive"):
				hasKeepAlive = true
			}
		}
	}
	return hasClose, hasKeepAlive
}

// expectsContinue reports whether the request is owed an interim 100 before
// its body. Never on HTTP/1.0: RFC 9110 §15.2 forbids a 1xx to such a client
// (it would read the interim as the response), and §10.1.1 says Expect is
// ignored there — the body is waited for as if the field were absent.
func expectsContinue(req Request) bool {
	return !req.http10 && fieldHasToken(req.Headers, "expect", "100-continue")
}

// fieldHasToken reports whether token appears as a member of the
// comma-separated list formed by every field line named name. Expect is read
// this way (RFC 9110 §10.1.1): compared as one value, "Expect: 100-continue,
// x" would match nothing, the client would wait for a 100 that never comes,
// and the request would die at ReadTimeout instead of being served.
func fieldHasToken(headers []Header, name, token string) bool {
	for _, h := range headers {
		if !equalFold(h.Name, name) {
			continue
		}
		for v := h.Value; len(v) > 0; {
			var member []byte
			member, v = cutMember(v)
			if equalFold(member, token) {
				return true
			}
		}
	}
	return false
}

// cutMember takes the next member off a comma-separated field value, OWS
// trimmed on both sides, which is RFC 9110 §5.6.1's list rule.
func cutMember(v []byte) (member, rest []byte) {
	if i := indexByte(v, ','); i >= 0 {
		return trimOWS(v[:i]), v[i+1:]
	}
	return trimOWS(v), nil
}

// splitRequestLine takes the line apart on exactly two spaces, and refuses
// everything a server that is not a proxy has no business accepting.
func splitRequestLine(line []byte) (method, target, version, authority []byte, err error) {
	first := indexByte(line, ' ')
	if first < 0 {
		return nil, nil, nil, nil, fmt.Errorf("%w: the request line has no method", ErrMalformed)
	}
	second := indexByte(line[first+1:], ' ')
	if second < 0 {
		return nil, nil, nil, nil, fmt.Errorf("%w: the request line has no version", ErrMalformed)
	}
	second += first + 1

	method, target, version = line[:first], line[first+1:second], line[second+1:]
	if indexByte(version, ' ') >= 0 {
		return nil, nil, nil, nil, fmt.Errorf("%w: the request line has more than three fields", ErrMalformed)
	}
	if !isToken(method) {
		return nil, nil, nil, nil, fmt.Errorf("%w: the method is not a token", ErrMalformed)
	}
	if string(method) == "CONNECT" {
		// The authority-form target is CONNECT's alone (RFC 9112 §3.2.3) and
		// a tunnel is what it asks for: 501 whatever the target, as on
		// HTTP/2 and HTTP/3 (errConnect), not 400 "neither origin-form nor
		// absolute-form". The target is not
		// parsed: an empty or invalid port is rejected with the rest
		// (RFC 9110 §9.3.6 asks for the rejection, not the status).
		return nil, nil, nil, nil, fmt.Errorf("%w: a tunnel to %s", errConnect, cite(target))
	}
	if authority, target, err = absoluteForm(target); err != nil {
		return nil, nil, nil, nil, err
	}
	if err := checkTarget(method, target, ErrMalformed); err != nil {
		return nil, nil, nil, nil, err
	}
	// HTTP-version = "HTTP/" DIGIT "." DIGIT (RFC 9112 §2.3): anything of
	// another shape is not a request line. Of that shape, 505 refuses a major
	// version (RFC 9110 §15.6.6), so only a major other than 1 is declined;
	// any minor of 1 is served.
	v := string(version)
	if len(v) != 8 || v[:5] != "HTTP/" || v[5] < '0' || v[5] > '9' || v[6] != '.' || v[7] < '0' || v[7] > '9' {
		return nil, nil, nil, nil, fmt.Errorf("%w: %s is not an HTTP version", ErrMalformed, cite(version))
	}
	if v[5] != '1' {
		return nil, nil, nil, nil, fmt.Errorf("%w: %s", errVersionUnsupported, cite(version))
	}
	return method, target, version, authority, nil
}

// parseHeaders reads fields up to the blank line, returning what it consumed
// including that line.
func parseHeaders(arena []Header, buf []byte, cfg Config) ([]Header, int, error) {
	start, consumed := len(arena), 0
	for {
		if consumed > cfg.MaxHeaderBytes {
			return arena, 0, fmt.Errorf("%w: over %d bytes", errHeadersTooLarge, cfg.MaxHeaderBytes)
		}
		// The budget counts line endings, so the line itself gets two
		// bytes less than what is left of it.
		limit := cfg.MaxHeaderBytes - consumed - 2
		line, rest, ok := cutCRLF(buf[consumed:], limit)
		if !ok {
			if len(buf)-consumed > limit+1 {
				return arena, 0, fmt.Errorf("%w: a header line is over the bound", errHeadersTooLarge)
			}
			return arena, 0, errIncomplete
		}
		consumed = len(buf) - len(rest)
		if len(line) == 0 {
			return arena, consumed, nil // the blank line ends the fields
		}
		// Obsolete line folding: a continuation line begins with whitespace.
		// RFC 9112 §5.2 says a server must reject it, and the reason is the
		// usual one — two hops that unfold differently see two requests.
		if line[0] == ' ' || line[0] == '\t' {
			return arena, 0, fmt.Errorf("%w: obsolete line folding", ErrMalformed)
		}
		if len(arena)-start >= cfg.MaxHeaders {
			return arena, 0, fmt.Errorf("%w: over %d fields", errHeadersTooLarge, cfg.MaxHeaders)
		}
		h, err := parseHeaderLine(line)
		if err != nil {
			return arena, 0, err
		}
		arena = append(arena, h)
	}
}

// cite quotes a value the peer sent for an error, cut to citeBytes: enough
// to name the field or the token at fault, not enough for the peer to choose
// the size of the warn record reportConnEnd writes — %q spells a byte that is
// not UTF-8 in four, so a header name of MaxHeaderBytes quoted whole would
// make a record four times what the peer sent.
func cite[T ~string | ~[]byte](v T) string {
	if len(v) > citeBytes {
		return strconv.Quote(string(v[:citeBytes])) + fmt.Sprintf("… (%d bytes)", len(v))
	}
	return strconv.Quote(string(v))
}

// citeBytes is how much of a peer's value an error quotes.
const citeBytes = 64

func parseHeaderLine(line []byte) (Header, error) {
	colon := indexByte(line, ':')
	if colon < 0 {
		return Header{}, fmt.Errorf("%w: a header field has no colon", ErrMalformed)
	}
	// Every slice handed to the handler is capped at its length: an append
	// to one copies instead of writing over the bytes behind it, which are
	// the rest of the buffer — the next request of a pipelined batch.
	name := line[:colon:colon]
	// No space before the colon. RFC 9112 §5.1 requires the rejection, and
	// tolerating it is exactly how one hop reads a header the next does not.
	if !isToken(name) {
		return Header{}, fmt.Errorf("%w: %s is not a header name", ErrMalformed, cite(name))
	}
	value := trimOWS(line[colon+1:])
	for _, c := range value {
		// RFC 9110 §5.5: field content is field-vchar — every C0 control but
		// HTAB is out, and so is DEL. CR, LF and NUL are the splitting bytes,
		// but the rest of the range is refused too: a 0x0C or 0x7F that one
		// hop strips and the next delivers is the same disagreement with a
		// subtler trigger.
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return Header{}, fmt.Errorf("%w: a header value holds a control character", ErrMalformed)
		}
	}
	return Header{Name: name, Value: capped(value)}, nil
}

// checkFraming settles how the body is framed before a byte of it is read.
// Everything refused here is refused because leaving it to a later hop is the
// request-smuggling family.
//
// Transfer-Encoding is read as the list RFC 9110 §5.6.1.2 describes: every
// line of the field, members cut by cutMember, empty members ignored (a
// recipient MUST), names compared without case. The body is accepted in
// exactly one form: "chunked" as the only coding, on an HTTP/1.1 request, with
// no Content-Length beside it. That shape leaves one framing and nothing for
// two hops to disagree about. Every other shape is refused, and the status
// says why:
//
//   - beside Content-Length it is the smuggling pair itself, 400;
//   - on HTTP/1.0 the sender cannot know the coding is understood, so RFC
//     9112 §6.1 calls the framing faulty, 400;
//   - chunked anywhere but last ("chunked, gzip", "chunked, chunked") or
//     absent ("gzip", "chunked;q=1", which is not the bare coding) is a body
//     whose length cannot be determined, 400 and the connection closed (RFC
//     9112 §6.3, a MUST that outranks §6.1's SHOULD of 501), as is a field
//     that names no coding at all;
//   - chunked last behind a coding this server does not implement ("gzip,
//     chunked") is a feature gap, not a malformed request — 501, as §6.1
//     asks. The connection closes there too: no framing was established.
func checkFraming(req Request, http11 bool) (chunked bool, err error) {
	hosts, lengths := 0, 0
	// unknown is the first coding this server has no decoder for; chunkedThen
	// is true once a chunked member is followed by any other member.
	var unknown []byte
	declared, lastChunked, chunkedThen := false, false, false
	for _, h := range req.Headers {
		switch {
		case equalFold(h.Name, "transfer-encoding"):
			declared = true
			for v := h.Value; len(v) > 0; {
				var member []byte
				member, v = cutMember(v)
				if len(member) == 0 {
					continue
				}
				if lastChunked {
					chunkedThen = true
				}
				lastChunked = equalFold(member, "chunked")
				if !lastChunked && unknown == nil {
					unknown = member
				}
			}
		case equalFold(h.Name, "content-length"):
			lengths++
		case equalFold(h.Name, "host"):
			// RFC 9112 §3.2: a Host with an invalid value is answered 400,
			// and the value is valid by the rule :authority is held to.
			if !validAuthority(h.Value) {
				return false, fmt.Errorf("%w: Host %s is not an authority", ErrMalformed, cite(h.Value))
			}
			hosts++
		}
	}
	if http11 && hosts != 1 {
		return false, fmt.Errorf("%w: HTTP/1.1 requires exactly one Host, got %d", ErrMalformed, hosts)
	}
	if hosts > 1 {
		return false, fmt.Errorf("%w: %d Host headers", ErrMalformed, hosts)
	}
	if !declared {
		return false, nil
	}
	switch {
	case lengths > 0:
		return false, fmt.Errorf("%w: Transfer-Encoding beside Content-Length", ErrMalformed)
	case !http11:
		return false, fmt.Errorf("%w: Transfer-Encoding on an HTTP/1.0 request", ErrMalformed)
	case chunkedThen:
		return false, fmt.Errorf("%w: chunked is not the final transfer coding", ErrMalformed)
	case !lastChunked && unknown == nil:
		return false, fmt.Errorf("%w: Transfer-Encoding names no coding", ErrMalformed)
	case !lastChunked:
		return false, fmt.Errorf("%w: chunked is not the final transfer coding", ErrMalformed)
	case unknown != nil:
		return false, fmt.Errorf("%w: %s", errUnsupportedCoding, cite(unknown))
	}
	return true, nil
}

// maxChunkLineBytes bounds one chunk-size line, extensions included. The
// extensions are ignored (RFC 9112 §7.1.1 requires ignoring unrecognized
// ones), so a long one buys the sender nothing but this buffer — and a
// kilobyte is already far past the dozen hex digits any accepted size needs.
const maxChunkLineBytes = 1 << 10

// chunkProgress is how far into its body a request's parse has got, kept
// across the reads the body arrives over: for a chunked body, how far the
// walk has validated; for a Content-Length body, how long the request is
// (need). Without it every read would walk the body again from its first
// chunk, and a client sending one-byte chunks one packet at a time would cost
// O(n²) CPU per request — some 12 s for 40 000 chunks, with ReadTimeout
// bounding the wall time but not the work per byte.
//
// The walk is resumable because validation only ever reads: nothing in the
// body is moved until the whole framing has been accepted (see
// decodeChunked), so the bytes behind r are exactly what they were when
// they were validated. The reader keeps the offsets honest across its
// buffer compactions — see h1Conn.consume.
type chunkProgress struct {
	// at is the request's first byte in the reader's buffer; a progress
	// whose at is not the request being parsed belongs to another one and
	// is discarded. headersEnd is where the body starts, relative to at,
	// and is the check that the headers reparsed on this call framed the
	// same body the saved offsets index.
	at, headersEnd int
	// w and r are the decoded and encoded byte counts of the chunks fully
	// validated so far: size line, data and the CRLF after it.
	w, r int
	// compact is how much of the body, from its start, is decoded data the
	// reader already moved into place over its framing (compactChunked):
	// the encoded walk resumes at r, which counts from there, and the
	// moving pass starts at compact rather than at zero. zeroAt is where
	// the last-chunk line starts, once the walk reached it: the framing
	// from there on is the trailer section, which is not compacted.
	compact, zeroAt int
	// trailer is set once the last chunk has been read; r then points into
	// the trailer section and trailerBytes is what of it has been accepted
	// against MaxHeaderBytes; trailerFields is how many field lines that
	// was, against MaxHeaders.
	trailer       bool
	trailerBytes  int
	trailerFields int
	// lineSeen is how much of a trailer line still short of its CRLF the
	// validating pass has searched, from r: the next call resumes there, as
	// bodyStream.lineSeen does for a streamed body, so a line delivered a
	// byte per read is searched once in all rather than from its start on
	// every read. Zero between lines.
	lineSeen int

	// need, for a Content-Length body, is how many bytes from at the
	// request takes, once its head has been parsed and accepted; zero until
	// then. A call on fewer bytes returns at once, without parsing the head
	// again (see parseRequest). chunked says the same of a chunked body
	// whose head was accepted: a call resumes the body's walk and, the body
	// still short, returns without parsing the head. expect is whether that
	// call owes the interim 100 the head asked for.
	need    int
	chunked bool
	expect  bool
}

// headScan is how far a head short of its blank line has been looked at
// (headPending). The reader keeps one for the request at the front of its
// buffer, out of chunkProgress, which every request clears and parseRequest
// reads; consume ends it by setting n to zero.
type headScan struct {
	// n is how many bytes from the front are known to hold no blank line
	// ending the head; zero when no scan is under way.
	n int
	// start is where the field lines begin, zero until the parse has
	// checked the request line; next is the first field line not checked
	// yet, and fields how many have been.
	start, next, fields int
	// scratch is what checking the field lines appends to, kept from one
	// read to the next.
	scratch []Header
}

// headStillShort reports whether the head at the front of buf, which an
// earlier read left short of its blank line (noteShortHead), still is: then
// the reader waits for more without parsing it again.
func headStillShort(buf []byte, cfg *Config, scan *headScan) bool {
	return scan.n > 0 && headPending(buf, cfg, scan, false)
}

// noteShortHead records, for buf holding one request that a parse has just
// left short of its end, how far its head is known to hold no blank line,
// for headStillShort. A request whose head was parsed whole and whose body
// is short (need or headersEnd set) has no head to scan: chunkProgress
// resumes its body.
func noteShortHead(buf []byte, cfg *Config, progress *chunkProgress, scan *headScan) {
	if progress.need > 0 || progress.headersEnd > 0 {
		scan.n = 0
		return
	}
	if scan.n == 0 {
		scan.start, scan.next, scan.fields = 0, 0, 0
	}
	if !headPending(buf, cfg, scan, true) {
		scan.n = 0 // the next read parses
	}
}

// headPending reports whether buf, the front of a request whose head has
// not been parsed whole, is still short of the blank line that ends the
// head, with nothing in it the parse would refuse yet. scan records how far
// it looked, so a head delivered a byte per read is looked at once in all.
// Without it, every read parsed the request line and every field line
// received so far again: work in the square of the head's length, for one
// byte of the peer's. Only CRLF ends a line
// (cutCRLF), so the scan looks for CRLF CRLF.
//
// What the parse would refuse is refused at the same byte: false hands buf
// to it. The request line goes to it as soon as its CRLF is in (parsed is
// whether the parse has just run on buf), and each field line, once whole,
// goes through parseHeaders itself with what the lines before it took from
// MaxHeaderBytes and MaxHeaders: there is no second parser of field lines.
// Near the bounds the parse decides on every read; past them it refuses.
func headPending(buf []byte, cfg *Config, scan *headScan, parsed bool) bool {
	lead := 0
	if len(buf) >= 2 && buf[0] == '\r' && buf[1] == '\n' {
		lead = 2 // RFC 9112 §2.2's empty line before the request line
	}
	from := max(scan.n-3, lead)
	if from < len(buf) && bytes.Contains(buf[from:], []byte("\r\n\r\n")) {
		return false
	}
	// Only what arrived since the last look can end a line: one CR may
	// have waited for its LF.
	seen := max(scan.n-1, scan.next)
	if scan.start == 0 {
		at := max(scan.n-1, lead)
		i := bytes.Index(buf[at:], []byte("\r\n"))
		if i < 0 {
			if len(buf)-lead > cfg.MaxRequestLineBytes+1 {
				return false // the parse refuses the request line now
			}
			scan.n = len(buf)
			return true
		}
		if !parsed {
			return false // the request line is whole: the parse checks it
		}
		scan.start = at + i + 2
		scan.next, seen = scan.start, scan.start
	}
	if len(buf)-scan.start > cfg.MaxHeaderBytes-2 {
		return false
	}
	if k := bytes.LastIndex(buf[seen:], []byte("\r\n")); k >= 0 {
		end := seen + k + 2
		left := *cfg
		left.MaxHeaderBytes -= scan.next - scan.start
		left.MaxHeaders -= scan.fields
		lines, _, err := parseHeaders(scan.scratch[:0], buf[scan.next:end], left)
		clear(lines) // they point into buf, which a later read may replace
		scan.scratch = lines[:0]
		if !errors.Is(err, errIncomplete) {
			return false // a line the parse refuses, or the bound: it says which
		}
		scan.fields += len(lines)
		scan.next = end
	}
	scan.n = len(buf)
	return true
}

// decodeChunked decodes a chunked request body (RFC 9112 §7.1) in place at
// the front of buf, returning the decoded bytes and how much of buf the
// encoded form consumed.
//
// In place, because the body must stay a view into the connection's read
// buffer like every other request field. Decoded bytes are strictly shorter
// than their encoding, so each chunk's data is copied down over the framing
// that preceded it and the write position never catches the read position.
// The copy is deferred to a second pass over framing the first has fully
// validated: an incomplete body is resumed from the same bytes after the
// next read, and a chunk already moved would be re-decoded from its own
// debris.
//
// progress resumes the validating pass where the previous call left it when
// it describes this body (same headersEnd), and is left describing the
// validated prefix when the body is still incomplete. On any other outcome
// it is cleared: the request is done, or the connection is.
//
// Trailer fields are parsed — a trailer section that is not made of field
// lines is refused like any other framing fault — and appended to arena by
// the moving pass, which returns it as out. They are views into buf past
// the body, where the in-place copy never writes: decoded data only moves
// toward the front, and the trailer section is behind every chunk.
func decodeChunked(buf []byte, cfg Config, progress *chunkProgress, headersEnd int, arena []Header) (body []byte, consumed int, out []Header, err error) {
	var local chunkProgress
	if progress == nil {
		progress = &local
	} else if progress.headersEnd != headersEnd {
		*progress = chunkProgress{}
	}
	progress.headersEnd = headersEnd
	if _, _, _, err := walkChunks(buf, cfg, progress, false, nil); err != nil {
		if !errors.Is(err, errIncomplete) {
			*progress = chunkProgress{}
		}
		return nil, 0, arena, err
	}
	compact := progress.compact
	*progress = chunkProgress{}
	local = chunkProgress{compact: compact}
	w, r, out, _ := walkChunks(buf, cfg, &local, true, arena)
	return buf[:w], r, out, nil
}

// compactChunked moves the data of the chunks p has validated down over
// their framing, in place at the front of body, and the bytes after them —
// the part of the body still arriving — down behind it; it returns how many
// bytes that freed. The reader calls it when its buffer is full
// (h1Conn.fill): MaxBodyBytes bounds the decoded body, which the buffer's
// ceiling counts once, and a body inside the bound but sent in small chunks
// — five bytes of framing for each byte in one-byte chunks — would fill the
// buffer with framing and be refused. The validated prefix is walked again
// by the moving pass, from the previous compaction on, so each data byte is
// moved into place once; the tail moved with it is at most the chunk still
// arriving. The trailer section is left where it is: the moving pass reads
// it again when the body is whole.
func compactChunked(body []byte, cfg Config, p *chunkProgress) int {
	end := p.r
	if p.trailer {
		end = p.zeroAt
	}
	if end <= p.compact || end > len(body) {
		return 0
	}
	mover := chunkProgress{compact: p.compact}
	w, r, _, err := walkChunks(body[:end], cfg, &mover, true, nil)
	if !errors.Is(err, errIncomplete) || r != end || w != p.w {
		return 0 // not the prefix p validated: leave the body as it is
	}
	gap := end - w
	copy(body[w:], body[end:])
	p.compact = w
	p.r -= gap
	if p.trailer {
		p.zeroAt -= gap
	}
	return gap
}

// walkChunks walks the chunked framing at the front of buf from the state in
// p, copying the data down over it when move is set. w is where the decoded
// body ends, r where the encoded form does. p is advanced past each chunk
// and trailer line as it is validated, so an errIncomplete leaves it at the
// last whole one and the next call starts there. The moving pass appends
// the trailer fields to out; the validating pass only counts them.
func walkChunks(buf []byte, cfg Config, p *chunkProgress, move bool, out []Header) (w, r int, fields []Header, err error) {
	w, r = p.w, p.r
	if move {
		// The moving pass starts from what is already decoded in place
		// (compact, zero unless the reader compacted): chunk data is copied
		// down over framing already validated, so it cannot share a cursor
		// with the validating pass that walked it. Stopped short, it says
		// how far it got: compactChunked walks a prefix that ends between
		// two chunks.
		w, r = p.compact, p.compact
	}
	for !p.trailer || move {
		lineAt := r
		line, rest, ok := cutCRLF(buf[r:], maxChunkLineBytes)
		if !ok {
			if len(buf)-r > maxChunkLineBytes+1 {
				return 0, 0, out, fmt.Errorf("%w: a chunk-size line over %d bytes", ErrMalformed, maxChunkLineBytes)
			}
			if move {
				return w, r, out, errIncomplete
			}
			return 0, 0, out, errIncomplete
		}
		size, serr := parseChunkSize(line, cfg.MaxBodyBytes-w)
		if serr != nil {
			return 0, 0, out, serr
		}
		r = len(buf) - len(rest)
		if size == 0 {
			if !move {
				p.r, p.trailer, p.zeroAt = r, true, lineAt
			}
			break
		}
		if len(rest) < size+2 {
			return 0, 0, out, errIncomplete
		}
		if rest[size] != '\r' || rest[size+1] != '\n' {
			return 0, 0, out, fmt.Errorf("%w: chunk data is not ended by CRLF", ErrMalformed)
		}
		if move {
			copy(buf[w:], rest[:size])
		}
		w += size
		r += size + 2
		if !move {
			p.w, p.r = w, r
		}
	}
	// The trailer section: field lines up to a blank one, bounded the way the
	// header section is — in bytes and in count, since a thousand one-byte
	// trailers cost parsing rather than bytes just as headers do.
	trailerBytes, trailerFields := 0, 0
	if !move {
		trailerBytes, trailerFields = p.trailerBytes, p.trailerFields
	}
	for {
		limit := cfg.MaxHeaderBytes - trailerBytes - 2
		// The validating pass resumes one byte before where its search of
		// a partial line stopped: a CR that ended what was seen may meet its
		// LF now. The moving pass walks a whole, validated framing once.
		from := 0
		if !move {
			from = min(max(p.lineSeen-1, 0), len(buf)-r)
		}
		cut, rest, ok := cutCRLF(buf[r+from:], limit-from)
		if !ok {
			if len(buf)-r > limit+1 {
				return 0, 0, out, fmt.Errorf("%w: trailers over %d bytes", errHeadersTooLarge, cfg.MaxHeaderBytes)
			}
			if !move {
				p.lineSeen = len(buf) - r
			}
			return 0, 0, out, errIncomplete
		}
		line := buf[r : r+from+len(cut)]
		if !move {
			p.lineSeen = 0
		}
		trailerBytes += len(buf) - len(rest) - r
		r = len(buf) - len(rest)
		if len(line) == 0 {
			return w, r, out, nil
		}
		if trailerFields >= cfg.MaxHeaders {
			return 0, 0, out, fmt.Errorf("%w: over %d trailer fields", errHeadersTooLarge, cfg.MaxHeaders)
		}
		trailerFields++
		h, err := parseHeaderLine(line)
		if err == nil {
			err = checkHTTP1Trailer(h)
		}
		if err != nil {
			return 0, 0, out, err
		}
		if move {
			out = append(out, h)
		}
		if !move {
			p.r, p.trailerBytes, p.trailerFields = r, trailerBytes, trailerFields
		}
	}
}

// parseChunkSize reads the hexadecimal size off a chunk-size line, bounded by
// budget — the body bytes this request may still accept — so the sum can
// neither overflow nor outgrow MaxBodyBytes. What follows the size is a
// chunk extension: its meaning is ignored, as RFC 9112 §7.1.1 requires, but
// its grammar is not. An extension holding a NUL, a bare LF or an unterminated
// quote is a line two parsers split differently, which is the request
// smuggling shape this package refuses everywhere else.
func parseChunkSize(line []byte, budget int) (int, error) {
	n, i := 0, 0
digits:
	for ; i < len(line); i++ {
		var d int
		switch c := line[i]; {
		case '0' <= c && c <= '9':
			d = int(c - '0')
		case 'a' <= c && c <= 'f':
			d = int(c-'a') + 10
		case 'A' <= c && c <= 'F':
			d = int(c-'A') + 10
		default:
			break digits
		}
		// Tested before the multiplication, which would wrap past the
		// machine word under a budget of math.MaxInt (no bound).
		if n > budget/16 || n*16 > budget-d {
			return 0, fmt.Errorf("%w: a chunked body over the bound", ErrTooLarge)
		}
		n = n*16 + d
	}
	if i == 0 {
		return 0, fmt.Errorf("%w: chunk size %s is not hexadecimal", ErrMalformed, cite(line))
	}
	if !validChunkExt(line[i:]) {
		return 0, fmt.Errorf("%w: chunk size line %s is not a size and extensions", ErrMalformed, cite(line))
	}
	return n, nil
}

// validChunkExt checks RFC 9112 §7.1.1's grammar, with BWS being optional
// whitespace (RFC 9110 §5.6.3):
//
//	chunk-ext     = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
//	chunk-ext-val = token / quoted-string
//
// So "5 ;a=b" is accepted: the space is BWS ahead of the separator, not part
// of the size. Whitespace with no extension after it ("5 ") is not.
func validChunkExt(b []byte) bool {
	for len(b) > 0 {
		b = skipWS(b)
		if len(b) == 0 || b[0] != ';' {
			return false
		}
		b = skipWS(b[1:])
		n := tokenLen(b)
		if n == 0 {
			return false
		}
		b = b[n:]
		if rest := skipWS(b); len(rest) > 0 && rest[0] == '=' {
			b = skipWS(rest[1:])
			if len(b) > 0 && b[0] == '"' {
				n = quotedStringLen(b)
			} else {
				n = tokenLen(b)
			}
			if n <= 0 {
				return false
			}
			b = b[n:]
		}
	}
	return true
}

// skipWS drops the leading spaces and tabs of b, and only the leading ones:
// the chunk-ext grammar allows whitespace before a separator, not at the end.
func skipWS(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

// tokenLen is the length of the token at the front of b, zero if none.
func tokenLen(b []byte) int {
	for i, c := range b {
		if !tchar[c] {
			return i
		}
	}
	return len(b)
}

// quotedStringLen is the length of the RFC 9110 §5.6.4 quoted-string at the
// front of b, quotes included, or -1 if it is malformed or unterminated.
func quotedStringLen(b []byte) int {
	for i := 1; i < len(b); i++ {
		switch c := b[i]; {
		case c == '"':
			return i + 1
		case c == '\\':
			// quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text )
			if i+1 == len(b) || !qdChar(b[i+1]) && b[i+1] != '"' && b[i+1] != '\\' {
				return -1
			}
			i++
		case !qdChar(c):
			return -1
		}
	}
	return -1
}

// qdChar is qdtext: HTAB, SP, and visible or obs-text octets other than the
// quote and the backslash, which have their own roles.
func qdChar(c byte) bool {
	return c == '\t' || c == ' ' || (c >= 0x21 && c != '"' && c != '\\' && c != 0x7f)
}

func contentLength(req Request, cfg Config) (int, error) {
	var raw []byte
	seen := 0
	for _, h := range req.Headers {
		if equalFold(h.Name, "content-length") {
			seen++
			raw = h.Value
		}
	}
	if seen == 0 {
		return 0, nil
	}
	if seen > 1 {
		return 0, fmt.Errorf("%w: %d Content-Length headers", ErrMalformed, seen)
	}
	if len(raw) == 0 {
		return 0, fmt.Errorf("%w: an empty Content-Length", ErrMalformed)
	}
	// A streamed body has a bound of its own; the whole-body bound still
	// decides, in parseRequest, which bodies are handed over whole.
	bound := max(cfg.MaxBodyBytes, cfg.MaxStreamedBodyBytes)
	n, over, ok := decimalLength(raw, bound)
	switch {
	case !ok:
		return 0, fmt.Errorf("%w: Content-Length %s is not a number", ErrMalformed, cite(raw))
	case over:
		return 0, fmt.Errorf("%w: a body over %d bytes", ErrTooLarge, bound)
	}
	return n, nil
}

// decimalLength reads a length written in decimal digits — no sign, no
// whitespace, no hex: strconv would accept a leading '+' that a peer may
// not — for all three versions of HTTP. ok is false for anything else.
// over reports a length past bound, tested before each multiplication so
// that nothing wraps: a length with more digits than the machine word
// holds is a valid length too large to take (RFC 9110 §8.6), never the
// small number a wrap would make of it. The digits are still all checked,
// so that a malformed field is malformed whatever its length.
func decimalLength(v []byte, bound int) (n int, over, ok bool) {
	if len(v) == 0 {
		return 0, false, false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0, false, false
		}
		if d := int(c - '0'); !over && (n > bound/10 || n*10 > bound-d) {
			over = true
		} else if !over {
			n = n*10 + d
		}
	}
	if over {
		return 0, true, true
	}
	return n, false, true
}

// cutCRLF splits the line ending at the first CRLF, the line holding at most
// limit bytes before it. A caller finding no line refuses once buf holds more
// than limit+1 bytes: a line that long cannot end in time any more. A bare
// LF is not a line ending here: accepting one is how a request that one hop
// reads as a body becomes a request the next reads as a header.
func cutCRLF(buf []byte, limit int) (line, rest []byte, ok bool) {
	end := min(len(buf), limit+2)
	for i := 0; i+1 < end; i++ {
		if buf[i] == '\r' && buf[i+1] == '\n' {
			return buf[:i], buf[i+2:], true
		}
	}
	return nil, buf, false
}

// indexByte is a plain loop on purpose. bytes.IndexByte was measured here
// and rejected: +8.5% to +13% on BenchmarkReadPipelined at every depth
// (paired A/B, count=8, p=0.000). Request lines and header lines are short,
// and the non-inlinable call into the vectorised assembly costs more than
// the vectorisation returns. Re-measure before "fixing" this back.
func indexByte(b []byte, c byte) int {
	for i := range b {
		if b[i] == c {
			return i
		}
	}
	return -1
}

func trimOWS(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	return b
}
