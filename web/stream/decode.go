package stream

import (
	"bytes"
	"errors"
	"math"

	"github.com/mlagarrigue/sluice/net/httpstream"
	"github.com/mlagarrigue/sluice/web"
	"github.com/mlagarrigue/sluice/web/internal/reqbody"
)

// DecodeJSON reads an open exchange's body into dst, bounded to maxBytes bytes,
// refusing the exchange when it cannot.
//
// It is [web.DecodeJSON] over an exchange's body, whichever form it arrived
// in. The transport bounded it ([httpstream.Config.MaxBodyBytes]), so the
// limit here is the route's own, tighter, ceiling — a PATCH of one field has
// no business carrying a megabyte, whatever the connection allows. The bound
// is still a required argument with no usable zero, for the same reason web's
// is.
//
// A body that arrives through [httpstream.Request.Stream] — the default, the
// zero [httpstream.Config.BodyDelivery] being [httpstream.BodyStreamed] — is
// assembled here, up to maxBytes, by [httpstream.Request.ReadAll]: a stage
// decoding one JSON value needs the value whole, and this is the step that
// turns the streamed form back into it. Nothing about the refusals changes
// with the form, which is the point: a body that rode along with the request's
// headers and one that arrived in a read of its own decode the same way.
//
// The rules are web's exactly: one Content-Type naming JSON, unknown fields
// refused, a null body refused
// when dst is a struct, a second JSON value behind the first refused as the
// smuggling it is, and "too large" kept
// distinct from "malformed" because they need different fixes. Here the
// stage also picks the refusal's status — 415 for a label it does not read
// (with Accept-Patch on a PATCH) or a Content-Encoding other than identity
// (with Accept-Encoding: identity, RFC 9110 §12.5.3), 413 past maxBytes, 400
// otherwise — where
// web leaves that to its net/http caller. So are the three readings
// web.DecodeJSON names as encoding/json's: a repeated name's last value
// wins and names match fields without regard to case, invalid UTF-8 and a
// lone surrogate become U+FFFD, a byte order mark is refused.
func DecodeJSON(e *Exchange, maxBytes int64, dst any) bool {
	if maxBytes <= 0 {
		panic("stream: DecodeJSON needs a positive byte limit; an unbounded body is not a default")
	}
	if e.Refused() {
		return false
	}
	if !jsonBody(e.Request.Headers) {
		if string(e.Request.Method) == "PATCH" { // methods are case-sensitive (RFC 9110 §9.1)
			e.Headers = append(e.Headers, acceptPatch)
		}
		e.Refuse(415, reqbody.MediaType(web.CodeUnsupportedMediaType))
		return false
	}
	if coded(e.Request.Headers) {
		// RFC 9110 §12.5.3: a coding not read is 415 with Accept-Encoding,
		// which tells it apart from a label not read — that refusal, above,
		// must not carry the field.
		e.Headers = append(e.Headers, acceptIdentity)
		e.Refuse(415, reqbody.ContentEncoding(web.CodeUnsupportedContentEncoding))
		return false
	}
	body := e.Request.Body
	if body == nil {
		var err error
		if body, err = e.Request.ReadAll(nil, bound(maxBytes)); err != nil {
			if errors.Is(err, httpstream.ErrTooLarge) {
				e.Refuse(413, reqbody.TooLarge(web.CodeBodyTooLarge, maxBytes))
			} else {
				e.Refuse(400, reqbody.Truncated(web.CodeMalformedBody))
			}
			return false
		}
	}
	if int64(len(body)) > maxBytes {
		e.Refuse(413, reqbody.TooLarge(web.CodeBodyTooLarge, maxBytes))
		return false
	}
	if d, ok := reqbody.Decode(bytes.NewReader(body), maxBytes, dst, web.CodeMalformedBody, web.CodeBodyTooLarge); !ok {
		e.Refuse(400, d)
		return false
	}
	return true
}

// acceptPatch is the field a PATCH refused for its label carries (RFC 5789
// §2.2): the one patch format whose semantics this decoder's output fits,
// JSON Merge Patch (RFC 7396) — a document of the members to set. The decoder
// reads application/json as well, but that type defines no PATCH semantics
// (RFC 5789 erratum 3169), so it is not advertised as one.
var acceptPatch = httpstream.Header{Name: []byte("accept-patch"), Value: []byte("application/merge-patch+json")}

// acceptIdentity is the Accept-Encoding of a refused coded body: identity,
// no coding, is the one this stage reads.
var acceptIdentity = httpstream.Header{Name: []byte("accept-encoding"), Value: []byte("identity")}

// coded reports whether any Content-Encoding field names a coding other
// than identity.
func coded(headers []httpstream.Header) bool {
	for _, h := range headers {
		if foldEqual(h.Name, "content-encoding") && reqbody.Coded(h.Value) {
			return true
		}
	}
	return false
}

// bound turns the stage's limit into the int [httpstream.Request.ReadAll]
// takes. A limit past the largest int cannot bound anything on this platform,
// so it becomes that int: the transport's own MaxBodyBytes still holds.
func bound(limit int64) int {
	if limit > math.MaxInt {
		return math.MaxInt
	}
	return int(limit)
}

// jsonBody reports whether the request carries exactly one Content-Type and
// it names JSON, under the rule [web.DecodeJSON] states. Two lines are not a
// list to choose from: the field is not list-valued, and a request that
// labels its body twice has not said what it is.
func jsonBody(headers []httpstream.Header) bool {
	var ct []byte
	found := false
	for _, h := range headers {
		if !foldEqual(h.Name, "content-type") {
			continue
		}
		if found {
			return false
		}
		ct, found = h.Value, true
	}
	return found && reqbody.JSONMediaType(ct)
}
