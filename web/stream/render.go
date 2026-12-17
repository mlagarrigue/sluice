package stream

import (
	"encoding/json"
	"slices"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/net/httpstream"
	"github.com/mlagarrigue/sluice/web"
)

// Render answers every exchange, refused and served alike, as one positional
// batch of JSON responses — the batch-shaped sibling of writing a
// [web.Report] with [web.WriteJSON].
//
// A refused exchange is answered with the status its stage chose and its
// [Exchange.Report], which is what makes a refusal actionable rather than
// merely correct; a [Renderer] answers it in a document of the caller's
// choosing instead. For the rest, serve is called with
// the exchange's index and returns the status and body of the business
// answer; it is not called for a refused one. The two decisions that matter
// — the status and what the body says — stay in the caller's callback,
// where they remain visible to whoever reads it; [web.Status] and
// [web.Problems] are the defaults to reach for there.
//
// Every response with a body carries Content-Type: application/json, then
// whatever [Exchange.Headers] accumulated. A 204, 205 or 304 carries no
// body and no Content-Type, whatever serve returned for it. A body that will not
// marshal is answered as [web.WriteJSON] answers it — the intended status
// with an empty body and no Content-Type, since a right status with no
// document beats a wrong status with one. A
// response that streams is not this function's: build it directly and skip
// Render for that batch.
func Render(exchanges []Exchange, serve func(i int) (status int, body any)) sluice.Batch[httpstream.Response] {
	return Renderer{}.Render(exchanges, serve)
}

// RenderOpen is [Render] for the handler that submitted one call per open
// exchange: serve receives an [Open], which carries the exchange's index in
// the batch and its rank among those not refused — 0 for the first served
// exchange, 1 for the next, in batch order.
//
// That rank is the index into a slice built by appending once per exchange
// still open after the last refusal, which is how a composed handler builds
// its gateway submission:
//
//	for i := range ex {
//	    // refuse, or append exactly one call for ex[i]
//	}
//	outcomes := gw.DoBatch(ctx, calls)
//	return stream.RenderOpen(ex, func(o stream.Open) (int, any) {
//	    outcome := outcomes[o.Rank]
//	    ...
//	})
//
// so the exchange-to-call mapping every such handler would otherwise keep by
// hand — an index of call positions and its inverse — is not written at all.
// The contract it rests on is that loop's: an exchange left open without a
// call shifts every later rank, so anything skipped is refused.
func RenderOpen(exchanges []Exchange, serve func(o Open) (status int, body any)) sluice.Batch[httpstream.Response] {
	return Renderer{}.RenderOpen(exchanges, serve)
}

// An Open is an exchange [RenderOpen] serves: Index is its position in the
// batch, Rank its position among the exchanges not refused. Two ints passed
// side by side would swap without a word from the compiler; named fields do
// not.
type Open struct {
	Index int
	Rank  int
}

// A Renderer is [Render] and [RenderOpen] with the refusals answered in the
// caller's document: a framework built on these stages keeps its own error
// format, as one built on [web] does by answering the diagnostic
// [web.PathInt64] or [web.DecodeJSON] hands back. Its zero value is the
// package's Render and RenderOpen.
//
// One Renderer, built where the error format is decided, answers every
// refusal of every stage — the router's 404, 405 and 501, credentials,
// grants, a parameter or a body that would not read — so the format is
// written once rather than at each stage that can refuse:
//
//	var render = stream.Renderer{Refused: func(e *stream.Exchange) (int, any) {
//	    return e.Status, apiError{Code: e.Diagnostics[0].Code}
//	}}
//	...
//	return render.Render(ex, func(i int) (int, any) { return 200, results[i] })
//
// Everything else is Render's: the headers, the statuses without content,
// a body that will not marshal.
type Renderer struct {
	// Refused returns the status and body that answer a refused exchange.
	// The stage that refused it chose e.Status, recorded why in
	// e.Diagnostics and how to recover in e.Affordances; returning another
	// status is the caller's decision to make, as it is under [web]. A nil
	// Refused answers e.Status and [Exchange.Report]. It runs once per
	// refused exchange, in batch order, and must not modify e: the
	// exchange's headers still go out on the answer.
	//
	// The 204 the router gives an OPTIONS request is an answer, not a
	// refusal: a 204 without a diagnostic does not come here, and goes out
	// with its Allow field and no body. A refusal made through
	// [Exchange.Refuse] carries a diagnostic; one a stage of the caller's
	// own made by writing Status may carry none.
	Refused func(e *Exchange) (status int, body any)
}

// Render is the package's [Render], refusals answered by r.Refused.
func (r Renderer) Render(exchanges []Exchange, serve func(i int) (status int, body any)) sluice.Batch[httpstream.Response] {
	return r.RenderOpen(exchanges, func(o Open) (int, any) { return serve(o.Index) })
}

// RenderOpen is the package's [RenderOpen], refusals answered by r.Refused.
func (r Renderer) RenderOpen(exchanges []Exchange, serve func(o Open) (status int, body any)) sluice.Batch[httpstream.Response] {
	out := make([]httpstream.Response, len(exchanges))
	open := 0
	for i := range exchanges {
		e := &exchanges[i]
		var status int
		var body any
		switch {
		case e.Status == 204 && len(e.Diagnostics) == 0: // the router's answer to OPTIONS
			status = e.Status
		case e.Refused() && r.Refused != nil:
			status, body = r.Refused(e)
		case e.Refused():
			status, body = e.Status, e.Report()
		default:
			status, body = serve(Open{Index: i, Rank: open})
			open++
		}

		// A 204, 205 or 304 has no content (RFC 9110 §15.3.5, §15.3.6,
		// §15.4.5), so there is nothing for a Content-Type to describe and
		// no body to marshal. The transport drops the bytes of a 204 or 304
		// and refuses those of a 205, so a 205 rendered with a body would go
		// out as a 500.
		if status == 204 || status == 205 || status == 304 {
			out[i] = httpstream.Response{Status: status, Headers: slices.Clone(e.Headers)}
			continue
		}
		buf, err := json.Marshal(body)
		if err != nil {
			// Empty body, so no Content-Type: an empty application/json
			// payload is not a JSON document, and a client trusting the
			// header would fail to parse it.
			out[i] = httpstream.Response{Status: status, Headers: slices.Clone(e.Headers)}
			continue
		}
		// The defensive pair [web.WriteJSON] sends, for the same reasons:
		// nosniff on every document, no-store on an error unless the caller
		// set its own cache directive. One slice still holds them all.
		noStore := status >= 400 && !hasHeader(e.Headers, "cache-control")
		n := len(e.Headers) + 2
		if noStore {
			n++
		}
		headers := make([]httpstream.Header, 0, n)
		headers = append(headers,
			httpstream.Header{Name: contentTypeName, Value: contentTypeJSON},
			httpstream.Header{Name: nosniffName, Value: nosniffValue})
		if noStore {
			headers = append(headers, httpstream.Header{Name: cacheControlName, Value: noStoreValue})
		}
		headers = append(headers, e.Headers...)
		out[i] = httpstream.Response{Status: status, Headers: headers, Body: append(buf, '\n')}
	}
	return sluice.Batch[httpstream.Response]{Items: out}
}

// Report is the document [Render] answers a refused exchange with: the
// problems its diagnostics name and the remedies its affordances offer. A
// [Renderer.Refused] that keeps this document for some refusals returns it
// for those.
func (e *Exchange) Report() web.Report {
	return web.Report{
		Problems: web.Problems(e.Diagnostics),
		Remedies: web.Remedies(e.Affordances),
	}
}

// The fields [Render] adds to an answer, shared rather than rebuilt per
// response.
var (
	contentTypeName  = []byte("content-type")
	contentTypeJSON  = []byte("application/json")
	nosniffName      = []byte("x-content-type-options")
	nosniffValue     = []byte("nosniff")
	cacheControlName = []byte("cache-control")
	noStoreValue     = []byte("no-store")
)

// hasHeader reports whether headers holds a field named name, which is lower
// case; field names compare case-insensitively (RFC 9110 §5.1).
func hasHeader(headers []httpstream.Header, name string) bool {
	for _, h := range headers {
		if foldEqual(h.Name, name) {
			return true
		}
	}
	return false
}
