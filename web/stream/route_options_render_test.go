package stream

import (
	"slices"
	"testing"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/net/httpstream"
)

// The 204 the router gives OPTIONS itself is an answer, not a refusal: a
// Renderer.Refused that reads Diagnostics[0] never sees it, and the exchange
// still goes out as a 204 with its Allow field and no body.
func TestTheRoutersOptionsAnswerIsNotHandedToRefused(t *testing.T) {
	rt := NewRouter(Route{Method: "GET", Pattern: "/orders/{order}"})
	for _, target := range []string{"*", "/orders/7"} {
		ex := []Exchange{{Request: httpstream.Request{Method: []byte("OPTIONS"), Target: []byte(target)}, RouteIndex: RouteNone}}
		rt.Route(ex)
		if !ex[0].Refused() {
			t.Fatalf("%s: later stages would not skip the exchange (status %d)", target, ex[0].Status)
		}
		render := Renderer{Refused: func(e *Exchange) (int, any) {
			t.Errorf("OPTIONS %s: Refused was called on the router's own answer", target)
			return e.Status, e.Diagnostics[0].Code
		}}
		out := render.Render(ex, func(int) (int, any) { return 200, nil })
		r := out.Items[0]
		if r.Status != 204 || len(r.Body) != 0 || !hasHeader(r.Headers, "allow") {
			t.Errorf("OPTIONS %s: %d, body %q, headers %q; want 204, no body, Allow", target, r.Status, r.Body, r.Headers)
		}
	}
}

// A stage after the router may overrule its 204: set back to zero the
// exchange is open again and served in its rank, set to a refusal it goes to
// Refused like any other.
func TestAStageMayOverruleTheRoutersOptionsAnswer(t *testing.T) {
	routed := func() []Exchange {
		ex := Exchanges(nil, sluice.Batch[httpstream.Request]{Items: []httpstream.Request{
			{Method: []byte("OPTIONS"), Target: []byte("/a")},
			{Method: []byte("GET"), Target: []byte("/a")},
		}})
		NewRouter(Route{Method: "GET", Pattern: "/a"}).Route(ex)
		return ex
	}
	t.Run("reopened", func(t *testing.T) {
		ex := routed()
		ex[0].Status = 0
		var opens []Open
		out := RenderOpen(ex, func(o Open) (int, any) {
			opens = append(opens, o)
			return 200, string(ex[o.Index].Request.Method)
		})
		if want := []Open{{Index: 0, Rank: 0}, {Index: 1, Rank: 1}}; !slices.Equal(opens, want) {
			t.Errorf("served %v, want %v", opens, want)
		}
		for i, want := range []string{"\"OPTIONS\"\n", "\"GET\"\n"} {
			if r := out.Items[i]; r.Status != 200 || string(r.Body) != want {
				t.Errorf("exchange %d: %d %q, want 200 %q", i, r.Status, r.Body, want)
			}
		}
	})
	t.Run("refused", func(t *testing.T) {
		ex := routed()
		ex[0].Status = 403
		called := 0
		out := Renderer{Refused: func(e *Exchange) (int, any) { called++; return e.Status, "no" }}.
			Render(ex, func(int) (int, any) { return 200, nil })
		if r := out.Items[0]; called != 1 || r.Status != 403 || string(r.Body) != "\"no\"\n" {
			t.Errorf("Refused called %d times, answer %d %q; want once, 403 \"no\"", called, r.Status, r.Body)
		}
	})
}
