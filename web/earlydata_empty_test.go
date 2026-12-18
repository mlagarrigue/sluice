package web_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mlagarrigue/sluice/web"
)

// RFC 8470 §5.1: an invalid Early-Data counts as a "1", and a field present
// with an empty value is one.
func TestAnEmptyEarlyDataIsAnswered425(t *testing.T) {
	for _, values := range [][]string{{""}, {"", ""}} {
		handled := false
		h := web.EarlyData(nil, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { handled = true }))
		r := httptest.NewRequest(http.MethodPost, "/orders/7", http.NoBody)
		r.Header["Early-Data"] = values
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if handled || rec.Code != http.StatusTooEarly {
			t.Errorf("Early-Data %q: handled %v, status %d; want it refused 425", values, handled, rec.Code)
		}
	}
}
