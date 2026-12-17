package httpstream

import (
	"testing"

	"github.com/mlagarrigue/sluice/internal/varint"
	"github.com/mlagarrigue/sluice/net/quic"
)

// RFC 9114 §4.1: a HEADERS frame after the trailing HEADERS is an invalid
// sequence, a connection error of type H3_FRAME_UNEXPECTED. Its place is
// judged before its size: over a bound it would be refused on its stream
// alone, and the connection would carry on.
func TestH3HeadersAfterTheTrailersAreJudgedOnTheirPlaceFirst(t *testing.T) {
	const maxHeader, maxBody = 1024, 4096
	trailers := appendH3Frame(nil, h3Headers, appendQPACK(nil, []Header{{Name: []byte("x-t"), Value: []byte("v")}}))
	third := func(payload, declared int) []byte {
		b := varint.Append(varint.Append(nil, h3Headers), uint64(declared))
		return append(b, make([]byte, payload)...)
	}
	for _, tc := range []struct {
		name string
		last []byte
		fin  bool
	}{
		{"under the bound", trailers, false},
		{"empty", third(0, 0), false},
		{"whole, over MaxHeaderBytes", third(maxHeader+1, maxHeader+1), false},
		{"declared over MaxHeaderBytes", third(3, maxHeader+1), false},
		{"declared over MaxBodyBytes", third(3, maxBody+1), false},
		{"declared over MaxBodyBytes and cut by FIN", third(3, maxBody+1), true},
	} {
		for name, delivery := range map[string]BodyDelivery{"whole": BodyWhole, "streamed": BodyStreamed} {
			t.Run(tc.name+", bodies "+name, func(t *testing.T) {
				a := testAssembler(Config{MaxHeaderBytes: maxHeader, MaxBodyBytes: maxBody, BodyDelivery: delivery})
				stream := append(append(h3Request("POST", "/x"), trailers...), tc.last...)
				batch, _, failed, err := a.Frames([]quic.Frame{streamFrame(0, stream, tc.fin)})
				if batch.Len() != 0 {
					t.Fatalf("served %d requests", batch.Len())
				}
				if err == nil {
					t.Fatalf("no connection error: the stream alone is refused (%v)", failed)
				}
				connErr(t, err, h3FrameUnexpected)
			})
		}
	}
}
