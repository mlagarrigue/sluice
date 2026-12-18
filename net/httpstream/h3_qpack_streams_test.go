package httpstream

import (
	"testing"

	"github.com/mlagarrigue/sluice/net/quic"
)

// RFC 9204 §4.1.1 and §7.4: a table capacity whose integer runs past 62 bits
// is an error of the encoder stream. The same octets short of their last are
// an integer still arriving.
func TestH3AWideCapacityOnTheEncoderStreamIsItsOwnError(t *testing.T) {
	// 001xxxxx with its prefix full, then octets that sum to 2^62.
	wide := []byte{0x3f, 0xe1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f}
	_, _, _, err := testAssembler(Config{}).Frames([]quic.Frame{streamFrame(2, uniOpen(h3StreamQPACKEncode, wide...), false)})
	connErr(t, err, qpackEncoderStreamError)

	short := wide[:len(wide)-1]
	if _, _, _, err := testAssembler(Config{}).Frames([]quic.Frame{streamFrame(2, uniOpen(h3StreamQPACKEncode, short...), false)}); err != nil {
		t.Errorf("an integer still arriving was refused: %v", err)
	}
}

// RFC 9204 §4.2: either QPACK stream closed, by its end or by a reset, is
// H3_CLOSED_CRITICAL_STREAM.
func TestH3AClosedQPACKStreamIsACriticalStreamClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  uint64
		last quic.Frame
	}{
		{"the decoder stream ended", h3StreamQPACKDecode, streamFrame(6, nil, true)},
		{"the decoder stream reset", h3StreamQPACKDecode, resetFrame(6)},
		{"the encoder stream reset", h3StreamQPACKEncode, resetFrame(6)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := testAssembler(Config{})
			if _, _, _, err := a.Frames([]quic.Frame{streamFrame(6, uniOpen(tc.typ), false)}); err != nil {
				t.Fatalf("opening the stream: %v", err)
			}
			_, _, _, err := a.Frames([]quic.Frame{tc.last})
			connErr(t, err, h3ClosedCriticalStream)
		})
	}
}
