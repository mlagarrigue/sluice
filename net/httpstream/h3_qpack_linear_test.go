package httpstream

import (
	"bytes"
	"testing"
	"time"
)

// A delivery of n one-byte instructions — Set Dynamic Table Capacity 0 on the
// encoder stream, Stream Cancellation on the decoder stream, both legal — is
// walked once and compacted once. Moving the rest of the buffer to its front
// at each instruction would cost O(n²), 12.7 ms for 64 KiB: sixteen times the
// bytes must cost well under the 256 times of such a walk.
func TestQPACKInstructionStreamsAreLinear(t *testing.T) {
	a := testAssembler(Config{})
	for _, tc := range []struct {
		name    string
		insn    byte
		consume func([]byte) ([]byte, error)
	}{
		{"encoder", 0x20, a.encoderInstructions},
		{"decoder", 0x40, a.decoderInstructions},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The cost of one delivery of n bytes, timed over as many
			// deliveries as fill 20 ms of the clock: Windows reads the
			// monotonic clock at the system timer's resolution, half a
			// millisecond or coarser, where one 4 KiB delivery takes
			// microseconds and timed alone reads zero.
			cost := func(n int) time.Duration {
				src := bytes.Repeat([]byte{tc.insn}, n)
				rounds := 0
				start := time.Now()
				for rounds == 0 || time.Since(start) < 20*time.Millisecond {
					rest, err := tc.consume(append([]byte(nil), src...))
					if err != nil {
						t.Fatal(err)
					}
					if len(rest) != 0 {
						t.Fatalf("%d bytes left after %d whole instructions", len(rest), n)
					}
					rounds++
				}
				return time.Since(start) / time.Duration(rounds)
			}
			// The least of three timings of each size, the sizes in turn. A
			// machine busy elsewhere can slow every timing of one size, so a
			// ratio over the bound is timed again: the least cost of a
			// quadratic walk stays quadratic however often it is timed.
			small, large := time.Duration(1<<63-1), time.Duration(1<<63-1)
			ratio := func() float64 { return float64(large) / float64(small) }
			for i := 0; i < 3 || (i < 50 && ratio() > 64); i++ {
				small, large = min(small, cost(4<<10)), min(large, cost(64<<10))
			}
			if ratio := ratio(); ratio > 64 {
				t.Errorf("64 KiB of instructions cost %v, 4 KiB %v: %.0f×, want linear (16×, under 64×)", large, small, ratio)
			}
		})
	}
}
