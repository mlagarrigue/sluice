//go:build !386 && !arm && !mips && !mipsle

package httpstream

import (
	"math"
	"strings"
	"testing"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// The cases of this file state values past 2^31-1, which an int cannot hold
// on a 32-bit target: written in the files they belong to, they kept the
// package's tests from compiling there, and with them the tests that must run
// on a 32-bit int.

// An HTTP/2 window over 2^31-1 is refused at start (RFC 9113 §6.5.2).
func TestConfigRefusesAWindowPastItsWireBound(t *testing.T) {
	assertConfigRefused(t, "Advanced.InitialWindowSize", "2147483648",
		Config{Advanced: AdvancedConfig{InitialWindowSize: maxWindow + 1}})
}

// A 3 GB upload under a 4 GiB bound is served: refused as malformed past
// 2^31, it was answered 400.
func TestH2LengthPastTwoToTheThirtyOneIsJudgedByTheBodyBound(t *testing.T) {
	if got := h2LengthStatus(t, Config{MaxStreamedBodyBytes: 1 << 32}, "3000000000"); got != 200 {
		t.Errorf("h2 MaxStreamedBodyBytes 4 GiB, 3e9: %d, want 200", got)
	}
}

// A field HTTP/2 announces in a 32-bit SETTINGS value (RFC 9113 §6.5.1) is
// refused past what that value can say, where 2^32 was announced as 0 and
// 2^32+1 as 1.
func TestValidateRefusesBoundsPastAThirtyTwoBitSetting(t *testing.T) {
	for i, tc := range []struct {
		field string
		cfg   Config
	}{
		{"Config.MaxHeaderBytes", Config{MaxHeaderBytes: 1 << 33}},
		{"Config.MaxConcurrentStreams", Config{MaxConcurrentStreams: 1 << 33}},
		{"Config.MaxConcurrentStreams", Config{MaxConcurrentStreams: 1 << 32}},
		{"Config.MaxConcurrentStreams", Config{MaxConcurrentStreams: 1<<32 + 1}},
	} {
		if err := tc.cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("case %d: Validate = %v, want an error naming %s", i, err, tc.field)
		}
	}
}

// The connection window QUICConfig derives from MaxBodyBytes stops at
// 2^62-1, the most a transport parameter carries (RFC 9000 §16): at the
// largest MaxBodyBytes Config admits, four of them overflow the parameter —
// and the machine word — and the parameters returned would be refused by the
// transport they were made for.
func TestQUICConfigHoldsTheConnectionWindowToAVarint(t *testing.T) {
	for _, delivery := range []BodyDelivery{BodyWhole, BodyStreamed} {
		p := mustQUICConfig(Config{MaxBodyBytes: math.MaxInt / 4, MaxHeaderBytes: 1 << 20, BodyDelivery: delivery})
		if p.InitialMaxData != varint.Max {
			t.Errorf("BodyDelivery %d: InitialMaxData = %d, want %d", delivery, p.InitialMaxData, uint64(varint.Max))
		}
		if err := p.Validate(); err != nil {
			t.Errorf("BodyDelivery %d: the parameters QUICConfig returned are refused: %v", delivery, err)
		}
	}
}
