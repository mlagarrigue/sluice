package quic

import (
	"net"
	"strings"
	"testing"
)

// uncomparableSocket is a net.PacketConn that == cannot compare: a struct
// holding a slice, passed by value.
type uncomparableSocket struct {
	net.PacketConn
	_ []int
}

// ListenerConfig.Validate reports what NewListener would refuse in c alone,
// and a PreferredSocket the package cannot hold — one that == cannot compare,
// or a typed nil — is refused on the configuration alone. NewListener and
// Validate refuse it through the same check, with the same words.
func TestValidateRefusesThePreferredSocketsNewListenerRefuses(t *testing.T) {
	var none *net.UDPConn
	for _, tc := range []struct {
		name   string
		socket net.PacketConn
		refuse bool
	}{
		{"none given", nil, false},
		{"typed nil", none, true},
		{"not comparable", uncomparableSocket{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ListenerConfig{Advanced: AdvancedListenerConfig{PreferredSocket: tc.socket}}
			err := cfg.Validate()
			if !tc.refuse {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "PreferredSocket") {
				t.Fatalf("Validate() = %v, want a refusal naming PreferredSocket", err)
			}

			main, perr := net.ListenPacket("udp", "127.0.0.1:0")
			if perr != nil {
				t.Fatal(perr)
			}
			defer main.Close()
			l, nerr := NewListener(main, ServerTLSForTest(t), DefaultConfig(), cfg)
			if nerr == nil {
				_ = l.Close()
				t.Fatal("NewListener took the configuration Validate refuses")
			}
			if nerr.Error() != err.Error() {
				t.Errorf("NewListener says %q, Validate says %q; one check, one message", nerr, err)
			}
		})
	}
}
