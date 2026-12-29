package quic

import (
	"net"
	"net/netip"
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

// fakeAddrSocket is a socket whose bound address is the one given: the
// refusals of the announcement read that address alone, and no packet moves.
type fakeAddrSocket struct {
	net.PacketConn
	addr net.Addr
}

func (s fakeAddrSocket) LocalAddr() net.Addr { return s.addr }

// The refusals NewListener makes of the preferred address read the
// configuration and the address PreferredSocket is bound to, nothing of the
// other arguments: Validate gives them, with NewListener's words, so a
// configuration it takes does not fail later on one of them.
func TestValidateRefusesThePreferredAnnouncementsNewListenerRefuses(t *testing.T) {
	loop := netip.MustParseAddr("127.0.0.1")
	for _, tc := range []struct {
		name string
		addr net.Addr
		ip4  netip.Addr
	}{
		{"a socket that is not UDP", &net.UnixAddr{Name: "x", Net: "unixgram"}, netip.Addr{}},
		{"bound to the unspecified address, nothing announced", &net.UDPAddr{IP: net.IPv4zero, Port: 4433}, netip.Addr{}},
		{"an address the socket is not bound to", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 4433}, loop},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ListenerConfig{Advanced: AdvancedListenerConfig{
				PreferredSocket: fakeAddrSocket{addr: tc.addr}, PreferredIPv4: tc.ip4,
			}}
			err := cfg.Validate()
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

// A preferred socket that names its address is no refusal for Validate.
func TestValidateTakesAPreferredSocketThatAnnouncesItsAddress(t *testing.T) {
	for _, cfg := range []AdvancedListenerConfig{
		{PreferredSocket: fakeAddrSocket{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4433}}},
		{PreferredSocket: fakeAddrSocket{addr: &net.UDPAddr{IP: net.IPv4zero, Port: 4433}}, PreferredIPv4: netip.MustParseAddr("192.0.2.1")},
	} {
		if err := (ListenerConfig{Advanced: cfg}).Validate(); err != nil {
			t.Errorf("Validate() = %v, want nil", err)
		}
	}
}
