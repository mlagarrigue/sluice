package quic

import (
	"net"
	"testing"
)

// TestOptionsOfAnswersForTheSocketThePacketCameThrough holds that a listener
// with a preferred address reports, for each socket, what configuring that
// socket gave: the main socket's options for the main one, the preferred
// socket's for the preferred one, and the preferred socket's again when it
// arrives wrapped in the sourcedConn that answers from the packet's address.
func TestOptionsOfAnswersForTheSocketThePacketCameThrough(t *testing.T) {
	mainPC := listenLoopback(t)
	pref := listenLoopback(t)
	l := &Listener{
		pc:               mainPC,
		preferred:        pref,
		options:          socketOptions{ecn: true},
		preferredOptions: socketOptions{fragmentable: true},
	}
	for _, tc := range []struct {
		name string
		via  net.PacketConn
		want socketOptions
	}{
		{"main", mainPC, l.options},
		{"preferred", pref, l.preferredOptions},
		{"preferred wrapped", &sourcedConn{UDPConn: pref}, l.preferredOptions},
		{"main wrapped", &sourcedConn{UDPConn: mainPC}, l.options},
	} {
		if got := l.optionsOf(tc.via); got != tc.want {
			t.Errorf("optionsOf(%s) = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func listenLoopback(t *testing.T) *net.UDPConn {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc
}
