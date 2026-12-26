package quic

import (
	"context"
	"errors"
	"net"
	"testing"
)

// A typed nil socket — (*net.UDPConn)(nil) — passes an interface nil check
// and would fail at its first read or write, out of the caller's reach: every
// entry point that requires a socket refuses it up front.
func TestATypedNilSocketIsRefusedByEveryEntryPoint(t *testing.T) {
	var pc *net.UDPConn
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	client := newConn(&recordingPC{addr: fakeFuzzAddr("nil:cself")}, fakeFuzzAddr("nil:cpeer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer client.Close()
	entries := map[string]func() error{
		"NewListener": func() error {
			_, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{})
			return err
		},
		"Dial": func() error {
			_, err := Dial(context.Background(), pc, addr, ClientTLSForTest(), DefaultConfig())
			return err
		},
		"DialEarly": func() error {
			_, err := DialEarly(context.Background(), pc, addr, ClientTLSForTest(), DefaultConfig())
			return err
		},
		"Rebind": func() error { return client.Rebind(pc) },
	}
	for name, call := range entries {
		t.Run(name, func(t *testing.T) {
			if err := call(); !errors.Is(err, ErrQUIC) {
				t.Errorf("%s with a typed nil socket = %v, want an error matching ErrQUIC", name, err)
			}
		})
	}
}
