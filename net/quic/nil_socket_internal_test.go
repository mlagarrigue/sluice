package quic

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// A nil main socket is refused where the caller can see it. Unrefused, the
// first read or write through the nil interface panics: in the Listener's
// read goroutine and in DialEarly's handshake goroutine, where it takes the
// process down out of any caller's reach, and in Dial's own.
func TestNilMainSocketIsRefusedWithErrQUIC(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4433}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	calls := map[string]func() error{
		"NewListener": func() error {
			_, err := NewListener(nil, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{})
			return err
		},
		"Dial": func() error {
			c, err := Dial(ctx, nil, addr, ClientTLSForTest(), DefaultConfig())
			if c != nil {
				c.Close()
			}
			return err
		},
		"DialEarly": func() error {
			c, err := DialEarly(ctx, nil, addr, ClientTLSForTest(), DefaultConfig())
			if c != nil {
				c.Close()
			}
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			err := call()
			if !errors.Is(err, ErrQUIC) {
				t.Fatalf("%s(nil socket) = %v, want an error matching ErrQUIC", name, err)
			}
		})
	}
}
