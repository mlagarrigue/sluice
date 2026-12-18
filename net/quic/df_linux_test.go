//go:build linux

package quic

import (
	"net"
	"syscall"
	"testing"
)

// RFC 9000 §14: "In IPv4, the DF bit MUST be set if possible." A bare
// net.ListenPacket socket handed to the transport carries the kernel's
// default; building a connection on it must leave it with the option
// udp.Configure sets — PROBE, the choice udp/configure_linux.go explains —
// without the caller having to know the option exists.
func TestConnSetsDontFragmentOnABareSocket(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	uc := pc.(*net.UDPConn)
	if got := readSockopt(t, uc, syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER); got == syscall.IP_PMTUDISC_PROBE {
		t.Fatalf("fresh socket already has IP_MTU_DISCOVER=PROBE; this test cannot tell the transport's doing from the default")
	}
	c := assembleConn(pc, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4433}, []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	if got := readSockopt(t, uc, syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER); got != syscall.IP_PMTUDISC_PROBE {
		t.Errorf("IP_MTU_DISCOVER = %d after building a connection on a bare socket, want %d (PROBE: Don't Fragment set, §14)", got, syscall.IP_PMTUDISC_PROBE)
	}
}

// A socket handed to Rebind is a bare one as much as the first was: it
// must leave with Don't Fragment set too, or the search on the new path
// probes sizes a router may fragment (RFC 8899 §3).
func TestRebindSetsDontFragmentOnTheNewSocket(t *testing.T) {
	client, _, _ := pmtuPair(t, 1500)
	second, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if got := readSockopt(t, second, syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER); got == syscall.IP_PMTUDISC_PROBE {
		t.Fatalf("fresh socket already has IP_MTU_DISCOVER=PROBE; this test cannot tell the transport's doing from the default")
	}
	var rebindErr error
	waitFor(t, "the client to confirm the handshake and rebind", func() bool {
		rebindErr = client.Rebind(second)
		return rebindErr == nil
	})
	if got := readSockopt(t, second, syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER); got != syscall.IP_PMTUDISC_PROBE {
		t.Errorf("IP_MTU_DISCOVER = %d on the rebound socket, want %d (PROBE: Don't Fragment set)", got, syscall.IP_PMTUDISC_PROBE)
	}
	client.mu.Lock()
	fragmentable := client.fragmentable
	client.mu.Unlock()
	if fragmentable {
		t.Error("the rebound socket took DF, yet the connection reads it as fragmentable")
	}
}

// dfSocket reports false only for a socket it configures and could not:
// here a closed one. A socket of another type is the caller's and reports
// true, configured as the caller chose.
func TestDFSocketReportsWhatItCouldNotSet(t *testing.T) {
	open, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	closed, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	if !dfSocket(open) {
		t.Error("dfSocket(open UDP socket) = false, want true")
	}
	if dfSocket(closed) {
		t.Error("dfSocket(closed UDP socket) = true, want false: the option was never set")
	}
	if !dfSocket(newMTUPC(t, 1500)) {
		t.Error("dfSocket(a caller's wrapper) = false, want true")
	}
}

// readSockopt reads an integer socket option back from c.
func readSockopt(t *testing.T, c *net.UDPConn, level, opt int) int {
	t.Helper()
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var v int
	var opErr error
	if err := rc.Control(func(fd uintptr) {
		v, opErr = syscall.GetsockoptInt(int(fd), level, opt)
	}); err != nil {
		t.Fatal(err)
	}
	if opErr != nil {
		t.Fatalf("getsockopt(%d,%d): %v", level, opt, opErr)
	}
	return v
}

// A Listener configures its sockets once, when it opens: a connection it
// admits asks the kernel for nothing, on the main socket or the preferred
// one, and neither does a path change after, which a client's migration or
// its move to the preferred address makes — resetPathStateLocked is the bill
// every such change pays. Each option taken off after NewListener would be
// back with the next Initial otherwise, several system calls for one forged
// datagram, and with every path a client opens.
func TestAnAdmittedConnectionLeavesTheSocketAsItIs(t *testing.T) {
	main, pref := loopbackSocket(t), loopbackSocket(t)
	l, err := NewListener(main, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{Advanced: AdvancedListenerConfig{PreferredSocket: pref}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	sockets := []*net.UDPConn{main, pref}
	opts := []struct {
		name     string
		opt, off int
	}{
		{"IP_MTU_DISCOVER", syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_DONT},
		{"IP_RECVTOS", syscall.IP_RECVTOS, 0},
	}
	for i, uc := range sockets {
		for _, o := range opts {
			if readSockopt(t, uc, syscall.IPPROTO_IP, o.opt) == o.off {
				t.Fatalf("control: socket %d has no %s once the listener is open", i, o.name)
			}
			writeSockopt(t, uc, syscall.IPPROTO_IP, o.opt, o.off)
		}
	}
	leftAlone := func(when string) {
		t.Helper()
		for i, uc := range sockets {
			for _, o := range opts {
				if got := readSockopt(t, uc, syscall.IPPROTO_IP, o.opt); got != o.off {
					t.Errorf("socket %d: %s = %d after %s, want %d, left alone", i, o.name, got, when, o.off)
				}
			}
		}
	}
	for i, uc := range sockets {
		id := []byte{'a', 'd', 'm', 'i', 't', 't', 'e', byte(i)}
		l.dispatch(sealedClientInitial(t, id, id), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000 + i}, uc, 0)
		l.mu.Lock()
		c := l.byDCID[string(id)]
		l.mu.Unlock()
		if c == nil {
			t.Fatalf("setup: the Initial on socket %d was not admitted", i)
		}
		c.mu.Lock()
		marks, fragmentable := c.ecnRecv, c.fragmentable
		c.mu.Unlock()
		if !marks || fragmentable {
			t.Errorf("socket %d: the connection reads ECN %v, fragmentable %v; want what configuring it gave, true and false", i, marks, fragmentable)
		}
		leftAlone("an admission")

		// The socket stays: the handshake goroutine reads c.pc unlocked, as
		// nothing moves a connection before it is confirmed (§9), and the
		// bill is the same on whichever socket the path lands.
		c.mu.Lock()
		c.resetPathStateLocked()
		marks, fragmentable = c.ecnRecv, c.fragmentable
		c.mu.Unlock()
		if !marks || fragmentable {
			t.Errorf("socket %d: after a path change the connection reads ECN %v, fragmentable %v; want what configuring it gave, true and false", i, marks, fragmentable)
		}
		leftAlone("a path change")
	}
}

// writeSockopt sets an integer socket option of c.
func writeSockopt(t *testing.T, c *net.UDPConn, level, opt, v int) {
	t.Helper()
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var opErr error
	if err := rc.Control(func(fd uintptr) { opErr = syscall.SetsockoptInt(int(fd), level, opt, v) }); err != nil {
		t.Fatal(err)
	}
	if opErr != nil {
		t.Fatalf("setsockopt(%d,%d): %v", level, opt, opErr)
	}
}
