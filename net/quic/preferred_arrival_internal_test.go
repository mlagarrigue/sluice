package quic

import (
	"bytes"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// RFC 9000 §9.6.2, the moment a client arrives at its server's preferred
// address: it has validated the path and moved, the server may not have.

// dataOnPreferred is a non-probing packet from addr on the socket pref,
// naming sequence 1, the identifier the preferred_address parameter carried.
func dataOnPreferred(t *testing.T, c *Conn, pref *recordingPC, addr net.Addr, size int) {
	t.Helper()
	rxFromNewAddress(c, addr, size, true)
	c.mu.Lock()
	c.rxVia, c.rxLocalCIDSeq = pref, 1
	c.mu.Unlock()
	if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// wantOnPreferred reports a server that does not send to addr from pref
// under cid.
func wantOnPreferred(t *testing.T, c *Conn, pref *recordingPC, addr net.Addr, cid string) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pc != pref || !sameAddr(c.peer, addr) || string(c.dcid) != cid {
		t.Errorf("toward %v from %v under %q, want %v from %v under %q", c.peer, c.pc.LocalAddr(), c.dcid, addr, pref.addr, cid)
	}
}

// §9.6.2: "The server MUST probe on the path toward the client from its
// preferred address." A client that validated that path sends its data there
// and challenges it no more. Its first packet there without a probe known
// starts one: once another path had taken the identifier of the path
// validated, a client with a single spare was never joined there.
func TestDataOnThePreferredSocketStartsTheServersProbe(t *testing.T) {
	a := fakeFuzzAddr("arrive:peerA")
	for name, spend := range map[string]func(*testing.T, *Conn, *recordingPC){
		"a challenge from another address": func(t *testing.T, c *Conn, _ *recordingPC) {
			t.Helper()
			probeFrom(t, c, "arrive:X", 2)
		},
		"a copy of its first packet there": func(t *testing.T, c *Conn, pref *recordingPC) {
			t.Helper()
			dataOnPreferred(t, c, pref, fakeFuzzAddr("arrive:V"), 100)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, pref := answeredOnPreferred(t, "arrive", 2)
			spend(t, c, pref)
			n := len(pref.recorded())
			dataOnPreferred(t, c, pref, a, 1200)
			if got := len(pref.recorded()) - n; got != 0 {
				t.Fatalf("%d datagrams left the preferred socket with no unused identifier", got)
			}
			if got := retiredSeqs(t, c); len(got) != 1 {
				t.Fatalf("identifiers %v retired, want one, for the client to replace", got)
			}
			issueCIDs(t, c, 0, time.Now(), 2)
			for range 3 {
				dataOnPreferred(t, c, pref, a, 1200)
			}
			sent := pref.recorded()[n:]
			if len(sent) != 1 || !sameAddr(sent[0].to, a) || string(sent[0].data[1:9]) != "cli-cid2" || len(sent[0].data) < 1200 {
				t.Fatalf("%d datagrams left the preferred socket on three packets of the client's, want one challenge of 1200 bytes, under cli-cid2", len(sent))
			}
			c.mu.Lock()
			early := c.pc == pref
			c.mu.Unlock()
			if early {
				t.Error("the server moved before its probe was answered")
			}
			answerProbe(t, c, time.Now())
			wantOnPreferred(t, c, pref, a, "cli-cid2")
			c.mu.Lock()
			defer c.mu.Unlock()
			if s := stranded(c); len(s) != 0 {
				t.Errorf("identifiers %v serve no path and were never retired", s)
			}
		})
	}
}

// Data on the preferred socket with no unused identifier left, the last one
// held by an address answered: that address gives it back, or the client, at
// its limit, has nothing to replace and is never joined there (RFC 9000
// §5.1.2).
func TestDataOnThePreferredSocketAsksForTheIdentifierItLacks(t *testing.T) {
	c, pref := answeredOnPreferred(t, "lack", 2)
	x := fakeFuzzAddr("lack:X")
	probeFrom(t, c, x, 2) // the validated path gives its identifier back
	issueCIDs(t, c, 0, time.Now(), 2)
	probeFrom(t, c, x, 2) // answered, under the replacement
	dataOnPreferred(t, c, pref, fakeFuzzAddr("lack:peerA"), 1200)
	if got := retiredSeqs(t, c); !slices.Contains(got, 2) {
		t.Fatalf("identifiers %v retired, want 2 among them", got)
	}
}

// A client that chose a zero-length identifier (RFC 9000 §5.1) has none to
// issue: its data on the preferred socket draws the server's probe all the
// same, and it is joined there.
func TestDataOnThePreferredSocketOfAClientWithNoIdentifier(t *testing.T) {
	c, _ := newMigratableServer(t, "zero")
	c.mu.Lock()
	c.dcid, c.peerCIDs = nil, []peerCID{{seq: 0, used: true}}
	c.mu.Unlock()
	pref, a := &recordingPC{addr: "zero:preferred"}, fakeFuzzAddr("zero:peerA")
	dataOnPreferred(t, c, pref, a, 1200)
	if n := len(pref.recorded()); n != 1 {
		t.Fatalf("%d datagrams left the preferred socket, want the challenge", n)
	}
	answerProbe(t, c, time.Now())
	wantOnPreferred(t, c, pref, a, "")
}

// RFC 9000 §8.1 counts what came from an address toward what may be sent to
// it. A server that followed its client to B, unproven, gains nothing there
// from a datagram of the address the handshake used.
func TestTheHandshakesAddressIsNoCreditForAnother(t *testing.T) {
	c, _ := limited(t, "credit", 4)
	moveTo(t, c, fakeFuzzAddr("credit:B"), 100, time.Now())
	c.admitSource(append([]byte{0x40}, make([]byte, 1199)...), c.handshakePeer)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.amplRecv != 100 {
		t.Errorf("%d bytes credited to B, which sent 100", c.amplRecv)
	}
}

// §9.6.3: the client may reach the preferred address through "a different
// NAT binding". One that changes after the server validated the path comes
// with no unused identifier left to a client with a single spare: the path
// validated gives its own back, and the client is followed to the new one.
func TestANewBindingTowardThePreferredSocketIsFollowed(t *testing.T) {
	c, pref := answeredOnPreferred(t, "binding", 2)
	x := fakeFuzzAddr("binding:X")
	dataOnPreferred(t, c, pref, x, 1200)
	if got := retiredSeqs(t, c); len(got) != 1 {
		t.Fatalf("identifiers %v retired, want one, for the client to replace", got)
	}
	issueCIDs(t, c, 0, time.Now(), 2)
	dataOnPreferred(t, c, pref, x, 1200)
	wantOnPreferred(t, c, pref, x, "cli-cid2")
}

// The probe data starts is bounded like any other: one series of challenges a
// packet, under an identifier of its own each time (§9.5), and within three
// times what an address still unproven has sent (§8.1).
func TestAProbeStartedByDataStaysBounded(t *testing.T) {
	a := fakeFuzzAddr("bounded:peerA")
	t.Run("unanswered", func(t *testing.T) {
		c, main := limited(t, "bounded", 3)
		pref := &recordingPC{addr: "bounded:preferred"}
		series := 1 + pathProbeMaxRetransmits
		for i, cid := range []string{"cli-cid1", "cli-cid2"} {
			dataOnPreferred(t, c, pref, a, 1200)
			runProbeTimers(c, time.Now())
			sent := pref.recorded()
			if want := (i + 1) * series; len(sent) != want {
				t.Fatalf("%d datagrams left the preferred socket after %d packets there, want %d", len(sent), i+1, want)
			}
			for _, w := range sent[i*series:] {
				if got := string(w.data[1:9]); got != cid {
					t.Errorf("a challenge of series %d went under %q, want %q", i+1, got, cid)
				}
			}
		}
		onlyUnder(t, main, a, 0, "peercid0")
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.pc != main || string(c.dcid) != "peercid0" || c.pathUnprovenLocked() {
			t.Errorf("on %v under %q, unproven %v; want the path in use untouched", c.pc.LocalAddr(), c.dcid, c.pathUnprovenLocked())
		}
	})
	t.Run("on an unproven address", func(t *testing.T) {
		c, main := limited(t, "bounded", 3)
		pref, b := &recordingPC{addr: "bounded:preferred"}, fakeFuzzAddr("bounded:B")
		moveTo(t, c, b, 100, time.Now())
		c.mu.Lock()
		c.amplRecv += 100 // the packet below
		c.mu.Unlock()
		dataOnPreferred(t, c, pref, b, 100)
		if n := len(pref.recorded()); n != 0 {
			t.Fatalf("%d datagrams left the preferred socket, want none before the path in use is proven", n)
		}
		runProbeTimers(c, time.Now())
		sent := 0
		for _, w := range append(writesTo(main.recorded(), b), writesTo(pref.recorded(), b)...) {
			sent += len(w.data)
		}
		if sent > 3*200 {
			t.Errorf("%d bytes sent to an unproven address that sent 200", sent)
		}
	})
	t.Run("only by the newest data", func(t *testing.T) {
		c, _ := limited(t, "bounded", 3)
		pref := &recordingPC{addr: "bounded:preferred"}
		arrive := func(frame byte, highest bool) {
			rxFromNewAddress(c, a, 1200, highest)
			c.mu.Lock()
			c.rxVia = pref
			c.mu.Unlock()
			c.maybeMigrate([]Frame{{Type: frame}}, time.Now())
		}
		arrive(framePing, false)
		arrive(framePathResponse, true)
		if n := len(pref.recorded()); n != 0 {
			t.Errorf("%d datagrams left the preferred socket on a late packet and a probing one, want none", n)
		}
	})
}

// A copy of the client's packet that reaches the preferred socket takes
// nothing from the validation of the address the client has just moved to: the
// client never reads the probe it would draw from there, and the server would
// go back to an address the client has left (RFC 9000 §9.3.2). The client's
// next packet there, once its address is proven, starts the probe.
func TestDataOnThePreferredSocketWaitsForThePathInUse(t *testing.T) {
	for _, limit := range []uint64{3, 4} {
		t.Run(strconv.FormatUint(limit, 10), func(t *testing.T) {
			c, main := limited(t, "wait", limit)
			pref, b := &recordingPC{addr: "wait:preferred"}, fakeFuzzAddr("wait:B")
			moveTo(t, c, b, 1200, time.Now())
			c.mu.Lock()
			challenge := c.pathProbe.data
			c.mu.Unlock()
			dataOnPreferred(t, c, pref, b, 1200)
			if err := c.frames(spaceApplication, pathResponse(challenge), time.Now()); err != nil {
				t.Fatal(err)
			}
			runProbeTimers(c, time.Now())
			c.mu.Lock()
			if c.pc != main || !sameAddr(c.peer, b) || c.pathUnprovenLocked() {
				t.Errorf("toward %v from %v, unproven %v; want %v, which answered", c.peer, c.pc.LocalAddr(), c.pathUnprovenLocked(), b)
			}
			c.mu.Unlock()
			if n := len(pref.recorded()); n != 0 {
				t.Errorf("%d datagrams left the preferred socket before the path in use was proven", n)
			}
			dataOnPreferred(t, c, pref, b, 1200)
			if n := len(pref.recorded()); n != 1 {
				t.Errorf("%d datagrams left the preferred socket on the client's next packet there, want the challenge", n)
			}
		})
	}
}

// §9.6.2: once moved, "the server begins sending non-probing packets to the
// client exclusively from its preferred IP address". What still arrives on
// the socket of the handshake starts no probe from there.
func TestDataOnTheSocketLeftStartsNoProbe(t *testing.T) {
	c, pref := answeredOnPreferred(t, "back", 4)
	a := fakeFuzzAddr("back:peerA")
	main := c.handshakePC.(*recordingPC)
	dataOnPreferred(t, c, pref, a, 1200)
	wantOnPreferred(t, c, pref, a, "cli-cid1")
	n := len(main.recorded())
	dataOnPreferred(t, c, main, a, 1200)
	if got := len(main.recorded()) - n; got != 0 {
		t.Errorf("%d datagrams left the socket of the handshake, want none", got)
	}
	wantOnPreferred(t, c, pref, a, "cli-cid1")
}

// A challenge there is answered (§8.2.2), and alone: answered in turn, a
// challenge of the server's own from that socket would take it back there at
// the client's next data.
func TestAChallengeOnTheSocketLeftIsAnsweredAlone(t *testing.T) {
	c, pref := answeredOnPreferred(t, "left", 4)
	a := fakeFuzzAddr("left:peerA")
	main := c.handshakePC.(*recordingPC)
	dataOnPreferred(t, c, pref, a, 1200)
	wantOnPreferred(t, c, pref, a, "cli-cid1")

	c.mu.Lock()
	c.rxFrom, c.rxVia, c.rxDatagramLen, c.rxHighest = c.peer, main, 1200, true
	c.mu.Unlock()
	n := len(main.recorded())
	if err := c.frames(spaceApplication, append(varint.Append(nil, framePathChallenge), 8, 7, 6, 5, 4, 3, 2, 1), time.Now()); err != nil {
		t.Fatal(err)
	}
	sent := main.recorded()[n:]
	if len(sent) != 1 || string(sent[0].data[1:9]) == "cli-cid1" {
		t.Fatalf("%d datagrams left the socket of the handshake for the challenge, want one, under another identifier than the path in use's", len(sent))
	}
	if f := openShort(t, sent[0].data, 8); len(f) != 1 || f[0].Type != framePathResponse {
		t.Errorf("the answer carries %+v, want the PATH_RESPONSE alone", f)
	}
	dataOnPreferred(t, c, main, a, 1200)
	wantOnPreferred(t, c, pref, a, "cli-cid1")
}

// RFC 9000 §13.3: "PATH_CHALLENGE frames include a different payload each
// time they are sent". The challenge a server puts beside its answer is no
// exception, when the client repeats the one it answers: toward a client's
// new address, or from the preferred socket.
func TestAChallengeSentAgainBesideAnAnswerHasNewData(t *testing.T) {
	for _, tc := range []struct {
		name string
		move func(c *Conn, pref *recordingPC) (from *recordingPC)
	}{
		{"toward a new address", func(c *Conn, _ *recordingPC) *recordingPC {
			c.rxFrom, c.rxVia = fakeFuzzAddr("again:peerB"), nil
			return c.pc.(*recordingPC)
		}},
		{"from the preferred socket", func(c *Conn, pref *recordingPC) *recordingPC {
			c.rxFrom, c.rxVia = c.peer, pref
			return pref
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := limited(t, "again", 4)
			c.mu.Lock()
			from := tc.move(c, &recordingPC{addr: fakeFuzzAddr("again:preferred")})
			c.rxDatagramLen, c.rxHighest = 1200, true
			c.mu.Unlock()
			var data [][]byte
			for i := range byte(2) {
				before := len(from.recorded())
				if err := c.frames(spaceApplication, append(varint.Append(nil, framePathChallenge), 8, 7, 6, 5, 4, 3, 2, i), time.Now()); err != nil {
					t.Fatal(err)
				}
				for _, w := range from.recorded()[before:] {
					for _, f := range openShort(t, w.data, 8) {
						if f.Type == framePathChallenge {
							data = append(data, f.Data)
						}
					}
				}
			}
			if len(data) != 2 {
				t.Fatalf("setup: %d challenges beside the two answers, want two", len(data))
			}
			if bytes.Equal(data[0], data[1]) {
				t.Errorf("the second challenge repeats the data of the first, %x", data[0])
			}
		})
	}
}
