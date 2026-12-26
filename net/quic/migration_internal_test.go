package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// Tests for connection-identifier rotation (RFC 9000 §5.1) and server-side
// passive migration (§9): the synthetic ones drive a Conn's frame handlers
// directly, the way quic_scenarios_test.go does; the end-to-end ones run a
// real handshake over loopback UDP, the way the listener tests do.

// ncidFrame encodes one NEW_CONNECTION_ID frame as a peer would send it.
func ncidFrame(seq, retire uint64, cid, token []byte) []byte {
	b := varint.Append(nil, frameNewConnectionID)
	b = varint.Append(b, seq)
	b = varint.Append(b, retire)
	b = append(b, byte(len(cid)))
	b = append(b, cid...)
	b = append(b, token...)
	return b
}

// controlFrames parses what a connection has queued on its control buffer.
func controlFrames(t *testing.T, c *Conn) []Frame {
	t.Helper()
	c.mu.Lock()
	raw := append([]byte(nil), c.control...)
	c.mu.Unlock()
	frames, err := parseFrames(nil, raw)
	if err != nil {
		t.Fatalf("the control queue does not parse: %v", err)
	}
	return frames
}

// testRegistrar is a cidRegistrar with nothing but the table — what a
// Listener provides, minus the Listener.
type testRegistrar struct {
	mu    sync.Mutex
	table map[string]*Conn
}

func newTestRegistrar() *testRegistrar {
	return &testRegistrar{table: make(map[string]*Conn)}
}

func (r *testRegistrar) resetTokenFor(cid []byte) [16]byte {
	var t [16]byte
	copy(t[:], cid) // deterministic and distinct per identifier; enough for tests
	t[15] = 0xeb
	return t
}

func (r *testRegistrar) peerTokenAdded(*Conn, [16]byte) {}

func (r *testRegistrar) peerTokenRetired(*Conn, [16]byte) {}

func (r *testRegistrar) addLocalCID(c *Conn) ([]byte, error) {
	cid, err := randomID(listenerCIDLen)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.table[string(cid)] = c
	r.mu.Unlock()
	return cid, nil
}

func (r *testRegistrar) removeLocalCID(cid []byte) {
	r.mu.Lock()
	delete(r.table, string(cid))
	r.mu.Unlock()
}

func (r *testRegistrar) has(cid []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.table[string(cid)]
	return ok
}

// recordingPC captures every outgoing datagram and its destination — the
// observable a path-selection test needs — and swallows nothing else.
type recordingPC struct {
	mu     sync.Mutex
	writes []recordedWrite
	addr   fakeFuzzAddr
}

type recordedWrite struct {
	data []byte
	to   net.Addr
}

func (r *recordingPC) WriteTo(p []byte, addr net.Addr) (int, error) {
	r.mu.Lock()
	r.writes = append(r.writes, recordedWrite{data: append([]byte(nil), p...), to: addr})
	r.mu.Unlock()
	return len(p), nil
}

func (r *recordingPC) recorded() []recordedWrite {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedWrite(nil), r.writes...)
}

func (r *recordingPC) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
func (r *recordingPC) Close() error                             { return nil }
func (r *recordingPC) LocalAddr() net.Addr                      { return r.addr }
func (r *recordingPC) SetDeadline(t time.Time) error            { return nil }
func (r *recordingPC) SetReadDeadline(t time.Time) error        { return nil }
func (r *recordingPC) SetWriteDeadline(t time.Time) error       { return nil }

// installAppSealer gives a bare test Conn something to seal 1-RTT packets
// with, the same trick conformance_internal_test.go uses.
func installAppSealer(t *testing.T, c *Conn) {
	t.Helper()
	sec, err := initialSecrets([]byte("appkeys0"))
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := newPacketSealer(sec.Client)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.spaces[spaceApplication].sealer = sealer
	c.mu.Unlock()
}

// wantViolation asserts an error is a *transportError with the given code.
func wantViolation(t *testing.T, err error, code uint64, what string) {
	t.Helper()
	te := &transportError{}
	if !errors.As(err, &te) || te.code != code {
		t.Fatalf("%s returned %v, want transport error %#x", what, err, code)
	}
}

// --- A. Local identifier issuance -----------------------------------------

// A connection with a registrar tops its identifiers up to min(the peer's
// active_connection_id_limit, its own) once confirmed, numbering from 1 with
// Retire Prior To 0, and queues each as a retransmittable NEW_CONNECTION_ID.
func TestIssuanceTopsUpToTheLimit(t *testing.T) {
	for _, tc := range []struct {
		name       string
		own, peers uint64
		want       int // active local identifiers, sequence 0 included
	}{
		{"the peer invites more than this end keeps", 4, 8, 4},
		{"both ends at 6", 6, 6, 6},
		{"the peer keeps fewer than this end allows", 6, 3, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := newTestRegistrar()
			params := DefaultConfig()
			params.ActiveConnIDLimit = tc.own
			c := newConn(&fuzzSink{addr: "issue:self"}, fakeFuzzAddr("issue:peer"),
				[]byte("peercid0"), []byte("selfcid0"), false, params)
			defer c.Close()

			c.mu.Lock()
			c.registrar = reg
			c.handshakeConfirmed = true
			c.hasPeerParams = true
			c.peerParams.ActiveConnIDLimit = tc.peers
			c.issueLocalCIDsLocked()
			locals := len(c.localCIDs)
			nextSeq := c.nextLocalSeq
			c.mu.Unlock()

			if locals != tc.want {
				t.Fatalf("%d active local identifiers, want %d", locals, tc.want)
			}
			if nextSeq != uint64(tc.want) {
				t.Errorf("nextLocalSeq = %d, want %d (sequences 1..%d issued)", nextSeq, tc.want, tc.want-1)
			}
			var issued int
			for _, f := range controlFrames(t, c) {
				if f.Type != frameNewConnectionID {
					continue
				}
				issued++
				if f.offset != 0 {
					t.Errorf("sequence %d was issued with Retire Prior To %d, want 0", f.value, f.offset)
				}
				if cid := f.Data[:len(f.Data)-16]; !reg.has(cid) {
					t.Errorf("sequence %d's identifier is not registered for routing", f.value)
				}
			}
			if issued != tc.want-1 {
				t.Errorf("%d NEW_CONNECTION_ID frames queued, want %d", issued, tc.want-1)
			}
		})
	}
}

// §19.16's two violations, and the legal retirement between them: a retired
// identifier leaves the routing table and a replacement is issued so the
// active count holds — sequence 0 included, once alternatives exist.
func TestRetireConnectionIDHandling(t *testing.T) {
	reg := newTestRegistrar()
	c := newConn(&fuzzSink{addr: "retire:self"}, fakeFuzzAddr("retire:peer"),
		[]byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	c.registrar = reg
	c.handshakeConfirmed = true
	c.hasPeerParams = true
	c.peerParams.ActiveConnIDLimit = 4
	c.issueLocalCIDsLocked()
	c.flushControlLocked() // 1..3 leave: the peer may retire them
	var seq1CID []byte
	for _, e := range c.localCIDs {
		if e.seq == 1 {
			seq1CID = e.cid
		}
	}
	c.mu.Unlock()

	// A sequence this end never issued.
	err := c.frames(spaceApplication, appendFrame(nil, frameRetireConnectionID, 9), time.Now())
	wantViolation(t, err, transportProtocolViolation, "retiring a never-issued sequence")

	// The identifier the frame's own packet arrived under.
	c.mu.Lock()
	c.rxLocalCIDSeq = 2
	c.mu.Unlock()
	err = c.frames(spaceApplication, appendFrame(nil, frameRetireConnectionID, 2), time.Now())
	wantViolation(t, err, transportProtocolViolation, "retiring the arrival identifier")

	// Legal: retire sequence 1 (the packet arrived under 2) — replaced,
	// count kept, routing updated.
	if err := c.frames(spaceApplication, appendFrame(nil, frameRetireConnectionID, 1), time.Now()); err != nil {
		t.Fatalf("a legal retirement failed: %v", err)
	}
	c.mu.Lock()
	locals := len(c.localCIDs)
	var has1, has4 bool
	for _, e := range c.localCIDs {
		if e.seq == 1 {
			has1 = true
		}
		if e.seq == 4 {
			has4 = true
		}
	}
	c.mu.Unlock()
	if locals != 4 || has1 || !has4 {
		t.Errorf("after retiring 1: %d active, seq1=%v seq4=%v — want 4 active, 1 gone, 4 issued", locals, has1, has4)
	}
	if reg.has(seq1CID) {
		t.Error("the retired identifier still routes")
	}

	// Legal too: retiring sequence 0 once alternatives exist.
	if err := c.frames(spaceApplication, appendFrame(nil, frameRetireConnectionID, 0), time.Now()); err != nil {
		t.Fatalf("retiring sequence 0 with alternatives available failed: %v", err)
	}
	c.mu.Lock()
	for _, e := range c.localCIDs {
		if e.seq == 0 {
			t.Error("sequence 0 is still active after being retired")
		}
	}
	c.mu.Unlock()

	// A duplicate retirement is a retransmission, not a violation.
	if err := c.frames(spaceApplication, appendFrame(nil, frameRetireConnectionID, 1), time.Now()); err != nil {
		t.Fatalf("a duplicate retirement failed: %v", err)
	}
}

// A connection without a registrar never issued anything, so the only
// retirable sequence is 0 — the identifier in use, which stays forbidden.
func TestRetireOnAConnectionThatIssuedNothing(t *testing.T) {
	c := newConn(&fuzzSink{addr: "bare:self"}, fakeFuzzAddr("bare:peer"),
		[]byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	err := c.frames(spaceApplication, appendFrame(nil, frameRetireConnectionID, 0), time.Now())
	wantViolation(t, err, transportProtocolViolation, "retiring sequence 0 on a single-identifier connection")
	err = c.frames(spaceApplication, appendFrame(nil, frameRetireConnectionID, 3), time.Now())
	wantViolation(t, err, transportProtocolViolation, "retiring a sequence never issued")
}

// A spare is any active identifier the peer has not sent under. lsquic
// moves to the newest first: with 1 and 2 still unused, a packet under 3
// forces no retirement — one sent then retired the identifier of the path
// lsquic was leaving, and its own retirement of it failed an assertion.
func TestAPeerOnTheNewestIdentifierStillHasSpares(t *testing.T) {
	self := &recordingPC{addr: fakeFuzzAddr("newest:self")}
	c, peer := newKeyedConnOn(t, self, &recordingPC{addr: fakeFuzzAddr("newest:peer")})
	c.mu.Lock()
	c.registrar = newTestRegistrar()
	c.hasPeerParams = true
	c.peerParams.ActiveConnIDLimit = 4
	c.issueLocalCIDsLocked()
	c.control, c.controlNewCIDs = nil, nil
	var seq3 []byte
	for _, e := range c.localCIDs {
		if e.seq == 3 {
			seq3 = e.cid
		}
	}
	c.mu.Unlock()
	if seq3 == nil {
		t.Fatal("no sequence 3 issued under a limit of 4")
	}
	ping := append([]byte{framePing}, make([]byte, 40)...)
	if err := c.receive(shortPacket(t, peer, 0, seq3, 0, ping), c.peer); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.localRetirePrior != 0 || c.nextLocalSeq != 4 {
		t.Errorf("Retire Prior To %d, next sequence %d after a packet under 3 with 1 and 2 unused; want 0 and 4, nothing forced", c.localRetirePrior, c.nextLocalSeq)
	}
}

// A peer with active_connection_id_limit 2 holds sequences 0 and 1. Once its
// packets arrive under 1 it has no spare, and nginx, which neither reuses
// the current identifier on a rebound address nor retires the abandoned
// one, stops following the next NAT rebind. The next NEW_CONNECTION_ID
// carries Retire Prior To 1 (RFC 9000 §5.1.2); the value moves again only
// after the peer retired everything below it.
func TestAPeerOnItsLastIdentifierIsGivenASpare(t *testing.T) {
	self := &recordingPC{addr: fakeFuzzAddr("spare:self")}
	c, peer := newKeyedConnOn(t, self, &recordingPC{addr: fakeFuzzAddr("spare:peer")})
	reg := newTestRegistrar()
	c.mu.Lock()
	c.registrar = reg
	c.hasPeerParams = true
	c.peerParams.ActiveConnIDLimit = 2
	c.issueLocalCIDsLocked()
	c.control, c.controlNewCIDs = nil, nil
	cidOf := func(seq uint64) []byte {
		for _, e := range c.localCIDs {
			if e.seq == seq {
				return e.cid
			}
		}
		return nil
	}
	seq1 := cidOf(1)
	c.mu.Unlock()
	if seq1 == nil {
		t.Fatal("no sequence 1 issued under a limit of 2")
	}

	sec, err := initialSecrets([]byte("app-secrets"))
	if err != nil {
		t.Fatal(err)
	}
	opener, err := newPacketOpener(sec.Server)
	if err != nil {
		t.Fatal(err)
	}
	// newCIDs returns the NEW_CONNECTION_ID frames sent since the last call.
	sent := 0
	newCIDs := func() []Frame {
		t.Helper()
		var out []Frame
		writes := self.recorded()
		for _, w := range writes[sent:] {
			payload, _, err := opener.Open(w.data, 1+len(c.dcid), 0)
			if err != nil {
				t.Fatalf("a datagram does not open: %v", err)
			}
			frames, err := parseFrames(nil, payload)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range frames {
				if f.Type == frameNewConnectionID {
					out = append(out, f)
				}
			}
		}
		sent = len(writes)
		return out
	}
	pn := uint64(0)
	deliver := func(dcid, payload []byte) {
		t.Helper()
		if err := c.receive(shortPacket(t, peer, 0, dcid, pn, payload), c.peer); err != nil {
			t.Fatal(err)
		}
		pn++
	}
	ping := append([]byte{framePing}, make([]byte, 40)...)

	deliver([]byte("scid0000"), ping)
	if got := newCIDs(); len(got) != 0 {
		t.Fatalf("%d NEW_CONNECTION_ID sent while the peer still has sequence 1 spare", len(got))
	}

	deliver(seq1, ping)
	got := newCIDs()
	if len(got) != 1 || got[0].value != 2 || got[0].offset != 1 {
		t.Fatalf("after the peer moved to sequence 1: %+v, want one NEW_CONNECTION_ID 2 with Retire Prior To 1", got)
	}
	seq2 := got[0].Data[:len(got[0].Data)-16]

	// Sequence 0 still routes until the peer retires it; while it has not,
	// a move to 2 raises nothing (§5.1.2's SHOULD NOT).
	c.mu.Lock()
	kept := cidOf(0) != nil
	c.mu.Unlock()
	if !kept {
		t.Fatal("sequence 0 stopped being accepted before the peer retired it")
	}
	deliver(seq2, ping)
	if got := newCIDs(); len(got) != 0 {
		t.Fatalf("Retire Prior To raised again before sequence 0 was retired: %+v", got)
	}

	// The retirement lands: the one below the threshold leaves without a
	// replacement — it no longer counted — and the move to 2, still with
	// no spare, now gets sequence 3 with Retire Prior To 2.
	deliver(seq2, append(appendFrame(nil, frameRetireConnectionID, 0), ping...))
	got = newCIDs()
	if len(got) != 1 || got[0].value != 3 || got[0].offset != 2 {
		t.Fatalf("after sequence 0 was retired: %+v, want one NEW_CONNECTION_ID 3 with Retire Prior To 2", got)
	}
	deliver(seq2, append(appendFrame(nil, frameRetireConnectionID, 1), ping...))
	if got := newCIDs(); len(got) != 0 {
		t.Fatalf("retiring sequence 1 below the threshold issued %+v", got)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.localCIDs) != 2 || cidOf(2) == nil || cidOf(3) == nil {
		t.Errorf("active identifiers %+v, want sequences 2 and 3", c.localCIDs)
	}
}

// --- B. Peer identifier consumption ----------------------------------------

// Retire Prior To retires every pooled sequence below it — RETIRE frames
// queued for each — and when the identifier in use is among them, sending
// switches to a fresh one at once.
func TestRetirePriorToRetiresAndSwitches(t *testing.T) {
	c := newConn(&fuzzSink{addr: "pool:self"}, fakeFuzzAddr("pool:peer"),
		[]byte("initial0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	c.pinPeerSCID([]byte("srv-cid0"))

	tok := make([]byte, 16)
	if err := c.frames(spaceApplication, ncidFrame(1, 0, []byte("srv-cid1"), tok), time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	pool := len(c.peerCIDs)
	c.mu.Unlock()
	if pool != 2 {
		t.Fatalf("pool holds %d identifiers after one NEW_CONNECTION_ID, want 2", pool)
	}

	// Sequence 2, Retire Prior To 2: sequences 0 and 1 go, and 0 is in use.
	if err := c.frames(spaceApplication, ncidFrame(2, 2, []byte("srv-cid2"), tok), time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	dcid := append([]byte(nil), c.dcid...)
	cur := c.currentPeerSeq
	pool = len(c.peerCIDs)
	c.mu.Unlock()
	if string(dcid) != "srv-cid2" || cur != 2 {
		t.Errorf("after Retire Prior To 2, sending under %q (seq %d), want srv-cid2 (seq 2)", dcid, cur)
	}
	if pool != 1 {
		t.Errorf("pool holds %d identifiers, want 1", pool)
	}
	var retired []uint64
	for _, f := range controlFrames(t, c) {
		if f.Type == frameRetireConnectionID {
			retired = append(retired, f.value)
		}
	}
	if len(retired) != 2 {
		t.Fatalf("%d RETIRE_CONNECTION_ID frames queued (%v), want 2", len(retired), retired)
	}

	// An identifier arriving already below the threshold is retired at
	// once, never pooled.
	if err := c.frames(spaceApplication, ncidFrame(1, 0, []byte("srv-cid1"), tok), time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	pool = len(c.peerCIDs)
	c.mu.Unlock()
	if pool != 1 {
		t.Errorf("a below-threshold identifier was pooled (%d entries)", pool)
	}
}

func TestNewConnectionIDViolations(t *testing.T) {
	tok := make([]byte, 16)
	newClient := func(name string) *Conn {
		c := newConn(&fuzzSink{addr: fakeFuzzAddr(name + ":self")}, fakeFuzzAddr(name+":peer"),
			[]byte("initial0"), []byte("selfcid0"), true, DefaultConfig())
		t.Cleanup(func() { _ = c.Close() })
		c.pinPeerSCID([]byte("srv-cid0"))
		return c
	}

	t.Run("same sequence, different content", func(t *testing.T) {
		c := newClient("dup")
		if err := c.frames(spaceApplication, ncidFrame(1, 0, []byte("srv-cid1"), tok), time.Now()); err != nil {
			t.Fatal(err)
		}
		// The identical repeat is a retransmission, tolerated.
		if err := c.frames(spaceApplication, ncidFrame(1, 0, []byte("srv-cid1"), tok), time.Now()); err != nil {
			t.Fatalf("an identical repeat was refused: %v", err)
		}
		err := c.frames(spaceApplication, ncidFrame(1, 0, []byte("srv-cidX"), tok), time.Now())
		wantViolation(t, err, transportProtocolViolation, "sequence 1 reissued with different content")
	})

	t.Run("more active identifiers than advertised", func(t *testing.T) {
		c := newClient("over")
		for seq := uint64(1); seq <= 3; seq++ {
			cid := []byte("srv-cid0")
			cid[7] = byte('0' + seq)
			if err := c.frames(spaceApplication, ncidFrame(seq, 0, cid, tok), time.Now()); err != nil {
				t.Fatalf("sequence %d, within the limit of 4: %v", seq, err)
			}
		}
		err := c.frames(spaceApplication, ncidFrame(4, 0, []byte("srv-cid4"), tok), time.Now())
		wantViolation(t, err, transportConnectionIDLimit, "a fifth simultaneously-active identifier")
	})

	t.Run("zero-length peer identifier", func(t *testing.T) {
		// A server whose client chose a zero-length source identifier: the
		// peer has nothing to rotate, and §19.15 forbids it the frame.
		c := newConn(&fuzzSink{addr: "zero:self"}, fakeFuzzAddr("zero:peer"),
			nil, []byte("selfcid0"), false, DefaultConfig())
		t.Cleanup(func() { _ = c.Close() })
		err := c.frames(spaceApplication, ncidFrame(1, 0, []byte("srv-cid1"), tok), time.Now())
		wantViolation(t, err, transportProtocolViolation, "NEW_CONNECTION_ID under a zero-length peer identifier")
	})
}

// --- C. Server-side passive migration --------------------------------------

// newMigratableServer is a confirmed server-side Conn whose sends are
// recorded: the smallest thing the §9.3 decision can be observed on.
func newMigratableServer(t *testing.T, name string) (*Conn, *recordingPC) {
	t.Helper()
	return newConfirmedConnAt(t, name, fakeFuzzAddr(name+":peerA"), false)
}

// newConfirmedConnAt is a confirmed Conn of either role whose peer is at
// peer and whose sends are recorded.
func newConfirmedConnAt(t *testing.T, name string, peer net.Addr, isClient bool) (*Conn, *recordingPC) {
	t.Helper()
	pc := &recordingPC{addr: fakeFuzzAddr(name + ":self")}
	c := newConn(pc, peer, []byte("peercid0"), []byte("selfcid0"), isClient, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.mu.Unlock()
	return c, pc
}

// rxFromNewAddress stamps the per-datagram state receiveAt would have set
// for an authenticated 1-RTT packet from addr.
func rxFromNewAddress(c *Conn, addr net.Addr, size int, highest bool) {
	c.mu.Lock()
	if !sameAddr(addr, c.peer) {
		if c.offPath.addr == nil || !sameAddr(c.offPath.addr, addr) {
			c.offPath.addr, c.offPath.recv, c.offPath.sent = addr, 0, 0
		}
		c.offPath.recv += int64(size)
	}
	c.rxFrom = addr
	c.rxDatagramLen = size
	c.rxHighest = highest
	c.mu.Unlock()
}

// §9.1/§9.3: a packet of nothing but probing frames does not move the path,
// and its PATH_CHALLENGE is answered to the address it came from — not to
// the peer's current address.
func TestProbingOnlyPacketDoesNotMovePath(t *testing.T) {
	c, pc := newMigratableServer(t, "probe")
	newAddr := fakeFuzzAddr("probe:peerB")
	rxFromNewAddress(c, newAddr, 1200, true)

	challenge := varint.Append(nil, framePathChallenge)
	challenge = append(challenge, 1, 2, 3, 4, 5, 6, 7, 8)
	if err := c.frames(spaceApplication, challenge, time.Now()); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	peer := c.peer
	migrations := c.migrations
	probing := c.pathProbe.pending
	c.mu.Unlock()
	if !sameAddr(peer, fakeFuzzAddr("probe:peerA")) || migrations != 0 {
		t.Errorf("a probing-only packet moved the path to %v (migrations %d)", peer, migrations)
	}
	if probing {
		t.Error("a probing-only packet started this end's own path validation")
	}
	writes := pc.recorded()
	if len(writes) != 1 {
		t.Fatalf("%d datagrams left, want 1 (the PATH_RESPONSE)", len(writes))
	}
	if !sameAddr(writes[0].to, newAddr) {
		t.Errorf("the PATH_RESPONSE went to %v, want the challenge's source %v (§9.3)", writes[0].to, newAddr)
	}
	if len(writes[0].data) < 1200 {
		t.Errorf("the PATH_RESPONSE left in a %d-byte datagram, want 1200 (§8.2.2)", len(writes[0].data))
	}

	// §8.2.2's exception: a challenge that arrived in a small datagram from
	// an off-path address earns no expansion — the response must not be a
	// 1200-byte reflection of a few bytes aimed at a spoofed source.
	rxFromNewAddress(c, fakeFuzzAddr("probe:peerC"), 60, true)
	if err := c.frames(spaceApplication, challenge, time.Now()); err != nil {
		t.Fatal(err)
	}
	writes = pc.recorded()
	if len(writes) != 2 {
		t.Fatalf("%d datagrams left, want 2", len(writes))
	}
	if len(writes[1].data) >= 1200 {
		t.Errorf("a 60-byte off-path challenge got a %d-byte answer — amplification (§8.2.2)", len(writes[1].data))
	}
}

// §9.3/§9.4/§9.5: a non-probing packet from a new address — if it is the
// highest-numbered received — moves the path: amplification re-armed and
// seeded with the datagram, congestion and round-trip state reset, a fresh
// pooled identifier adopted, a padded PATH_CHALLENGE probing the new path.
// The peer's echo then validates it; a mismatched echo validates nothing.
func TestNonProbingPacketFromNewAddressMigrates(t *testing.T) {
	c, pc := newMigratableServer(t, "mig")
	tok := make([]byte, 16)
	if err := c.frames(spaceApplication, ncidFrame(1, 0, []byte("cli-cid1"), tok), time.Now()); err != nil {
		t.Fatal(err)
	}

	// Pollute the path state so the reset is observable.
	c.mu.Lock()
	c.rtt.sample(50*time.Millisecond, 0)
	c.reno().cwnd = 999_999
	c.ptoCount = 2
	c.mu.Unlock()

	// A stale packet (not the highest-numbered) must not move the path.
	rxFromNewAddress(c, fakeFuzzAddr("mig:peerB"), 1200, false)
	if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	moved := !sameAddr(c.peer, fakeFuzzAddr("mig:peerA"))
	c.mu.Unlock()
	if moved {
		t.Fatal("a non-highest-numbered packet moved the path")
	}

	// The highest-numbered one does.
	newAddr := fakeFuzzAddr("mig:peerB")
	rxFromNewAddress(c, newAddr, 1200, true)
	if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	peer := c.peer
	migrations := c.migrations
	ampl, amplRecv := c.amplActive, c.amplRecv
	rttReset := !c.rtt.sampled
	cwnd := c.reno().cwnd
	ptoCount := c.ptoCount
	probing := c.pathProbe.pending
	dcid := append([]byte(nil), c.dcid...)
	challengeData := c.pathProbe.data
	c.mu.Unlock()

	if !sameAddr(peer, newAddr) || migrations != 1 {
		t.Fatalf("the path did not move: peer %v, migrations %d", peer, migrations)
	}
	if !ampl || amplRecv != 1200 {
		t.Errorf("amplification not re-armed on the new path: active=%v recv=%d", ampl, amplRecv)
	}
	if !rttReset || ptoCount != 0 {
		t.Errorf("round-trip state survived the migration: sampled=%v ptoCount=%d (§9.4)", !rttReset, ptoCount)
	}
	if want := newNewReno(1200).cwnd; cwnd != want {
		t.Errorf("congestion window is %d after migration, want the initial %d (§9.4)", cwnd, want)
	}
	if string(dcid) != "cli-cid1" {
		t.Errorf("sending under %q after migration, want the unused pooled cli-cid1 (§9.5)", dcid)
	}
	if !probing {
		t.Fatal("no path validation in flight after migration")
	}
	writes := pc.recorded()
	if len(writes) == 0 {
		t.Fatal("no PATH_CHALLENGE left for the new path")
	}
	last := writes[len(writes)-1]
	if !sameAddr(last.to, newAddr) || len(last.data) < 1200 {
		t.Errorf("the challenge went to %v in %d bytes, want %v in ≥1200 (§8.2.1)", last.to, len(last.data), newAddr)
	}

	// A response echoing the wrong data validates nothing (an old probe's
	// answer, perhaps), and is not fatal.
	wrong := varint.Append(nil, framePathResponse)
	wrong = append(wrong, 9, 9, 9, 9, 9, 9, 9, 9)
	rxFromNewAddress(c, newAddr, 100, true)
	if err := c.frames(spaceApplication, wrong, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	stillArmed := c.amplActive
	c.mu.Unlock()
	if !stillArmed {
		t.Error("a mismatched PATH_RESPONSE validated the path")
	}

	// The right echo validates — from any address (§8.2.3).
	right := varint.Append(nil, framePathResponse)
	right = append(right, challengeData[:]...)
	rxFromNewAddress(c, fakeFuzzAddr("mig:peerC"), 100, true)
	if err := c.frames(spaceApplication, right, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	validated := !c.amplActive && !c.pathProbe.pending
	c.mu.Unlock()
	if !validated {
		t.Error("the echoed challenge did not validate the path")
	}
}

// §9: an address change before the handshake confirms is a spoof signal —
// the datagram is counted and dropped, the path untouched.
func TestPreConfirmationAddressChangeIsIgnored(t *testing.T) {
	pc := &recordingPC{addr: fakeFuzzAddr("pre:self")}
	c := newConn(pc, fakeFuzzAddr("pre:peerA"), []byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)

	if err := c.receive([]byte{0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9}, fakeFuzzAddr("pre:peerB")); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	peer := c.peer
	discarded := c.discarded
	c.mu.Unlock()
	if !sameAddr(peer, fakeFuzzAddr("pre:peerA")) {
		t.Errorf("a pre-confirmation address change moved the path to %v", peer)
	}
	if discarded == 0 {
		t.Error("the refused datagram was not counted")
	}
	// A client never follows anyone, confirmed or not.
	cl := newConn(&fuzzSink{addr: "pre:cself"}, fakeFuzzAddr("pre:cpeerA"),
		[]byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer cl.Close()
	cl.mu.Lock()
	cl.handshakeConfirmed = true
	cl.mu.Unlock()
	if err := cl.receive([]byte{0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9}, fakeFuzzAddr("pre:cpeerB")); err != nil {
		t.Fatal(err)
	}
	cl.mu.Lock()
	clPeer := cl.peer
	cl.mu.Unlock()
	if !sameAddr(clPeer, fakeFuzzAddr("pre:cpeerA")) {
		t.Errorf("a client followed an address change to %v", clPeer)
	}
}

// --- End to end over loopback ----------------------------------------------

// A listener-managed connection issues identifiers after confirmation; the
// client pools them, and a packet sent under one of the new identifiers —
// same address — still routes to the same connection.
func TestListenerIssuedIdentifiersRoute(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan *Conn, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- c
	}()

	clientPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	client, err := Dial(context.Background(), clientPC, pc.LocalAddr(), ClientTLSForTest(), DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var server *Conn
	select {
	case c, ok := <-accepted:
		if !ok {
			t.Fatal("Accept failed")
		}
		server = c
	case <-time.After(10 * time.Second):
		t.Fatal("the handshake never completed")
	}

	// The client should see the issued identifiers arrive.
	deadline := time.Now().Add(5 * time.Second)
	var alt []byte
	for time.Now().Before(deadline) {
		client.mu.Lock()
		for _, e := range client.peerCIDs {
			if e.seq != 0 {
				alt = append([]byte(nil), e.cid...)
			}
		}
		client.mu.Unlock()
		if alt != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if alt == nil {
		t.Fatal("no NEW_CONNECTION_ID reached the client after confirmation")
	}

	// Every identifier the server holds active routes to it in the demux.
	server.mu.Lock()
	locals := make([][]byte, 0, len(server.localCIDs))
	for _, e := range server.localCIDs {
		locals = append(locals, append([]byte(nil), e.cid...))
	}
	server.mu.Unlock()
	if len(locals) < 2 {
		t.Fatalf("the server holds %d active identifiers, want at least 2", len(locals))
	}
	l.mu.Lock()
	for _, cid := range locals {
		if l.byDCID[string(cid)] != server {
			t.Errorf("identifier %x is not registered to its connection", cid)
		}
	}
	l.mu.Unlock()

	// Switch the client's sends to the issued identifier and prove the
	// packets still reach the same connection: data written under it must
	// arrive.
	client.mu.Lock()
	client.dcid = alt
	client.mu.Unlock()

	got := make(chan []byte, 16)
	server.OnStreamFrames(CreditOnDelivery, func(fs []Frame) error {
		for _, f := range fs {
			if f.IsStream() && len(f.Data) > 0 {
				got <- append([]byte(nil), f.Data...)
			}
		}
		return nil
	})
	s, err := client.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("under the new identifier")); err != nil {
		t.Fatal(err)
	}
	select {
	case data := <-got:
		if string(data) != "under the new identifier" {
			t.Errorf("the server read %q", data)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("data sent under the issued identifier never arrived — it did not route")
	}
}

// rebindablePC is a client-side packet connection that can change which
// underlying UDP socket its writes leave from — a NAT rebind, from the
// server's point of view — while reading from all of them.
type rebindablePC struct {
	mu       sync.Mutex
	socks    []*net.UDPConn
	active   int
	deadline time.Time
	bump     chan struct{}
	incoming chan rebindDatagram
	closed   chan struct{}
	once     sync.Once
}

type rebindDatagram struct {
	data []byte
	from net.Addr
}

func newRebindablePC(t *testing.T, sockets int) *rebindablePC {
	t.Helper()
	r := &rebindablePC{
		bump:     make(chan struct{}),
		incoming: make(chan rebindDatagram, 64),
		closed:   make(chan struct{}),
	}
	for range sockets {
		s, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		r.socks = append(r.socks, s)
		go r.pump(s)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func (r *rebindablePC) pump(s *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		n, from, err := s.ReadFrom(buf)
		if err != nil {
			return
		}
		select {
		case r.incoming <- rebindDatagram{data: append([]byte(nil), buf[:n]...), from: from}:
		case <-r.closed:
			return
		}
	}
}

func (r *rebindablePC) rebind(i int) {
	r.mu.Lock()
	r.active = i
	r.mu.Unlock()
}

func (r *rebindablePC) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		r.mu.Lock()
		dl, bump := r.deadline, r.bump
		r.mu.Unlock()
		var timeout <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			timer = time.NewTimer(time.Until(dl))
			timeout = timer.C
		}
		select {
		case d := <-r.incoming:
			if timer != nil {
				timer.Stop()
			}
			return copy(p, d.data), d.from, nil
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		case <-bump:
			if timer != nil {
				timer.Stop()
			}
		case <-r.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		}
	}
}

func (r *rebindablePC) WriteTo(p []byte, addr net.Addr) (int, error) {
	r.mu.Lock()
	s := r.socks[r.active]
	r.mu.Unlock()
	return s.WriteTo(p, addr)
}

func (r *rebindablePC) Close() error {
	r.once.Do(func() {
		close(r.closed)
		for _, s := range r.socks {
			_ = s.Close()
		}
	})
	return nil
}

func (r *rebindablePC) LocalAddr() net.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.socks[r.active].LocalAddr()
}

func (r *rebindablePC) SetDeadline(t time.Time) error      { return r.SetReadDeadline(t) }
func (r *rebindablePC) SetWriteDeadline(t time.Time) error { return nil }

func (r *rebindablePC) SetReadDeadline(t time.Time) error {
	r.mu.Lock()
	r.deadline = t
	close(r.bump) // wake a blocked ReadFrom so it re-reads the deadline
	r.bump = make(chan struct{})
	r.mu.Unlock()
	return nil
}

// The NAT-rebind scenario end to end: a real client keeps its connection
// state but its datagrams start leaving from a second socket. The server
// follows — new peer address, a migration counted, a PATH_CHALLENGE the
// client's machinery answers on its own — and once the path validates, the
// amplification limit disarms and data keeps flowing.
func TestServerFollowsClientRebind(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan *Conn, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- c
	}()

	rp := newRebindablePC(t, 2)
	client, err := Dial(context.Background(), rp, pc.LocalAddr(), ClientTLSForTest(), DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var server *Conn
	select {
	case c, ok := <-accepted:
		if !ok {
			t.Fatal("Accept failed")
		}
		server = c
	case <-time.After(10 * time.Second):
		t.Fatal("the handshake never completed")
	}

	var recvMu sync.Mutex
	var received int
	server.OnStreamFrames(CreditOnDelivery, func(fs []Frame) error {
		recvMu.Lock()
		for _, f := range fs {
			if f.IsStream() {
				received += len(f.Data)
			}
		}
		recvMu.Unlock()
		return nil
	})
	waitReceived := func(n int, what string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			recvMu.Lock()
			got := received
			recvMu.Unlock()
			if got >= n {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%s: the server never received the %d bytes", what, n)
	}

	s, err := client.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	waitReceived(100, "before the rebind")

	oldAddr := rp.socks[0].LocalAddr()
	newAddr := rp.socks[1].LocalAddr()
	server.mu.Lock()
	peerBefore := server.peer
	server.mu.Unlock()
	if !sameAddr(peerBefore, oldAddr) {
		t.Fatalf("the server's peer is %v before the rebind, want %v", peerBefore, oldAddr)
	}

	// The rebind: same connection state, new source socket, and a small
	// write — the migrating datagram funds far less than a 1200-byte probe,
	// which is the NAT-rebind common case: the probe must fit the budget,
	// and no extra traffic may be needed to get the path validated.
	rp.rebind(1)
	if _, err := s.Write(make([]byte, 20)); err != nil {
		t.Fatal(err)
	}
	waitReceived(120, "across the rebind")
	waitFor(t, "the server to follow and validate the new path", func() bool {
		server.mu.Lock()
		defer server.mu.Unlock()
		return sameAddr(server.peer, newAddr) && server.migrations == 1 &&
			!server.amplActive && !server.pathProbe.pending
	})

	// Validated: data still flows on the new path.
	recvMu.Lock()
	mark := received
	recvMu.Unlock()
	if _, err := s.Write(make([]byte, 300)); err != nil {
		t.Fatal(err)
	}
	waitReceived(mark+300, "after validation")
	if got := server.Stats().Migrations; got != 1 {
		t.Errorf("Stats().Migrations = %d, want 1", got)
	}
}

// A client issues identifiers for itself too, and a server needs them to
// follow: RFC 9000 §9.5 forbids sending under one identifier to two
// destination addresses, so a server holding no spare one cannot probe the
// client's new address — quic-go then "skips validation of new path … since
// no connection ID is available" and keeps sending where the NAT no longer
// listens, until the idle timer fires (the runner's rebind-port and
// rebind-addr, before Dial issued any). Here the server is sluice's own, so
// the proof is on its state: the pool holds the client's identifiers before
// any move, and each of two rebinds is followed, validated, and sent to
// under an identifier that is not the client's original — which the client,
// owning its socket, answers to without any routing table.
func TestClientIssuesIdentifiersForTheServerToFollow(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan *Conn, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- c
	}()

	rp := newRebindablePC(t, 3)
	client, err := Dial(context.Background(), rp, pc.LocalAddr(), ClientTLSForTest(), DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var server *Conn
	select {
	case c, ok := <-accepted:
		if !ok {
			t.Fatal("Accept failed")
		}
		server = c
	case <-time.After(10 * time.Second):
		t.Fatal("the handshake never completed")
	}

	var recvMu sync.Mutex
	var received int
	server.OnStreamFrames(CreditOnDelivery, func(fs []Frame) error {
		recvMu.Lock()
		for _, f := range fs {
			if f.IsStream() {
				received += len(f.Data)
			}
		}
		recvMu.Unlock()
		return nil
	})
	waitReceived := func(n int, what string) {
		t.Helper()
		waitFor(t, what, func() bool {
			recvMu.Lock()
			defer recvMu.Unlock()
			return received >= n
		})
	}

	s, err := client.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	waitReceived(100, "the first bytes to arrive")

	// The client's NEW_CONNECTION_ID frames ride the first 1-RTT packets
	// after confirmation; the server's pool shows them. Red before Dial
	// issued any: the pool stays at the client's original identifier.
	waitFor(t, "the client's identifiers to reach the server", func() bool {
		server.mu.Lock()
		defer server.mu.Unlock()
		return len(server.peerCIDs) >= 2
	})

	for i, sock := range []int{1, 2} {
		rp.rebind(sock)
		if _, err := s.Write(make([]byte, 20)); err != nil {
			t.Fatal(err)
		}
		waitReceived(100+20*(i+1), "bytes across the rebind")
		want := rp.socks[sock].LocalAddr()
		waitFor(t, "the server to follow and validate the new path", func() bool {
			server.mu.Lock()
			defer server.mu.Unlock()
			return sameAddr(server.peer, want) && server.migrations == uint64(i+1) &&
				!server.amplActive && !server.pathProbe.pending
		})
		// Validated means the client answered a PATH_CHALLENGE that named
		// an identifier it issued, not its original (§9.5).
		server.mu.Lock()
		dcid := append([]byte(nil), server.dcid...)
		server.mu.Unlock()
		if bytes.Equal(dcid, client.scid) {
			t.Fatalf("rebind %d: the server still sends under the client's original identifier", i+1)
		}
		if _, ok := client.localCIDSeqFor(dcid); !ok {
			t.Fatalf("rebind %d: the server sends under %x, which the client never issued", i+1, dcid)
		}
	}
	if got := server.Stats().Migrations; got != 2 {
		t.Errorf("Stats().Migrations = %d, want 2", got)
	}
}

// --- D. Client-initiated migration: Rebind ---------------------------------

// The deliberate move end to end: a real client swaps its socket with Rebind,
// closes the old one, and keeps writing. The server follows the new address
// (one migration counted on each side), the client's own probe validates,
// and the connection is in no error state afterwards.
func TestClientRebindMovesThePath(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan *Conn, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- c
	}()

	first, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	client, err := Dial(context.Background(), first, pc.LocalAddr(), ClientTLSForTest(), DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var server *Conn
	select {
	case c, ok := <-accepted:
		if !ok {
			t.Fatal("Accept failed")
		}
		server = c
	case <-time.After(10 * time.Second):
		t.Fatal("the handshake never completed")
	}
	got := make(chan []byte, 8)
	server.OnStreamFrames(CreditOnDelivery, func(fs []Frame) error {
		for _, f := range fs {
			if f.IsStream() {
				got <- append([]byte(nil), f.Data...)
			}
		}
		return nil
	})

	// The client confirms on HANDSHAKE_DONE, which may still be in flight
	// when Dial returns, and needs an identifier of the server's never used
	// on the old path, which a NEW_CONNECTION_ID in a later packet brings;
	// Rebind refuses until both, so wait for both. Waiting on the first
	// alone failed on arm64, where that later packet had not been read yet.
	waitFor(t, "the client to confirm the handshake and hold a fresh identifier", func() bool {
		client.mu.Lock()
		defer client.mu.Unlock()
		return client.handshakeConfirmed && client.pickPeerCIDLocked(true) >= 0
	})

	second, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := client.Rebind(second); err != nil {
		t.Fatalf("Rebind: %v", err)
	}
	_ = first.Close() // the old socket is the caller's, and the caller is done with it

	s, err := client.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("from the second socket")); err != nil {
		t.Fatal(err)
	}
	select {
	case data := <-got:
		if string(data) != "from the second socket" {
			t.Errorf("the server read %q", data)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("data written after Rebind never reached the server")
	}

	waitFor(t, "the server to follow the client", func() bool {
		server.mu.Lock()
		defer server.mu.Unlock()
		return sameAddr(server.peer, second.LocalAddr())
	})
	if n := server.Stats().Migrations; n != 1 {
		t.Errorf("server migrations = %d, want 1", n)
	}
	if n := client.Stats().Migrations; n != 1 {
		t.Errorf("client migrations = %d, want 1", n)
	}
	waitFor(t, "the client's path validation", func() bool {
		client.mu.Lock()
		defer client.mu.Unlock()
		return !client.pathProbe.pending
	})
	if err := client.Err(); err != nil {
		t.Fatalf("the client ended with %v after a Rebind the server answered", err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
}

// waitFor polls cond until it holds or the test's patience runs out.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("waiting for %s: still not the case after 10s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Rebind's refusals, each on the smallest Conn that exhibits it: a server, a
// client before confirmation, a closed connection, a nil socket.
func TestRebindRefusals(t *testing.T) {
	server := newConn(&recordingPC{addr: fakeFuzzAddr("rb:sself")}, fakeFuzzAddr("rb:speer"), []byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	defer server.Close()
	server.mu.Lock()
	server.handshakeConfirmed = true
	server.mu.Unlock()
	if err := server.Rebind(&recordingPC{}); err == nil {
		t.Error("a server accepted Rebind")
	}

	client := newConn(&recordingPC{addr: fakeFuzzAddr("rb:cself")}, fakeFuzzAddr("rb:cpeer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer client.Close()
	if err := client.Rebind(&recordingPC{}); err == nil {
		t.Error("a client accepted Rebind before its handshake confirmed")
	}
	if err := client.Rebind(nil); !errors.Is(err, ErrQUIC) {
		t.Errorf("Rebind(nil) = %v, want an error matching ErrQUIC", err)
	}
	client.mu.Lock()
	client.handshakeConfirmed = true
	client.mu.Unlock()
	installAppSealer(t, client)
	_ = client.Close()
	if err := client.Rebind(&recordingPC{}); !errors.Is(err, errClosed) {
		t.Errorf("Rebind on a closed connection: %v, want errClosed", err)
	}
}

// A Rebind the server never answers: the PATH_CHALLENGE retransmits on its
// backoff, and after the last unanswered one the connection ends with an
// error naming the cause — not the silent idle timeout a server-side probe
// settles for, because here the old path is gone and nothing else will
// ever arrive. Driven through the timer's own entry point with a clock
// advanced by hand, so no real seconds pass.
func TestRebindToADeadPathEndsTheConnection(t *testing.T) {
	old := &recordingPC{addr: fakeFuzzAddr("dead:old")}
	c := newConn(old, fakeFuzzAddr("dead:peer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("peercid1")}) // what Rebind sends under (§9.5)
	c.mu.Unlock()

	fresh := &recordingPC{addr: fakeFuzzAddr("dead:new")}
	if err := c.Rebind(fresh); err != nil {
		t.Fatal(err)
	}
	if n := len(fresh.recorded()); n != 1 {
		t.Fatalf("%d datagrams left on the new socket right after Rebind, want 1 (the PATH_CHALLENGE)", n)
	}
	if n := len(old.recorded()); n != 0 {
		t.Fatalf("%d datagrams left on the old socket after Rebind", n)
	}
	c.mu.Lock()
	if !c.pathProbe.pending || !c.pathProbe.fatal {
		t.Fatalf("probe pending=%v fatal=%v after Rebind, want both true", c.pathProbe.pending, c.pathProbe.fatal)
	}
	now := c.pathProbe.sentAt
	for i := 0; i <= pathProbeMaxRetransmits; i++ {
		now = now.Add(time.Hour) // past any backoff
		c.pathProbeDeadlineLocked(now)
	}
	c.mu.Unlock()
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the connection did not end after the last unanswered PATH_CHALLENGE")
	}
	if err := c.Err(); err == nil {
		t.Fatal("the connection ended without an error naming the dead path")
	}
	// The first challenge and its retransmissions, and no CONNECTION_CLOSE
	// on the path that carried none of them.
	if n := len(fresh.recorded()); n != 1+pathProbeMaxRetransmits {
		t.Errorf("%d datagrams on the new socket, want %d", n, 1+pathProbeMaxRetransmits)
	}
}

// parkedPC is a recordingPC whose ReadFrom blocks, as a socket nothing
// arrives on does, until its read deadline.
type parkedPC struct {
	recordingPC
	deadline atomic.Pointer[time.Time]
	moved    chan struct{} // the deadline changed under a blocked ReadFrom
	reads    atomic.Int64
	// arming, when set, runs once, as the first deadline is about to be set.
	arming atomic.Pointer[func()]
}

func newParkedPC(name string) *parkedPC {
	return &parkedPC{recordingPC: recordingPC{addr: fakeFuzzAddr(name)}, moved: make(chan struct{}, 1)}
}

func (p *parkedPC) ReadFrom([]byte) (int, net.Addr, error) {
	p.reads.Add(1)
	for {
		var expired <-chan time.Time
		if d := p.deadline.Load(); d != nil {
			expired = time.After(time.Until(*d))
		}
		select {
		case <-expired:
			return 0, nil, os.ErrDeadlineExceeded
		case <-p.moved:
		}
	}
}

func (p *parkedPC) SetReadDeadline(t time.Time) error {
	if arming := p.arming.Swap(nil); arming != nil {
		(*arming)()
	}
	p.deadline.Store(&t)
	select {
	case p.moved <- struct{}{}:
	default:
	}
	return nil
}

// A Rebind whose path never validates ends the connection in silence: RFC
// 9000 §8.2.4 keeps NO_VIABLE_PATH for a path that exists without carrying
// the MTU QUIC needs, and NO_ERROR would report a clean close. This end's
// own close is whole all the same: Err names the path, Done and Wait
// return — a closing period asked for has no close to repeat — and both
// loops end, which the bubble waits for.
func TestRebindToADeadPathSaysNothingToThePeer(t *testing.T) {
	for _, hold := range []bool{false, true} {
		t.Run(fmt.Sprintf("HoldClosing %v", hold), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := DefaultConfig()
				cfg.HoldClosing = hold
				old, fresh := newParkedPC("mute:old"), newParkedPC("mute:new")
				c := newConn(old, fakeFuzzAddr("mute:peer"), []byte("peercid0"), []byte("selfcid0"), true, cfg)
				defer func() { _ = c.Close() }()
				installAppSealer(t, c)
				c.mu.Lock()
				c.handshakeConfirmed = true
				c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("peercid1")})
				c.closing.loop = true // as the handshake leaves it to the loop it starts
				c.mu.Unlock()
				go c.readLoop()
				if err := c.Rebind(fresh); err != nil {
					t.Fatal(err)
				}

				<-c.Done()
				if err := c.Err(); err == nil || !strings.Contains(err.Error(), "the path Rebind moved to never validated") {
					t.Errorf("Err = %v, want the path Rebind moved to named", err)
				}
				if err := c.Wait(t.Context()); err != nil {
					t.Errorf("Wait = %v", err)
				}
				for _, w := range fresh.recorded() {
					for _, f := range openShort(t, w.data, len("peercid1")) {
						if f.Type == frameConnectionClose {
							t.Errorf("a CONNECTION_CLOSE with code %#x left on the path that failed, want silence", f.value)
						}
					}
				}
			})
		})
	}
}

// deafPC is a recordingPC whose ReadFrom waits for a datagram and for
// nothing else: the read a deadline does not wake, or the one that took its
// datagram before the deadline moved.
type deafPC struct {
	recordingPC
	from   net.Addr
	arrive chan []byte // closed: the socket is
	reads  atomic.Int64
}

func (p *deafPC) ReadFrom(b []byte) (int, net.Addr, error) {
	p.reads.Add(1)
	d, ok := <-p.arrive
	if !ok {
		return 0, nil, net.ErrClosed
	}
	return copy(b, d), p.from, nil
}

// Rebind does not wait for the read loop to leave the old socket: a read
// under way there may still take a datagram, which the connection receives,
// and the loop's next read is on the new socket. Waiting would deadlock a
// Rebind called from an OnStreamFrames callback, which runs on that loop.
func TestRebindLeavesTheOldSocketAfterTheReadUnderWay(t *testing.T) {
	for _, inCallback := range []bool{false, true} {
		t.Run(fmt.Sprintf("from the callback %v", inCallback), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				peer := fakeFuzzAddr("under-way:peer")
				old := &deafPC{recordingPC: recordingPC{addr: "under-way:old"}, from: peer, arrive: make(chan []byte)}
				fresh := &deafPC{recordingPC: recordingPC{addr: "under-way:new"}, from: peer, arrive: make(chan []byte)}
				c := newConn(old, peer, []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
				c.tls = tls.QUICClient(&tls.QUICConfig{TLSConfig: ClientTLSForTest()})
				defer func() {
					_ = c.Close()
					close(fresh.arrive)
				}()
				installAppSealer(t, c)
				sec, err := initialSecrets([]byte("under way"))
				if err != nil {
					t.Fatal(err)
				}
				opener, err := newPacketOpener(sec.Server)
				if err != nil {
					t.Fatal(err)
				}
				fromServer, err := newPacketSealer(sec.Server)
				if err != nil {
					t.Fatal(err)
				}
				c.mu.Lock()
				c.handshakeConfirmed = true
				c.spaces[spaceApplication].opener = opener
				c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("peercid1")})
				c.closing.loop = true // as the handshake leaves it to the loop it starts
				c.mu.Unlock()
				var got []byte
				c.OnStreamFrames(CreditOnDelivery, func(fs []Frame) error {
					for _, f := range fs {
						got = append(got, f.Data...)
					}
					if inCallback {
						return c.Rebind(fresh)
					}
					return nil
				})
				go c.readLoop()
				synctest.Wait()
				if n := old.reads.Load(); n != 1 {
					t.Fatalf("setup: %d reads of the old socket, want the loop blocked in its first", n)
				}

				if !inCallback {
					if err := c.Rebind(fresh); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				header := append([]byte{0x43}, "selfcid0"...)
				stream := append([]byte{0x0a, 3, 4}, "late"...) // the server's first unidirectional stream
				pkt, err := fromServer.Seal(nil, append(header, 0, 0, 0, 1), stream, 1, len(header), 4)
				if err != nil {
					t.Fatal(err)
				}
				old.arrive <- pkt
				synctest.Wait()
				if string(got) != "late" {
					t.Errorf("the datagram the read under way took delivered %q, want %q", got, "late")
				}
				if o, n := old.reads.Load(), fresh.reads.Load(); o != 1 || n != 1 {
					t.Errorf("%d reads of the old socket and %d of the new, want 1 and 1", o, n)
				}
				if err := c.Err(); err != nil {
					t.Errorf("Err = %v", err)
				}
			})
		})
	}
}

// Rebind wakes the read loop out of a socket nothing arrives on, and a loop
// that had not yet read it never does: whichever of Rebind and the loop sets
// the old socket's deadline last, the next read is on the new one, not a
// whole idle period later.
func TestRebindTakesTheReadLoopToTheNewSocket(t *testing.T) {
	for _, tc := range []struct {
		name     string
		arming   bool // Rebind runs as the loop arms the old socket's deadline
		oldReads int64
	}{
		{"while the loop reads the old socket", false, 1},
		{"before the loop arms the old socket", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				old, fresh := newParkedPC("wake:old"), newParkedPC("wake:new")
				c := newConn(old, fakeFuzzAddr("wake:peer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
				defer func() { _ = c.Close() }()
				installAppSealer(t, c)
				c.mu.Lock()
				c.handshakeConfirmed = true
				c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("peercid1")})
				c.closing.loop = true // as the handshake leaves it to the loop it starts
				c.mu.Unlock()
				rebind := func() {
					if err := c.Rebind(fresh); err != nil {
						t.Error(err)
					}
				}
				if tc.arming {
					old.arming.Store(&rebind)
				}
				go c.readLoop()
				synctest.Wait()
				if !tc.arming {
					rebind()
					synctest.Wait()
				}
				if o, n := old.reads.Load(), fresh.reads.Load(); o != tc.oldReads || n != 1 {
					t.Errorf("%d reads of the old socket and %d of the new, want %d and 1", o, n, tc.oldReads)
				}
			})
		})
	}
}

// The same probe answered in time is not fatal: the response clears the
// flag along with the probe, and the connection stays up.
func TestRebindValidatedByAResponseIsNotFatal(t *testing.T) {
	c := newConn(&recordingPC{addr: fakeFuzzAddr("ok:old")}, fakeFuzzAddr("ok:peer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("peercid1")}) // what Rebind sends under (§9.5)
	c.mu.Unlock()
	if err := c.Rebind(&recordingPC{addr: fakeFuzzAddr("ok:new")}); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	resp := varint.Append(nil, framePathResponse)
	resp = append(resp, c.pathProbe.data[:]...)
	c.mu.Unlock()
	if err := c.frames(spaceApplication, resp, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	pending, fatal := c.pathProbe.pending, c.pathProbe.fatal
	c.mu.Unlock()
	if pending || fatal {
		t.Fatalf("pending=%v fatal=%v after the PATH_RESPONSE, want both false", pending, fatal)
	}
	select {
	case <-c.Done():
		t.Fatalf("the connection ended: %v", c.Err())
	default:
	}
}

// pathResponse encodes a PATH_RESPONSE echoing data.
func pathResponse(data [8]byte) []byte {
	return append(varint.Append(nil, framePathResponse), data[:]...)
}

// writesTo filters recorded datagrams by destination.
func writesTo(ws []recordedWrite, addr net.Addr) []recordedWrite {
	var out []recordedWrite
	for _, w := range ws {
		if sameAddr(w.to, addr) {
			out = append(out, w)
		}
	}
	return out
}

// RFC 9000 §8.2.1: a migration announced by a 40-byte datagram funds a
// 120-byte budget. The PATH_CHALLENGE used to be padded to 1200 regardless,
// withheld by the limit on every attempt, and the path stayed unvalidated
// and throttled to three times the client's bytes for the connection's
// life. It must go out within the budget, validate the address, earn the
// full-size second validation, and leave the connection unthrottled.
func TestSmallDatagramMigrationValidatesWithinTheBudget(t *testing.T) {
	c, pc := newMigratableServer(t, "small")
	newAddr := fakeFuzzAddr("small:peerB")
	rxFromNewAddress(c, newAddr, 40, true)
	if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
		t.Fatal(err)
	}
	probes := writesTo(pc.recorded(), newAddr)
	if len(probes) != 1 {
		t.Fatalf("%d datagrams to the new path after a 40-byte migration, want the PATH_CHALLENGE", len(probes))
	}
	if n := len(probes[0].data); n > 120 {
		t.Fatalf("the challenge is %d bytes, over the 120-byte budget", n)
	}

	c.mu.Lock()
	first := c.pathProbe.data
	c.mu.Unlock()
	if err := c.frames(spaceApplication, pathResponse(first), time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	ampl, pending, second := c.amplActive, c.pathProbe.pending, c.pathProbe.data
	c.mu.Unlock()
	if ampl {
		t.Fatal("the answered challenge did not lift the amplification limit")
	}
	if !pending || second == first {
		t.Fatal("no second, full-size validation after a small probe (§8.2.1)")
	}
	probes = writesTo(pc.recorded(), newAddr)
	if last := probes[len(probes)-1]; len(last.data) < 1200 {
		t.Fatalf("the second validation left in %d bytes, want ≥1200", len(last.data))
	}
	if err := c.frames(spaceApplication, pathResponse(second), time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	pending = c.pathProbe.pending
	c.mu.Unlock()
	if pending {
		t.Fatal("the full-size validation's answer did not complete it")
	}

	// Unthrottled: ten 1000-byte sends all leave.
	before := len(writesTo(pc.recorded(), newAddr))
	payload := append([]byte{framePing}, make([]byte, 999)...)
	c.mu.Lock()
	for range 10 {
		if err := c.sendPacketLocked(spaceApplication, payload, sendOpts{}); err != nil {
			c.mu.Unlock()
			t.Fatal(err)
		}
	}
	c.mu.Unlock()
	if got := len(writesTo(pc.recorded(), newAddr)) - before; got != 10 {
		t.Errorf("%d of 10 datagrams left after validation, want all", got)
	}
}

// RFC 9000 §9.3.2: a migrated path whose validation fails sends the
// connection back to the last validated peer address — limit disarmed,
// identifier restored — where it used to stay on the dead path,
// amplification-limited, for good. §9.3.3: the old path is challenged at
// migration.
func TestUnvalidatedMigrationRevertsToTheLastValidatedPath(t *testing.T) {
	c, pc := newMigratableServer(t, "revert")
	tok := make([]byte, 16)
	if err := c.frames(spaceApplication, ncidFrame(1, 0, []byte("cli-cid1"), tok), time.Now()); err != nil {
		t.Fatal(err)
	}
	oldAddr, newAddr := fakeFuzzAddr("revert:peerA"), fakeFuzzAddr("revert:peerB")
	rxFromNewAddress(c, newAddr, 1200, true)
	if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
		t.Fatal(err)
	}
	old := writesTo(pc.recorded(), oldAddr)
	if len(old) != 1 || len(old[0].data) < 1200 || string(old[0].data[1:9]) != "peercid0" {
		t.Fatalf("want one ≥1200-byte challenge on the old path under its own identifier (§9.3.3), got %d datagrams", len(old))
	}

	c.mu.Lock()
	if !sameAddr(c.peer, newAddr) || string(c.dcid) != "cli-cid1" {
		c.mu.Unlock()
		t.Fatalf("the path did not move: peer %v dcid %q", c.peer, c.dcid)
	}
	now := c.pathProbe.sentAt
	for i := 0; i <= pathProbeMaxRetransmits; i++ {
		now = now.Add(time.Hour)
		c.pathProbeDeadlineLocked(now)
	}
	peer, dcid, ampl, pending, migrations := c.peer, string(c.dcid), c.amplActive, c.pathProbe.pending, c.migrations
	c.mu.Unlock()
	if !sameAddr(peer, oldAddr) || dcid != "peercid0" {
		t.Errorf("after the failed validation: peer %v dcid %q, want %v under peercid0 (§9.3.2)", peer, dcid, oldAddr)
	}
	if ampl || pending {
		t.Errorf("after reverting: amplActive=%v probing=%v, want both false", ampl, pending)
	}
	if migrations != 1 {
		t.Errorf("migrations = %d, want 1: a revert undoes a move, it is not one", migrations)
	}
	select {
	case <-c.Done():
		t.Fatalf("the connection ended: %v", c.Err())
	default:
	}
	if n := len(writesTo(pc.recorded(), oldAddr)); n < 1+pathProbeMaxRetransmits {
		t.Errorf("%d challenges on the old path, want it retransmitted with the new path's probe", n)
	}

	before := len(writesTo(pc.recorded(), oldAddr))
	payload := append([]byte{framePing}, make([]byte, 999)...)
	c.mu.Lock()
	for range 10 {
		_ = c.sendPacketLocked(spaceApplication, payload, sendOpts{})
	}
	c.mu.Unlock()
	if got := len(writesTo(pc.recorded(), oldAddr)) - before; got != 10 {
		t.Errorf("%d of 10 datagrams left on the reverted path, want all", got)
	}
}

// RFC 9000 §9.3.3: a migration forged from a copied packet is undone as
// soon as the legitimate peer's non-probing packets arrive again from the
// last validated path — no probe, no amplification limit on the way back.
func TestReturnToTheValidatedPathEndsAnUnprovenMigration(t *testing.T) {
	c, _ := newMigratableServer(t, "spoof")
	oldAddr := fakeFuzzAddr("spoof:peerA")
	rxFromNewAddress(c, fakeFuzzAddr("spoof:attacker"), 1200, true)
	if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
		t.Fatal(err)
	}
	rxFromNewAddress(c, oldAddr, 50, true)
	if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	peer, ampl, pending := c.peer, c.amplActive, c.pathProbe.pending
	c.mu.Unlock()
	if !sameAddr(peer, oldAddr) || ampl || pending {
		t.Errorf("peer %v amplActive=%v probing=%v, want back on %v unthrottled", peer, ampl, pending, oldAddr)
	}
}

// challengesTo counts the PATH_CHALLENGE frames that left for addr, under
// identifiers of eight bytes.
func challengesTo(t *testing.T, pc *recordingPC, addr net.Addr) int {
	t.Helper()
	n := 0
	for _, w := range writesTo(pc.recorded(), addr) {
		for _, f := range openShort(t, w.data, 8) {
			if f.Type == framePathChallenge {
				n++
			}
		}
	}
	return n
}

// validateBeforeMove has the client probe the server from addr, on the
// socket in use, and echo the challenge the answer carries (RFC 9000
// §9.6.3): the address is validated at full size before the client moves
// there.
func validateBeforeMove(t *testing.T, c *Conn, addr net.Addr, now time.Time) {
	t.Helper()
	rxFromNewAddress(c, addr, 1200, true)
	if err := c.frames(spaceApplication, append(varint.Append(nil, framePathChallenge), 1, 2, 3, 4, 5, 6, 7, 8), now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	var data [8]byte
	if len(c.answered) == 1 {
		data = c.answered[0].challenge
	}
	c.mu.Unlock()
	if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.answered) != 1 || !c.answered[0].validated || !c.answered[0].full {
		t.Fatalf("setup: addresses answered %+v; want %v alone, validated at full size", c.answered, addr)
	}
}

// RFC 9000 §9.3: "After changing the address to which it sends non-probing
// packets, an endpoint can abandon any path validation for other
// addresses." A client that moved to B, unproven, then to C, validated
// beforehand, leaves no probe of B behind: its resends would challenge C,
// and their silence would take the server off a path that works.
func TestAMoveToAValidatedAddressEndsTheProbeOfTheMoveBefore(t *testing.T) {
	c, pc := newMigratableServer(t, "prevalidated")
	tok := make([]byte, 16)
	now := time.Now()
	for seq, cid := range []string{"cli-cid1", "cli-cid2"} {
		if err := c.frames(spaceApplication, ncidFrame(uint64(seq+1), 0, []byte(cid), tok), now); err != nil {
			t.Fatal(err)
		}
	}
	addrB, addrC := fakeFuzzAddr("prevalidated:peerB"), fakeFuzzAddr("prevalidated:peerC")
	rxFromNewAddress(c, addrB, 1200, true)
	c.maybeMigrate([]Frame{{Type: framePing}}, now)
	c.mu.Lock()
	onB, pending := sameAddr(c.peer, addrB), c.pathProbe.pending
	c.mu.Unlock()
	if !onB || !pending {
		t.Fatalf("setup: on B %v, probe pending %v; want both", onB, pending)
	}
	validateBeforeMove(t, c, addrC, now)

	rxFromNewAddress(c, addrC, 1200, true)
	c.maybeMigrate([]Frame{{Type: framePing}}, now)
	before := challengesTo(t, pc, addrC)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !sameAddr(c.peer, addrC) || c.amplActive {
		t.Fatalf("after the move to C: on %v, under the amplification limit %v; want C, unlimited", c.peer, c.amplActive)
	}
	if c.pathProbe.pending {
		t.Error("the move to the validated C left the probe of B pending")
	}
	for range pathProbeMaxRetransmits + 2 {
		now = now.Add(time.Hour)
		c.pathProbeDeadlineLocked(now)
	}
	if !sameAddr(c.peer, addrC) || c.closeErr != nil {
		t.Errorf("after the probe timer ran out: on %v, ended with %v; want still on C", c.peer, c.closeErr)
	}
	if n := challengesTo(t, pc, addrC) - before; n != 0 {
		t.Errorf("%d challenges left for C, validated before the move; want none", n)
	}
}

// §19.16 bounds a retirement by what was sent, not by what was issued: a
// sequence whose NEW_CONNECTION_ID still waits on the control queue is one
// the peer cannot know, and retiring it is PROTOCOL_VIOLATION, the
// identifier left in place. Once the frame has left, the same retirement
// is legal. Before, the bound was the next sequence issued, and retiring a
// queued one dropped an identifier the queued frame then announced anyway.
func TestRetiringAnIdentifierNotYetSentIsAViolation(t *testing.T) {
	reg := newTestRegistrar()
	c := newConn(&fuzzSink{addr: "unsent:self"}, fakeFuzzAddr("unsent:peer"),
		[]byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	defer c.Close()
	c.mu.Lock()
	c.registrar = reg
	c.handshakeConfirmed = true
	c.hasPeerParams = true
	c.peerParams.ActiveConnIDLimit = 4
	c.issueLocalCIDsLocked() // 1..3 queued; no sealer, so none leaves
	var seq1CID []byte
	for _, e := range c.localCIDs {
		if e.seq == 1 {
			seq1CID = e.cid
		}
	}
	c.mu.Unlock()
	if seq1CID == nil {
		t.Fatal("setup: sequence 1 was not issued")
	}

	err := c.frames(spaceApplication, appendFrame(nil, frameRetireConnectionID, 1), time.Now())
	wantViolation(t, err, transportProtocolViolation, "retiring a sequence still queued")
	if !reg.has(seq1CID) {
		t.Error("the refused retirement dropped the identifier from routing")
	}

	installAppSealer(t, c)
	c.mu.Lock()
	c.flushControlLocked()
	queued := len(c.control)
	c.mu.Unlock()
	if queued != 0 {
		t.Fatalf("setup: %d bytes still queued after the flush", queued)
	}
	if err := c.frames(spaceApplication, appendFrame(nil, frameRetireConnectionID, 1), time.Now()); err != nil {
		t.Fatalf("retiring a sequence that was sent: %v", err)
	}
	if reg.has(seq1CID) {
		t.Error("the retired identifier still routes")
	}
}

// §5.1.2: NEW_CONNECTION_ID with Retire Prior To equal to its own sequence,
// sent over and over, makes this end queue one RETIRE_CONNECTION_ID per
// frame. While nothing drains the control queue — here no 1-RTT sealer, on
// the wire a peer withholding ACKs to keep the window shut — that queue
// used to grow without bound; past twice the advertised limit it is now
// CONNECTION_ID_LIMIT_ERROR.
func TestRetirementFloodIsBounded(t *testing.T) {
	c := newConn(&fuzzSink{addr: "flood:self"}, fakeFuzzAddr("flood:peer"),
		[]byte("initial0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	c.pinPeerSCID([]byte("srv-cid0"))
	tok := make([]byte, 16)

	limit := int(max(2*c.params.ActiveConnIDLimit, 8))
	var err error
	seq := uint64(1)
	for ; seq <= 1000 && err == nil; seq++ {
		cid := []byte{'f', 'l', 'o', 'o', 'd', byte(seq >> 16), byte(seq >> 8), byte(seq)}
		err = c.frames(spaceApplication, ncidFrame(seq, seq, cid, tok), time.Now())
	}
	wantViolation(t, err, transportConnectionIDLimit, "an unending retirement flood")
	if retired := len(controlFrames(t, c)); retired > limit {
		t.Errorf("%d frames queued, over the bound of %d", retired, limit)
	}
	if seq > uint64(limit)+2 {
		t.Errorf("the flood ran %d frames before being refused, want about %d", seq-1, limit+1)
	}
}

// Draining the control queue resets the count: retirements a peer forces
// at the pace they leave are not a flood.
func TestRetirementsThatLeaveDoNotAccumulate(t *testing.T) {
	c := newConn(&fuzzSink{addr: "drain:self"}, fakeFuzzAddr("drain:peer"),
		[]byte("initial0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.pinPeerSCID([]byte("srv-cid0"))
	tok := make([]byte, 16)
	for seq := uint64(1); seq <= 100; seq++ {
		cid := []byte{'d', 'r', 'a', 'i', 'n', byte(seq >> 16), byte(seq >> 8), byte(seq)}
		if err := c.frames(spaceApplication, ncidFrame(seq, seq, cid, tok), time.Now()); err != nil {
			t.Fatalf("sequence %d: %v", seq, err)
		}
		c.mu.Lock()
		c.flushControlLocked()
		c.mu.Unlock()
	}
}

// openAppPackets decrypts every datagram a recordingPC captured from a Conn
// that installAppSealer armed, and parses their frames: a cut that fell
// inside a frame would not parse.
func openAppPackets(t *testing.T, c *Conn, pc *recordingPC) [][]Frame {
	t.Helper()
	sec, err := initialSecrets([]byte("appkeys0"))
	if err != nil {
		t.Fatal(err)
	}
	opener, err := newPacketOpener(sec.Client)
	if err != nil {
		t.Fatal(err)
	}
	var out [][]Frame
	for i, w := range pc.recorded() {
		// The DPLPMTUD probe (pmtu.go) is the one datagram sized past
		// maxDatagram, by design; everything else is bounded by it.
		if len(w.data) > c.maxDatagram && len(w.data) != pmtuCommonSize {
			t.Errorf("datagram %d is %d bytes, over maxDatagram %d", i, len(w.data), c.maxDatagram)
		}
		payload, _, err := opener.Open(w.data, 1+len(c.dcid), 0)
		if err != nil {
			t.Fatalf("datagram %d does not open: %v", i, err)
		}
		frames, err := parseFrames(nil, payload)
		if err != nil {
			t.Fatalf("datagram %d does not parse: %v", i, err)
		}
		out = append(out, frames)
	}
	return out
}

// Four hundred RETIRE_CONNECTION_ID frames fit one 1200-byte packet, each
// legal when read — the sequences are predictable — and each used to queue
// a 29-byte NEW_CONNECTION_ID: the control queue grew ten times faster
// than the peer's line. Now the flood stops at the first replacement still
// queued, a sequence never sent (§19.16), and at most the active limit
// of replacements wait on the queue. The registrar's table never holds
// more identifiers than the limit either.
func TestRetirementChainIsBounded(t *testing.T) {
	reg := newTestRegistrar()
	pc := &recordingPC{addr: fakeFuzzAddr("chain:self")}
	c := newConn(pc, fakeFuzzAddr("chain:peer"),
		[]byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	c.registrar = reg
	c.handshakeConfirmed = true
	c.hasPeerParams = true
	c.peerParams.ActiveConnIDLimit = 4
	c.issueLocalCIDsLocked()
	c.flushControlLocked() // the first issuance leaves; the queue is empty
	c.mu.Unlock()

	var flood []byte
	for seq := uint64(1); seq <= 400; seq++ {
		flood = appendFrame(flood, frameRetireConnectionID, seq)
	}
	err := c.frames(spaceApplication, flood, time.Now())
	wantViolation(t, err, transportProtocolViolation, "retiring past what was issued")

	c.mu.Lock()
	queued, newCIDs, nextSeq, locals := len(c.control), len(c.controlNewCIDs), c.nextLocalSeq, len(c.localCIDs)
	c.mu.Unlock()
	const limit = 4
	var issued int
	for _, f := range controlFrames(t, c) {
		if f.Type == frameNewConnectionID {
			issued++
		}
	}
	if issued > limit || newCIDs != issued {
		t.Errorf("%d NEW_CONNECTION_ID frames queued (counter %d), want at most %d", issued, newCIDs, limit)
	}
	if queued > limit*29 {
		t.Errorf("the control queue holds %d bytes after a 400-frame flood, want at most %d", queued, limit*29)
	}
	if nextSeq > 2*limit {
		t.Errorf("nextLocalSeq = %d after the flood, want at most %d: issuance did not stop", nextSeq, 2*limit)
	}
	if n := len(reg.table); n > limit || locals > limit {
		t.Errorf("%d identifiers routed, %d active, want at most %d", n, locals, limit)
	}
	openAppPackets(t, c, pc) // nothing that left exceeded maxDatagram
}

// Once the queue drains, the deficit a bounded issuance left is made up:
// the flush after the next processed packet issues the missing
// identifiers. The queue reaches its bound only with replacements the peer
// no longer counts as active, those a Retire Prior To asked back while
// they waited, as a Rebind's renewal does (renewLocalCIDsLocked): a
// retirement of one still queued is refused (§19.16).
func TestRetirementDeficitIsMadeUpOnFlush(t *testing.T) {
	reg := newTestRegistrar()
	pc := &recordingPC{addr: fakeFuzzAddr("deficit:self")}
	c := newConn(pc, fakeFuzzAddr("deficit:peer"),
		[]byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	c.registrar = reg
	c.handshakeConfirmed = true
	c.hasPeerParams = true
	c.peerParams.ActiveConnIDLimit = 4
	c.issueLocalCIDsLocked()
	c.flushControlLocked()
	c.mu.Unlock()

	// Retire 1..3, sent: their replacements 4..6 wait on the queue.
	var retire []byte
	for seq := uint64(1); seq <= 3; seq++ {
		retire = appendFrame(retire, frameRetireConnectionID, seq)
	}
	if err := c.frames(spaceApplication, retire, time.Now()); err != nil {
		t.Fatalf("retiring what was sent: %v", err)
	}
	c.mu.Lock()
	c.localRetirePrior = c.nextLocalSeq // 0 and 4..6 asked back
	c.issueLocalCIDsLocked()            // 7 fills the queue to its bound
	before := c.activeLocalCIDsLocked()
	c.flushControlLocked()
	after, pending := c.activeLocalCIDsLocked(), len(c.controlNewCIDs)
	c.mu.Unlock()
	if before != 1 {
		t.Errorf("%d identifiers active after the queue filled, want 1 (sequence 7)", before)
	}
	if after != 4 || pending != 0 {
		t.Errorf("after the flush: %d active, %d replacements still queued, want 4 and 0", after, pending)
	}
	for _, frames := range openAppPackets(t, c, pc) {
		for _, f := range frames {
			if f.Type == frameNewConnectionID && f.value >= 8 && reg.has(f.Data[:len(f.Data)-16]) {
				return // a top-up identifier left, and it routes
			}
		}
	}
	t.Error("no top-up NEW_CONNECTION_ID (sequence 8 or above) was sent")
}

// A queue longer than one packet leaves in several, each under
// maxDatagram and cut on a frame boundary, grants first; the counters
// follow the frames out. The control flush used to copy the whole queue
// into one packet — 11.5 KB observed on a 1200-byte path.
func TestQueuedFramesLeaveWithinTheMTU(t *testing.T) {
	pc := &recordingPC{addr: fakeFuzzAddr("mtu:self")}
	c := newConn(pc, fakeFuzzAddr("mtu:peer"),
		[]byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	for i := range 100 {
		c.grants = appendFrame(c.grants, frameMaxStreamData, uint64(i)<<40, 1<<40) // 17 bytes each
	}
	for i := range 60 {
		c.control = appendFrame(c.control, frameStreamDataBlocked, uint64(i)<<40, 1<<40)
	}
	for seq := range uint64(20) {
		c.control = appendFrame(c.control, frameRetireConnectionID, seq)
		c.controlRetires = append(c.controlRetires, seq)
	}
	queued := len(c.grants) + len(c.control)
	c.flushControlLocked()
	left, retires := len(c.grants)+len(c.control), len(c.controlRetires)
	c.mu.Unlock()
	if left != 0 || retires != 0 {
		t.Fatalf("%d bytes and %d retirements still queued after the flush, want none", left, retires)
	}
	packets := openAppPackets(t, c, pc)
	if len(packets) < queued/c.maxDatagram+1 {
		t.Errorf("%d bytes of frames left in %d packets, want at least %d", queued, len(packets), queued/c.maxDatagram+1)
	}
	var grants, blocked, retired int
	grantsDone := false
	for _, frames := range packets {
		for _, f := range frames {
			switch f.Type {
			case frameMaxStreamData:
				grants++
				if grantsDone {
					t.Error("a grant left after a control frame: grants go first")
				}
			case frameStreamDataBlocked:
				blocked++
				grantsDone = true
			case frameRetireConnectionID:
				retired++
				grantsDone = true
			}
		}
	}
	if grants != 100 || blocked != 60 || retired != 20 {
		t.Errorf("%d grants, %d blocked, %d retirements left, want 100, 60, 20", grants, blocked, retired)
	}
}

// What rides a data packet is cut to the room beside it: a full stream
// chunk with a long queue waiting still leaves under maxDatagram, and the
// rest of the queue leaves on its own afterwards.
func TestQueueRidingADataPacketIsCutToTheRoom(t *testing.T) {
	pc := &recordingPC{addr: fakeFuzzAddr("ride:self")}
	c := newConn(pc, fakeFuzzAddr("ride:peer"),
		[]byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	for i := range 100 {
		c.grants = appendFrame(c.grants, frameMaxStreamData, uint64(i)<<40, 1<<40)
	}
	chunk := []byte{frameStream | 0x02} // length present, offset 0
	chunk = varint.Append(chunk, 4)
	chunk = varint.Append(chunk, uint64(c.maxStreamChunk()-8))
	chunk = append(chunk, make([]byte, c.maxStreamChunk()-len(chunk))...)
	if err := c.sendPacketLocked(spaceApplication, chunk, sendOpts{}); err != nil {
		t.Fatal(err)
	}
	c.mu.Unlock()
	packets := openAppPackets(t, c, pc)
	if len(packets) != 1 {
		t.Fatalf("%d packets left, want the one data packet", len(packets))
	}
	var rode int
	for _, f := range packets[0] {
		if f.Type == frameMaxStreamData {
			rode++
		}
	}
	if rode == 0 || rode == 100 {
		t.Errorf("%d grants rode the data packet, want some but not all 100", rode)
	}
	c.mu.Lock()
	c.flushControlLocked()
	left := len(c.grants)
	c.mu.Unlock()
	if left != 0 {
		t.Errorf("%d bytes of grants still queued after the flush", left)
	}
	openAppPackets(t, c, pc)
}

// RFC 9000 §18.2: disable_active_migration is a zero-length value, read and
// announced; one that carries bytes is TRANSPORT_PARAMETER_ERROR (§7.4,
// invalid value), and one repeated is refused like every known identifier.
func TestDisableActiveMigrationParameter(t *testing.T) {
	p := DefaultConfig()
	again, err := parseParameters(appendParameters(nil, p.TransportParameters))
	if err != nil {
		t.Fatal(err)
	}
	if again.DisableActiveMigration {
		t.Fatal("the default parameters announce disable_active_migration")
	}
	p.DisableActiveMigration = true
	raw := appendParameters(nil, p.TransportParameters)
	again, err = parseParameters(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !again.DisableActiveMigration {
		t.Fatal("disable_active_migration did not survive the round trip")
	}

	wantParamError := func(t *testing.T, raw []byte, what string) {
		t.Helper()
		_, err := parseParameters(raw)
		te := &transportError{}
		if !errors.As(err, &te) || te.code != transportParameterError {
			t.Errorf("%s: %v, want TRANSPORT_PARAMETER_ERROR", what, err)
		}
	}
	oneByte := varint.Append(nil, paramDisableActiveMigration)
	oneByte = varint.Append(oneByte, 1)
	oneByte = append(oneByte, 0)
	wantParamError(t, oneByte, "a one-byte disable_active_migration")
	twice := varint.Append(nil, paramDisableActiveMigration)
	twice = varint.Append(twice, 0)
	wantParamError(t, append(twice, twice...), "disable_active_migration twice")
}

// RFC 9000 §18.2: a client whose server announced disable_active_migration
// refuses Rebind — nothing leaves on the new socket, the connection keeps
// the old one — until it has moved to that server's preferred address,
// after which the handshake's address is no longer the one it sends to.
// TestRebindValidatedByAResponseIsNotFatal is the control without the
// parameter.
func TestRebindRefusedWhenMigrationIsDisabled(t *testing.T) {
	old := &recordingPC{addr: fakeFuzzAddr("dam:old")}
	peer := fakeFuzzAddr("dam:peer")
	c := newConn(old, peer, []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.peerParams.DisableActiveMigration = true
	c.hasPeerParams = true
	// The identifier a preferred_address always brings (sequence 1, as
	// handlePeerParameters keeps it) and nothing has used: a Rebind that got
	// past the guard would send under it, so a refusal that failed to hold
	// would show as a datagram on the new socket.
	c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("peercid1")})
	c.mu.Unlock()

	fresh := &recordingPC{addr: fakeFuzzAddr("dam:new")}
	if err := c.Rebind(fresh); !errors.Is(err, ErrMigrationDisabled) {
		t.Errorf("Rebind under disable_active_migration: %v, want ErrMigrationDisabled", err)
	}
	if n := len(fresh.recorded()); n != 0 {
		t.Errorf("%d datagrams left on the new socket after a refused Rebind", n)
	}
	c.mu.Lock()
	if c.pc != old {
		t.Error("a refused Rebind replaced the socket")
	}
	if c.pathProbe.pending {
		t.Error("a refused Rebind started a path probe")
	}
	// A preferred address offered but not yet adopted changes nothing:
	// the connection still sends to the handshake's address.
	c.preferred = fakeFuzzAddr("dam:preferred")
	c.mu.Unlock()
	if err := c.Rebind(fresh); !errors.Is(err, ErrMigrationDisabled) {
		t.Errorf("Rebind with a preferred address not yet adopted: %v, want ErrMigrationDisabled", err)
	}
	// A preferred address equal to the handshake's own is no move at all:
	// the connection still sends to the address the handshake used.
	c.mu.Lock()
	c.preferred = c.handshakePeer
	c.mu.Unlock()
	if err := c.Rebind(fresh); !errors.Is(err, ErrMigrationDisabled) {
		t.Errorf("Rebind with a preferred address equal to the handshake's: %v, want ErrMigrationDisabled", err)
	}
	if n := len(fresh.recorded()); n != 0 {
		t.Errorf("%d datagrams left on the new socket after a refused Rebind", n)
	}
	c.mu.Lock()
	c.preferred = fakeFuzzAddr("dam:preferred")
	c.mu.Unlock()
	// Once adopted — the connection sends to the preferred address, as
	// adoptPreferredPathLocked leaves it — §18.2's last sentence applies.
	c.mu.Lock()
	c.setPeerLocked(c.preferred)
	c.mu.Unlock()
	if err := c.Rebind(fresh); err != nil {
		t.Fatalf("Rebind after acting on preferred_address: %v", err)
	}
	if n := len(fresh.recorded()); n != 1 {
		t.Errorf("%d datagrams left on the new socket after Rebind, want 1 (the PATH_CHALLENGE)", n)
	}
}

// RFC 9000 §8.2.2 and §8: every PATH_CHALLENGE is answered, and what goes
// to an address off the path — never validated, since a probing-only packet
// does not move the path — stays under three times what that address sent.
// One packet of k challenges used to earn k datagrams of 1200 bytes each: a
// reflection of k× toward a spoofed source. Now its k answers share one
// expanded datagram, and the address's own books cap the rest.
func TestOffPathChallengesShareOneDatagramWithinBudget(t *testing.T) {
	c, pc := newMigratableServer(t, "budget")
	source := fakeFuzzAddr("budget:peerB")
	const k = 8
	var challenges []byte
	for i := range k {
		challenges = varint.Append(challenges, framePathChallenge)
		challenges = append(challenges, bytes.Repeat([]byte{byte(i + 1)}, 8)...)
	}
	rxFromNewAddress(c, source, 1200, true)
	if err := c.frames(spaceApplication, challenges, time.Now()); err != nil {
		t.Fatal(err)
	}
	writes := pc.recorded()
	if len(writes) != 1 {
		t.Fatalf("%d datagrams answered one packet of %d challenges, want 1", len(writes), k)
	}
	if !sameAddr(writes[0].to, source) || len(writes[0].data) != 1200 {
		t.Errorf("the answer is %d bytes to %v, want 1200 to %v", len(writes[0].data), writes[0].to, source)
	}
	if got := countFrames(t, c, writes[0].data, framePathResponse); got != k {
		t.Errorf("the datagram carries %d PATH_RESPONSE frames, want %d", got, k)
	}

	// The books: 1200 received funds 3600; two more such packets spend it
	// (1200 each), and a fourth answer — nothing more received — is
	// withheld rather than sent past the limit.
	for range 2 {
		if err := c.frames(spaceApplication, challenges, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.frames(spaceApplication, challenges, time.Now()); err != nil {
		t.Fatal(err)
	}
	var total int
	for _, w := range pc.recorded() {
		if sameAddr(w.to, source) {
			total += len(w.data)
		}
	}
	if total > 3*1200 {
		t.Errorf("%d bytes went to an address that sent 1200: past the 3× limit (§8)", total)
	}
	if total != 3*1200 {
		t.Errorf("%d bytes went to the source, want exactly the 3600 its datagram funds", total)
	}
}

// countFrames opens a short-header datagram c sealed (the test key serves
// both directions) and counts the frames of type typ in it.
func countFrames(t *testing.T, c *Conn, datagram []byte, typ byte) int {
	t.Helper()
	sec, err := initialSecrets([]byte("appkeys0"))
	if err != nil {
		t.Fatal(err)
	}
	opener, err := newPacketOpener(sec.Client)
	if err != nil {
		t.Fatal(err)
	}
	payload, _, err := opener.Open(append([]byte(nil), datagram...), 1+len(c.dcid), 0)
	if err != nil {
		t.Fatalf("the datagram does not open: %v", err)
	}
	frames, err := parseFrames(nil, payload)
	if err != nil {
		t.Fatalf("the payload does not parse: %v", err)
	}
	n := 0
	for _, f := range frames {
		if f.Type == typ {
			n++
		}
	}
	return n
}

// RFC 9000 §9.4: "Packets sent on the old path MUST NOT contribute to
// congestion control or RTT estimation for the new path." The flight the
// migration finds in the record is still owed — a lost payload is queued
// again — but its loss is no congestion event for the fresh window, its
// acknowledgement releases nothing from a flight it never joined and dates
// no round trip. Packets sent after the move are the new path's own: their
// loss halves the window as ever.
func TestOldPathFlightDoesNotShapeTheNewPath(t *testing.T) {
	c, _ := newMigratableServer(t, "flight")
	tok := make([]byte, 16)
	if err := c.frames(spaceApplication, ncidFrame(1, 0, []byte("cli-cid1"), tok), time.Now()); err != nil {
		t.Fatal(err)
	}

	// Ten packets in flight on the old path.
	before := time.Now().Add(-10 * time.Millisecond)
	c.mu.Lock()
	sp := &c.spaces[spaceApplication]
	for pn := range uint64(10) {
		sp.sent.record(sentPacket{pn: pn, sentAt: before, size: 1200, ackEliciting: true, payload: []byte{framePing}})
	}
	sp.nextPN = 10
	c.cc.onSent(before, 12_000)
	c.mu.Unlock()

	rxFromNewAddress(c, fakeFuzzAddr("flight:peerB"), 1200, true)
	if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	migrations, flightAfterMove := c.migrations, c.reno().inFlight
	c.mu.Unlock()
	if migrations != 1 {
		t.Fatalf("migrations = %d, want 1", migrations)
	}

	// The peer acknowledges the old path's packet 9 alone: 0 to 6 are lost
	// by the packet threshold, 9 is newly acknowledged and ack-eliciting.
	var peer ackTracker
	peer.record(9, time.Now())
	if err := c.handleAck(spaceApplication, ackFrameFor(t, &peer), time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	cwnd, sampled, flight, queued := c.reno().cwnd, c.rtt.sampled, c.reno().inFlight, sp.retrans.len()
	c.mu.Unlock()
	if want := newNewReno(1200).cwnd; cwnd != want {
		t.Errorf("cwnd = %d after the old path's losses, want the initial %d (§9.4)", cwnd, want)
	}
	if sampled {
		t.Error("the old path's acknowledgement gave the new path a round-trip sample (§9.4)")
	}
	if flight != flightAfterMove {
		t.Errorf("in flight = %d after the old path's acknowledgement, want %d: those bytes were never the new path's", flight, flightAfterMove)
	}
	if queued != 7 {
		t.Errorf("%d payloads queued for retransmission, want 7: the old path's losses are still owed", queued)
	}

	// Witness: ten packets sent on the new path, seven of them lost.
	after := time.Now()
	c.mu.Lock()
	base := sp.nextPN
	for i := range uint64(10) {
		sp.sent.record(sentPacket{pn: base + i, sentAt: after, size: 1200, ackEliciting: true, payload: []byte{framePing}})
	}
	sp.nextPN = base + 10
	c.cc.onSent(after, 12_000)
	c.mu.Unlock()
	// Read 10 ms after the send: Windows reads the monotonic clock at the
	// system timer's resolution, so an acknowledgement read on the send's
	// tick measures a round trip of zero, which is no sample. (Sending
	// earlier instead would date the packets before the move, onto the old
	// path.)
	acked := after.Add(10 * time.Millisecond)
	peer.record(base+9, acked)
	if err := c.handleAck(spaceApplication, ackFrameFor(t, &peer), acked); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	cwnd, sampled = c.reno().cwnd, c.rtt.sampled
	c.mu.Unlock()
	// The batch's loss halves the window first, and the acknowledged
	// packet, sent before the recovery period that loss opened, grows
	// nothing (RFC 9002 A.7, B.5).
	if want := newNewReno(1200).cwnd / 2; cwnd != want {
		t.Errorf("cwnd = %d after the new path's own losses, want %d: a loss on this path is a congestion event", cwnd, want)
	}
	if !sampled {
		t.Error("the new path's acknowledgement gave no round-trip sample")
	}
}

// challengeFromNewAddress builds a confirmed server whose peer pool holds
// "peercid0", in use on the path, plus fresh identifiers "peercid1",
// "peercid2", …, and feeds it one sealed 1-RTT datagram from a new address,
// naming the local identifier given and carrying a PATH_CHALLENGE padded to
// 1200 bytes: RFC 9000 §9.5's probe of a new path when the identifier is
// not the path's, a NAT rebinding when it is. The challenge must have drawn
// one answer, to the new address. Returns what it takes to send more from
// that address.
func challengeFromNewAddress(t *testing.T, named []byte, fresh int) (c *Conn, pc *recordingPC, newAddr net.Addr, seal func(pn uint64, payload []byte) []byte) {
	t.Helper()
	c, pc, newAddr, seal = sendChallengeFromNewAddress(t, named, fresh)
	w := pc.recorded()
	if len(w) != 1 || !sameAddr(w[0].to, newAddr) {
		t.Fatalf("writes = %d, want one to %v", len(w), newAddr)
	}
	return c, pc, newAddr, seal
}

// sendChallengeFromNewAddress is challengeFromNewAddress without the check
// on what the challenge drew.
func sendChallengeFromNewAddress(t *testing.T, named []byte, fresh int) (c *Conn, pc *recordingPC, newAddr net.Addr, seal func(pn uint64, payload []byte) []byte) {
	t.Helper()
	pc = &recordingPC{addr: fakeFuzzAddr("np:self")}
	c = newConn(pc, fakeFuzzAddr("np:peerA"), []byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	secrets, err := initialSecrets([]byte("np secrets"))
	if err != nil {
		t.Fatal(err)
	}
	opener, _ := newPacketOpener(secrets.Client)
	sealer, _ := newPacketSealer(secrets.Server)
	peerSealer, _ := newPacketSealer(secrets.Client)
	c.mu.Lock()
	c.spaces[spaceApplication].opener = opener
	c.spaces[spaceApplication].sealer = sealer
	c.handshakeConfirmed = true
	c.localCIDs = append(c.localCIDs, localCID{seq: 1, cid: []byte("selfcid1")})
	for i := 1; i <= fresh; i++ {
		c.peerCIDs = append(c.peerCIDs, peerCID{seq: uint64(i), cid: []byte("peercid" + string(rune('0'+i)))})
	}
	c.mu.Unlock()
	seal = func(pn uint64, payload []byte) []byte {
		const pnLen = 4
		header := []byte{0x40 | byte(pnLen-1)}
		header = append(header, named...)
		pnOffset := len(header)
		header = append(header, byte(pn>>24), byte(pn>>16), byte(pn>>8), byte(pn))
		pkt, err := peerSealer.Seal(nil, header, payload, pn, pnOffset, pnLen)
		if err != nil {
			t.Fatal(err)
		}
		return pkt
	}
	challenge := varint.Append(nil, framePathChallenge)
	challenge = append(challenge, 1, 2, 3, 4, 5, 6, 7, 8)
	challenge = append(challenge, make([]byte, 1200-len(challenge)-1-8-4-16)...) // PADDING frames
	newAddr = fakeFuzzAddr("np:peerB")
	if err := c.receive(seal(1, challenge), newAddr); err != nil {
		t.Fatal(err)
	}
	return c, pc, newAddr, seal
}

// answerDCID is the destination identifier named by the short header of the
// n-th datagram recorded toward to, identifiers being 8 bytes in these
// tests. Filtered by address because the connection also writes to the
// path in use on its own clock — the delayed ACK for the challenge, when
// the test is stalled past ackTimerDelay — and that datagram is not an
// answer.
func answerDCID(t *testing.T, pc *recordingPC, to net.Addr, n int) []byte {
	t.Helper()
	for _, w := range pc.recorded() {
		if !sameAddr(w.to, to) {
			continue
		}
		if n == 0 {
			return w.data[1:9]
		}
		n--
	}
	t.Fatalf("fewer than %d datagrams were written to %v", n+1, to)
	return nil
}

// RFC 9000 §9.5: a peer probing a new path does so under a new identifier
// of this end, and the answer must not name the identifier in use toward
// the old address, or an observer links the two paths. The answer takes a
// pooled identifier never used, a repeat of the challenge the same one,
// and the migration that follows adopts it rather than burning another.
func TestNewPathChallengeIsAnsweredUnderAFreshCID(t *testing.T) {
	c, pc, newAddr, seal := challengeFromNewAddress(t, []byte("selfcid1"), 2)
	if got := answerDCID(t, pc, newAddr, 0); !bytes.Equal(got, []byte("peercid1")) {
		t.Fatalf("answer to the new address names %q, want the never-used peercid1", got)
	}
	// The repeat (the first answer may have been lost) names the same one.
	challenge := varint.Append(nil, framePathChallenge)
	challenge = append(challenge, 8, 7, 6, 5, 4, 3, 2, 1)
	challenge = append(challenge, make([]byte, 1200-len(challenge)-1-8-4-16)...)
	if err := c.receive(seal(2, challenge), newAddr); err != nil {
		t.Fatal(err)
	}
	if got := answerDCID(t, pc, newAddr, 1); !bytes.Equal(got, []byte("peercid1")) {
		t.Fatalf("repeated answer names %q, want peercid1 again", got)
	}
	// The migration adopts the identifier the answers went under.
	if err := c.receive(seal(3, varint.Append(nil, framePing)), newAddr); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	dcid, seq, migrations := c.dcid, c.currentPeerSeq, c.migrations
	var unused []uint64
	for _, e := range c.peerCIDs {
		if !e.used {
			unused = append(unused, e.seq)
		}
	}
	c.mu.Unlock()
	if migrations != 1 || !bytes.Equal(dcid, []byte("peercid1")) || seq != 1 {
		t.Errorf("after the migration dcid = %q (seq %d, migrations %d), want peercid1 (seq 1, 1 migration)", dcid, seq, migrations)
	}
	if len(unused) != 1 || unused[0] != 2 {
		t.Errorf("unused peer identifiers = %v, want [2]: the migration adopted the answer's rather than taking another", unused)
	}
}

// §9.5's exception: a challenge from a new address under the identifier
// the path in use already names is a NAT rebinding, and the current
// identifier serves.
func TestRebindChallengeIsAnsweredUnderTheCurrentCID(t *testing.T) {
	_, pc, newAddr, _ := challengeFromNewAddress(t, []byte("selfcid0"), 2)
	if got := answerDCID(t, pc, newAddr, 0); !bytes.Equal(got, []byte("peercid0")) {
		t.Fatalf("answer to the rebound address names %q, want the current peercid0", got)
	}
}

// With no pooled identifier to take, a challenge from a new path goes
// unanswered (RFC 9000 §9.5, mayFollowLocked): an answer under the
// identifier in use toward the old address would link the two. It used to
// go under the current one, §8.2.2's MUST taken over §9.5's.
func TestNewPathChallengeWithAnEmptyPoolGoesUnanswered(t *testing.T) {
	_, pc, newAddr, _ := sendChallengeFromNewAddress(t, []byte("selfcid1"), 0)
	for _, w := range pc.recorded() {
		if sameAddr(w.to, newAddr) {
			t.Fatalf("a datagram left for %v under %q with no identifier never used", newAddr, w.data[1:9])
		}
	}
}

// framesSentTo decrypts the datagrams challengeFromNewAddress's server
// wrote to addr and returns their frames, in order.
func framesSentTo(t *testing.T, pc *recordingPC, addr net.Addr) []Frame {
	t.Helper()
	secrets, err := initialSecrets([]byte("np secrets"))
	if err != nil {
		t.Fatal(err)
	}
	opener, err := newPacketOpener(secrets.Server)
	if err != nil {
		t.Fatal(err)
	}
	var frames []Frame
	for _, w := range pc.recorded() {
		if !sameAddr(w.to, addr) {
			continue
		}
		h, err := parseShortHeader(append([]byte(nil), w.data...), 8)
		if err != nil {
			t.Fatal(err)
		}
		payload, _, err := opener.Open(h.Raw, h.PNOffset, 0)
		if err != nil {
			t.Fatal(err)
		}
		fs, err := parseFrames(nil, payload)
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, fs...)
	}
	return frames
}

// RFC 9000 §9.6.3: "Servers SHOULD initiate path validation to the
// client's new address upon receiving a probe packet from a different
// address." The answer to a probe from a new address carries the server's
// own PATH_CHALLENGE toward it; once the client echoes it, the client's
// move there needs no validation of its own — no amplification limit, no
// challenge in flight. A probe used to draw the answer alone, the address
// challenged only at the client's first non-probing packet, a round trip
// later.
func TestAServerChallengesTheNewAddressAClientProbesFrom(t *testing.T) {
	c, pc, newAddr, seal := challengeFromNewAddress(t, []byte("selfcid1"), 2)
	var challenge []byte
	for _, f := range framesSentTo(t, pc, newAddr) {
		if f.Type == framePathChallenge {
			challenge = f.Data
		}
	}
	if len(challenge) != 8 {
		t.Fatalf("the answer to a probe from %v carries no PATH_CHALLENGE of the server's: %+v", newAddr, framesSentTo(t, pc, newAddr))
	}

	// The client echoes it from there, then moves there.
	padded := func(payload []byte) []byte {
		return append(payload, make([]byte, 1200-len(payload)-1-8-4-16)...)
	}
	if err := c.receive(seal(2, padded(append(varint.Append(nil, framePathResponse), challenge...))), newAddr); err != nil {
		t.Fatal(err)
	}
	if err := c.receive(seal(3, padded([]byte{framePing})), newAddr); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.migrations != 1 || !sameAddr(c.peer, newAddr) {
		t.Fatalf("the client's move was not followed: %d migrations, peer %v", c.migrations, c.peer)
	}
	if c.amplActive || c.pathProbe.pending {
		t.Errorf("a move to an address that answered the server's challenge: amplification limit %v, challenge in flight %v; want neither", c.amplActive, c.pathProbe.pending)
	}
}

// RFC 9000 §9.5: "an endpoint MUST NOT reuse a connection ID when sending
// to more than one destination address", and §9.3: a recipient with no
// unused identifier from the peer "will not be able to send anything on
// the new path until the peer provides one". A peer that moves under a new
// identifier of this end, leaving no spare one, is not followed: nothing
// leaves for its new address and the connection keeps its path, until the
// peer issues one and its next packet moves the connection under it. The
// section's one exception, a NAT rebinding — the path's own identifier of
// this end, from a new address — is followed under the current
// identifier. migrateLocked used to follow either way, under a used
// identifier or the current one, whatever the packet named.
func TestMigrationWithoutASpareIdentifierDoesNotReuseAnIdentifierAcrossAddresses(t *testing.T) {
	// moveTo feeds c a non-probing packet from addr naming this end's
	// identifier of sequence named.
	moveTo := func(t *testing.T, c *Conn, addr net.Addr, named uint64) {
		t.Helper()
		rxFromNewAddress(c, addr, 1200, true)
		c.mu.Lock()
		c.rxLocalCIDSeq = named
		c.mu.Unlock()
		if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		c.flushControlLocked()
		c.mu.Unlock()
	}
	// state is the migrations made and the identifier sent under.
	state := func(c *Conn) (uint64, string) {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.migrations, string(c.dcid)
	}
	// under is the set of identifiers each destination was sent under.
	under := func(pc *recordingPC) map[string]map[string]bool {
		ids := map[string]map[string]bool{}
		for _, w := range pc.recorded() {
			to := w.to.String()
			if ids[to] == nil {
				ids[to] = map[string]bool{}
			}
			ids[to][string(w.data[1:9])] = true
		}
		return ids
	}

	t.Run("a new identifier, none spare", func(t *testing.T) {
		c, pc := newMigratableServer(t, "spare")
		peerA, peerB := fakeFuzzAddr("spare:peerA"), fakeFuzzAddr("spare:peerB")
		moveTo(t, c, peerB, 1)
		if migrated, dcid := state(c); migrated != 0 || dcid != "peercid0" {
			t.Fatalf("with no spare identifier: %d migrations, sending under %q; want none, under peercid0", migrated, dcid)
		}
		if ids := under(pc); len(ids[peerB.String()]) != 0 {
			t.Fatalf("datagrams left for %v under %v with no spare identifier", peerB, ids[peerB.String()])
		}

		// The peer issues one: its next packet moves the connection there.
		c.mu.Lock()
		c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("peercid1")})
		c.mu.Unlock()
		moveTo(t, c, peerB, 1)
		if migrated, dcid := state(c); migrated != 1 || dcid != "peercid1" {
			t.Fatalf("with peercid1 issued: %d migrations, sending under %q; want one, under peercid1", migrated, dcid)
		}
		ids := under(pc)
		for id := range ids[peerA.String()] {
			if ids[peerB.String()][id] {
				t.Fatalf("identifier %q sent toward both %v and %v: %v", id, peerA, peerB, ids)
			}
		}
		if len(ids[peerB.String()]) == 0 {
			t.Fatalf("nothing left for %v once it had an identifier: %v", peerB, ids)
		}
	})

	t.Run("a NAT rebinding", func(t *testing.T) {
		c, pc := newMigratableServer(t, "nat")
		peerB := fakeFuzzAddr("nat:peerB")
		moveTo(t, c, peerB, 0)
		if migrated, dcid := state(c); migrated != 1 || dcid != "peercid0" {
			t.Fatalf("a rebinding with no spare identifier: %d migrations, sending under %q; want one, under peercid0", migrated, dcid)
		}
		if ids := under(pc)[peerB.String()]; !ids["peercid0"] || len(ids) != 1 {
			t.Fatalf("toward the rebound address under %v, want peercid0 alone", ids)
		}
	})
}

// RFC 9000 §9.5: a new local address never sends under a connection
// identifier another local address used. Rebind therefore needs an
// identifier never used on any path, and is refused — nothing moved — when
// the server issued none: before its NEW_CONNECTION_ID frames, and one
// Rebind past what it issued. Until 2026-10-21 the switch's result was
// ignored and the new socket sent under the old path's identifier.
func TestRebindNeedsAFreshConnectionID(t *testing.T) {
	first := &recordingPC{addr: fakeFuzzAddr("fresh:first")}
	c := newConn(first, fakeFuzzAddr("fresh:peer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.mu.Unlock()

	// The pool holds the handshake's identifier alone, already in use.
	if err := c.Rebind(&recordingPC{addr: fakeFuzzAddr("fresh:none")}); !errors.Is(err, ErrNoFreshConnectionID) {
		t.Fatalf("Rebind with no fresh identifier: %v, want ErrNoFreshConnectionID", err)
	}
	c.mu.Lock()
	if c.pc != first || c.currentPeerSeq != 0 || string(c.dcid) != "peercid0" || c.pathProbe.pending || c.migrations != 0 {
		t.Fatalf("a refused Rebind moved state: pc=%v seq=%d dcid=%q probe=%v migrations=%d",
			c.pc != first, c.currentPeerSeq, c.dcid, c.pathProbe.pending, c.migrations)
	}
	for i := 1; i <= 3; i++ {
		c.peerCIDs = append(c.peerCIDs, peerCID{seq: uint64(i), cid: []byte("peercid" + string(rune('0'+i)))})
	}
	c.mu.Unlock()

	seen := map[string]bool{"peercid0": true}
	for i := 1; i <= 3; i++ {
		if err := c.Rebind(&recordingPC{addr: fakeFuzzAddr("fresh:" + string(rune('0'+i)))}); err != nil {
			t.Fatalf("Rebind %d with %d fresh identifiers left: %v", i, 4-i, err)
		}
		c.mu.Lock()
		cid := string(c.dcid)
		c.mu.Unlock()
		if seen[cid] {
			t.Fatalf("Rebind %d sends under %q, already used on another local address", i, cid)
		}
		seen[cid] = true
	}
	if err := c.Rebind(&recordingPC{addr: fakeFuzzAddr("fresh:4")}); !errors.Is(err, ErrNoFreshConnectionID) {
		t.Fatalf("the fourth Rebind on three identifiers: %v, want ErrNoFreshConnectionID", err)
	}
}

// Once the new path is validated, the identifier the old path sent under
// is retired (RFC 9000 §5.1.2): a RETIRE_CONNECTION_ID carrying its
// sequence is queued and the entry leaves the pool, so the server issues a
// replacement and the next Rebind has something fresh to send under.
func TestRebindRetiresTheOldPathIdentifierOnceValidated(t *testing.T) {
	c := newConn(&recordingPC{addr: fakeFuzzAddr("retire:first")}, fakeFuzzAddr("retire:peer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	c.pinPeerSCID([]byte("peercid0")) // sequence 0 enters the pool, as at the server's first packet
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("peercid1")})
	c.mu.Unlock()
	if err := c.Rebind(&recordingPC{addr: fakeFuzzAddr("retire:second")}); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	data := c.pathProbe.data
	retired := bytes.Contains(c.control, appendFrame(nil, frameRetireConnectionID, 0))
	c.mu.Unlock()
	if retired {
		t.Fatal("the old identifier was retired before the new path was validated")
	}

	c.handlePathResponse(Frame{Type: framePathResponse, Data: data[:]}, time.Now())
	c.mu.Lock()
	defer c.mu.Unlock()
	if !bytes.Contains(c.control, appendFrame(nil, frameRetireConnectionID, 0)) {
		t.Fatal("no RETIRE_CONNECTION_ID for sequence 0 queued once the new path was validated")
	}
	for _, e := range c.peerCIDs {
		if e.seq == 0 {
			t.Fatal("the retired identifier is still pooled")
		}
	}
	if c.currentPeerSeq != 1 {
		t.Fatalf("sending under sequence %d, want 1", c.currentPeerSeq)
	}
}

// RFC 9000 §9.4: the PATH_CHALLENGE timer is RFC 9002 §6.2.1's PTO and MUST
// NOT be more aggressive — max_ack_delay included, as in the application
// space. At pto(0) the challenge is not resent yet; at pto(max_ack_delay)
// it is.
func TestPathChallengeTimerIsNotMoreAggressiveThanThePTO(t *testing.T) {
	old := &recordingPC{addr: fakeFuzzAddr("timer:old")}
	c := newConn(old, fakeFuzzAddr("timer:peer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("peercid1")})
	c.rtt = rttEstimator{latest: 100 * time.Millisecond, min: 100 * time.Millisecond, smoothed: 100 * time.Millisecond, sampled: true}
	c.mu.Unlock()

	fresh := &recordingPC{addr: fakeFuzzAddr("timer:new")}
	if err := c.Rebind(fresh); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	sentAt := c.pathProbe.sentAt
	short, full := c.rtt.pto(0), c.rtt.pto(c.peerMaxAckDelayLocked())
	if full <= short {
		t.Fatalf("pto(max_ack_delay) = %v is not above pto(0) = %v; the peer's max_ack_delay reads as zero", full, short)
	}
	c.pathProbeDeadlineLocked(sentAt.Add(short))
	if n := len(fresh.recorded()); n != 1 {
		t.Fatalf("%d datagrams after pto(0) = %v, want the first challenge alone: the timer is more aggressive than §6.2.1's PTO", n, short)
	}
	c.pathProbeDeadlineLocked(sentAt.Add(full))
	if n := len(fresh.recorded()); n != 2 {
		t.Errorf("%d datagrams after pto(max_ack_delay) = %v, want the challenge resent once", n, full)
	}
}

// RFC 9000 §9.5: no migration toward a peer that uses zero-length connection
// IDs — every path of its would be told apart by address alone. Rebind
// refuses before anything moves, and the new socket sends nothing.
func TestRebindRefusesAPeerWithZeroLengthIDs(t *testing.T) {
	old := &recordingPC{addr: fakeFuzzAddr("zero:old")}
	c := newConn(old, fakeFuzzAddr("zero:peer"), nil, []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.dcid = nil
	c.mu.Unlock()

	fresh := &recordingPC{addr: fakeFuzzAddr("zero:new")}
	err := c.Rebind(fresh)
	if err == nil || !strings.Contains(err.Error(), "zero-length") {
		t.Fatalf("Rebind toward a zero-length-ID peer = %v, want a refusal naming zero-length connection IDs", err)
	}
	if n := len(fresh.recorded()); n != 0 {
		t.Errorf("%d datagrams left on the new socket after a refused Rebind", n)
	}
}

// RFC 9000 §8.2.1: unpredictable data in every PATH_CHALLENGE frame, resends
// included (§13.3: "a different payload each time"). Two challenges of one
// probe, the second a timer resend, carry different bytes.
func TestPathChallengeResendsCarryFreshData(t *testing.T) {
	old := &recordingPC{addr: fakeFuzzAddr("fresh:old")}
	c := newConn(old, fakeFuzzAddr("fresh:peer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("peercid1")})
	c.mu.Unlock()

	fresh := &recordingPC{addr: fakeFuzzAddr("fresh:new")}
	if err := c.Rebind(fresh); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.pathProbeDeadlineLocked(c.pathProbe.sentAt.Add(time.Hour)) // past any backoff: one resend
	c.mu.Unlock()
	writes := fresh.recorded()
	if len(writes) != 2 {
		t.Fatalf("%d datagrams on the new socket, want the challenge and one resend", len(writes))
	}
	var data [2][]byte
	for i, w := range writes {
		for _, f := range openShort(t, w.data, len("peercid1")) {
			if f.Type == framePathChallenge {
				data[i] = append([]byte(nil), f.Data...)
			}
		}
		if data[i] == nil {
			t.Fatalf("datagram %d carries no PATH_CHALLENGE", i)
		}
	}
	if bytes.Equal(data[0], data[1]) {
		t.Errorf("the resent PATH_CHALLENGE repeats the first one's data %x; §8.2.1 wants fresh data in every frame", data[0])
	}
}

// loopFamily is one form a loopback address takes on the wire, beside
// addresses off loopback of the same form: IPv4, IPv6's ::1, and IPv4 in
// the IPv4-mapped form a dual-stack socket reports (::ffff:127.0.0.1). The
// loopback guard tests run on each, so that a guard that knew
// 127.0.0.0/8 alone, or one form of it, would be seen.
type loopFamily struct {
	name string
	loop net.IP
	// off returns an address off loopback, the n-th of a documentation
	// range of the family (RFC 5737, RFC 3849).
	off func(n byte) net.IP
}

var loopFamilies = []loopFamily{
	{"IPv4", net.IPv4(127, 0, 0, 1).To4(), func(n byte) net.IP { return net.IPv4(192, 0, 2, n).To4() }},
	{"IPv6", net.IPv6loopback, func(n byte) net.IP { return net.ParseIP(fmt.Sprintf("2001:db8::%d", n)) }},
	{"IPv4-mapped", net.ParseIP("::ffff:127.0.0.1"), func(n byte) net.IP { return net.ParseIP(fmt.Sprintf("::ffff:192.0.2.%d", n)) }},
}

// RFC 9000 §21.5.6: a server does not follow its peer to a loopback address
// it was not using — a forged source of 127.0.0.1 or ::1 would otherwise
// draw up to three times the received bytes toward a local service. Any
// other new address is still followed, and a peer already on loopback
// may move within it: that is not a service "previously available at
// a different interface", in IPv4 or IPv6.
func TestMigrationToLoopbackIsNotFollowed(t *testing.T) {
	newServerAt := func(peer *net.UDPAddr) (*Conn, *recordingPC) {
		return newConfirmedConnAt(t, "loop", peer, false)
	}
	moveTo := func(c *Conn, to *net.UDPAddr) net.Addr {
		rxFromNewAddress(c, to, 1200, true)
		if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.peer
	}
	for _, fam := range loopFamilies {
		t.Run(fam.name, func(t *testing.T) {
			global := &net.UDPAddr{IP: fam.off(1), Port: 5000}
			loop := &net.UDPAddr{IP: fam.loop, Port: 6000}
			other := &net.UDPAddr{IP: fam.off(7), Port: 6000}

			c, pc := newServerAt(global)
			if got := moveTo(c, loop); !sameAddr(got, global) {
				t.Errorf("peer = %v after a non-probing packet from loopback, want %v kept (§21.5.6)", got, global)
			}
			for _, w := range pc.recorded() {
				if sameAddr(w.to, loop) {
					t.Fatalf("a datagram left for the loopback address %v", loop)
				}
			}

			// Controls against a false green: any other new address is
			// followed, and loopback to loopback too.
			c, _ = newServerAt(global)
			if got := moveTo(c, other); !sameAddr(got, other) {
				t.Errorf("peer = %v after a non-probing packet from %v, want it followed", got, other)
			}
			c, _ = newServerAt(&net.UDPAddr{IP: fam.loop, Port: 5000})
			if got := moveTo(c, loop); !sameAddr(got, loop) {
				t.Errorf("peer = %v after a move within loopback, want %v followed", got, loop)
			}
		})
	}
}

// RFC 9000 §9.3.3 undoes a migration forged from a copied packet when the
// peer's next non-probing packet comes from the path last validated, and
// that holds when the path is loopback and the forged address is not: the
// peer was using loopback, which is not a service "previously available at
// a different interface" (§21.5.6). The server is back on it at once, out
// of the amplification limit, its probe of the forged address dropped.
// Controls: a non-loopback original path reverts the same way; from the
// forged address, a loopback address the peer never used is still not
// followed, nor the validated one reached through another local socket.
func TestAReturnToTheValidatedLoopbackPathUndoesAForgedMove(t *testing.T) {
	for _, fam := range loopFamilies {
		t.Run(fam.name, func(t *testing.T) { returnToTheValidatedLoopbackPath(t, fam) })
	}
}

// returnToTheValidatedLoopbackPath is the test above on the addresses of
// one family, the loopback and two off it.
func returnToTheValidatedLoopbackPath(t *testing.T, fam loopFamily) {
	t.Helper()
	forged := &net.UDPAddr{IP: fam.off(9), Port: 7000}
	loop := &net.UDPAddr{IP: fam.loop, Port: 5000}
	global := &net.UDPAddr{IP: fam.off(7), Port: 5000}
	newLoop := &net.UDPAddr{IP: fam.loop, Port: 6000}
	for _, tc := range []struct {
		name        string
		orig, back  *net.UDPAddr
		otherSocket bool
		want        net.Addr
	}{
		{"loopback return", loop, loop, false, loop},
		{"control: non-loopback return", global, global, false, global},
		{"control: new loopback address", loop, newLoop, false, forged},
		{"control: return by another socket", loop, loop, true, forged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newConfirmedConnAt(t, "loopret", tc.orig, false)
			nonProbingFrom := func(from *net.UDPAddr, size int, via net.PacketConn) {
				t.Helper()
				rxFromNewAddress(c, from, size, true)
				c.mu.Lock()
				c.rxVia = via
				c.mu.Unlock()
				if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			nonProbingFrom(forged, 1200, nil)
			c.mu.Lock()
			moved := sameAddr(c.peer, forged)
			c.mu.Unlock()
			if !moved {
				t.Fatal("the forged non-probing packet did not move the path: the case under test is not reached")
			}
			var via net.PacketConn
			if tc.otherSocket {
				via = &recordingPC{addr: fakeFuzzAddr("loopret:preferred")}
			}
			nonProbingFrom(tc.back, 50, via)
			c.mu.Lock()
			peer, ampl, probing := c.peer, c.amplActive, c.pathProbe.pending
			c.mu.Unlock()
			if !sameAddr(peer, tc.want) {
				t.Fatalf("peer = %v after a non-probing packet from %v, want %v", peer, tc.back, tc.want)
			}
			if sameAddr(tc.want, tc.orig) && (ampl || probing) {
				t.Errorf("back on %v with amplActive=%v probing=%v; want the validated path's own books, the forged address's probe dropped (§9.3.3)", peer, ampl, probing)
			}
		})
	}
}

// RFC 9000 §21.5.6, for every answer and not the move alone: a
// PATH_CHALLENGE from a loopback address the peer was not using draws
// nothing toward it — no PATH_RESPONSE, no challenge of this end's own —
// whether the packet is probing only, which moves nothing anyway, or
// non-probing, which the migration guard keeps on the path in use. Either
// role. Controls against a false green: the same challenge from another new
// address is answered there, and one from another loopback port when the
// peer is on loopback already.
func TestAChallengeFromALoopbackSourceDrawsNothingThere(t *testing.T) {
	challenge := varint.Append(nil, framePathChallenge)
	challenge = append(challenge, 9, 8, 7, 6, 5, 4, 3, 2)
	packets := map[string][]byte{
		"probing-only": challenge,
		"non-probing":  append([]byte{framePing}, challenge...),
	}
	sentTo := func(t *testing.T, peer, from net.Addr, isClient bool, payload []byte) int {
		t.Helper()
		c, pc := newConfirmedConnAt(t, "loopchal", peer, isClient)
		// A spare identifier, which a client answering off its path needs
		// (§9.5).
		if err := c.frames(spaceApplication, ncidFrame(1, 0, []byte("peercid1"), make([]byte, 16)), time.Now()); err != nil {
			t.Fatal(err)
		}
		rxFromNewAddress(c, from, 1200, true)
		if err := c.frames(spaceApplication, payload, time.Now()); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, w := range pc.recorded() {
			if sameAddr(w.to, from) {
				n++
			}
		}
		return n
	}
	for _, fam := range loopFamilies {
		global := &net.UDPAddr{IP: fam.off(1), Port: 5000}
		loopPeer := &net.UDPAddr{IP: fam.loop, Port: 5000}
		loop := &net.UDPAddr{IP: fam.loop, Port: 6000}
		other := &net.UDPAddr{IP: fam.off(7), Port: 6000}
		for _, isClient := range []bool{false, true} {
			for name, payload := range packets {
				t.Run(fmt.Sprintf("%s/%s/client=%v", fam.name, name, isClient), func(t *testing.T) {
					if n := sentTo(t, global, loop, isClient, payload); n != 0 {
						t.Errorf("%d datagram(s) left for %v, a loopback address the peer at %v was not using", n, loop, global)
					}
					if sentTo(t, global, other, isClient, payload) == 0 {
						t.Errorf("control: the challenge from %v drew no datagram there", other)
					}
					if sentTo(t, loopPeer, loop, isClient, payload) == 0 {
						t.Errorf("control: the challenge from %v drew no datagram there, the peer being on loopback", loop)
					}
				})
			}
		}
	}
}

// §9.3.3 has the path left challenged at every apparent migration, "the
// previously active path" — proven or not. A second migration before the
// first validated used to leave the unproven path unchallenged, the
// challenge being aimed at the last validated path only; now the path left
// is challenged, and its answer makes it the path to fall back to (§9.3.2).
func TestTheUnprovenPathLeftIsChallengedToo(t *testing.T) {
	c, pc := newMigratableServer(t, "chain")
	tok := make([]byte, 16)
	for _, f := range [][]byte{ncidFrame(1, 0, []byte("cli-cid1"), tok), ncidFrame(2, 0, []byte("cli-cid2"), tok)} {
		if err := c.frames(spaceApplication, f, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	peerB, peerC := fakeFuzzAddr("chain:peerB"), fakeFuzzAddr("chain:peerC")
	rxFromNewAddress(c, peerB, 1200, true)
	if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
		t.Fatal(err)
	}
	before := len(pc.recorded())
	// B never answers; the peer shows up at C.
	rxFromNewAddress(c, peerC, 1200, true)
	if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	peer, migrations := c.peer, c.migrations
	old := c.pathProbe.oldData
	c.mu.Unlock()
	if !sameAddr(peer, peerC) || migrations != 2 {
		t.Fatalf("after two moves the peer is %v with %d migrations, want %v and 2", peer, migrations, peerC)
	}
	challenged := false
	for _, w := range pc.recorded()[before:] {
		if sameAddr(w.to, peerB) && len(w.data) >= 1200 {
			challenged = true
		}
	}
	if !challenged {
		t.Fatal("the unproven path left (B) got no PATH_CHALLENGE at the second migration (§9.3.3)")
	}
	// B answers: it is proven now, and the path to fall back to.
	resp := varint.Append(nil, framePathResponse)
	resp = append(resp, old[:]...)
	if err := c.frames(spaceApplication, resp, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	fallback := c.lastValidatedPeer
	c.mu.Unlock()
	if !sameAddr(fallback, peerB) {
		t.Fatalf("the path to fall back to is %v after B answered its challenge, want %v", fallback, peerB)
	}
}

// The §9.3.3 challenge to the path left goes on under a fresh identifier
// when the peer has retired the one that path used: a never-used
// identifier links the two paths no more than silence would (§9.5), where
// the challenge used to be given up. Any other identifier would tie them.
func TestThePathLeftIsChallengedUnderAFreshIDWhenItsOwnIsRetired(t *testing.T) {
	c, pc := newMigratableServer(t, "retired")
	tok := make([]byte, 16)
	if err := c.frames(spaceApplication, ncidFrame(1, 0, []byte("cli-cid1"), tok), time.Now()); err != nil {
		t.Fatal(err)
	}
	peerA, peerB := fakeFuzzAddr("retired:peerA"), fakeFuzzAddr("retired:peerB")
	rxFromNewAddress(c, peerB, 1200, true)
	if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err != nil {
		t.Fatal(err)
	}
	// The peer retires everything before sequence 1: the identifier A was
	// used under is gone, and a fresh one (2) is in the pool.
	if err := c.frames(spaceApplication, ncidFrame(2, 1, []byte("cli-cid2"), tok), time.Now()); err != nil {
		t.Fatal(err)
	}
	before := len(pc.recorded())
	c.mu.Lock()
	c.pathProbeDeadlineLocked(time.Now().Add(10 * time.Second)) // the resend of both challenges
	current := append([]byte(nil), c.dcid...)
	c.mu.Unlock()
	var toA [][]byte
	for _, w := range pc.recorded()[before:] {
		if sameAddr(w.to, peerA) && len(w.data) >= 1200 {
			toA = append(toA, w.data)
		}
	}
	if len(toA) == 0 {
		t.Fatal("the path left (A) got no PATH_CHALLENGE once its identifier was retired (§9.3.3)")
	}
	for _, d := range toA {
		if id := string(d[1:9]); id == "peercid0" || id == string(current) {
			t.Fatalf("the challenge to A left under %q: a retired identifier or the new path's (§9.5)", id)
		}
	}
}

// RFC 9000 §9.6.2 lets a server move its sends to its preferred-address
// socket once two conditions hold: a non-probing packet with a new largest
// packet number arrived there, and this end's own probe from it was
// answered. The second is remembered in pathProbe.viaValidated, beside the
// socket itself in pathProbe.via — and until 2026-10-26
// startPathChallengeDataLocked cleared via on every new probe while leaving both
// flags standing. A client that validated the preferred address and then
// migrated (§9.3) left a validation behind that belonged to no socket; its
// next non-probing packet arriving on the preferred socket — §9.6.3's own
// example, "a different NAT binding for the server's preferred address" —
// met the stale flag, and the server moved its sends to a nil socket. The
// next send dereferenced it and the server process panicked, through
// Conn.Close and sendCloseLocked.
//
// Nothing hostile is needed: a conformant client reaches it, one that chose a
// zero-length connection identifier (§5.1) included.
func TestPreferredMoveRefusesAStaleValidation(t *testing.T) {
	main := &recordingPC{addr: fakeFuzzAddr("pref0:self")}
	pref := &recordingPC{addr: fakeFuzzAddr("pref0:preferred")}
	peerA := fakeFuzzAddr("pref0:peerA")
	peerB := fakeFuzzAddr("pref0:peerB")

	// A server whose client chose a zero-length connection identifier.
	c := newConn(main, peerA, nil, []byte("selfcid0"), false, DefaultConfig())
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.mu.Unlock()
	t.Cleanup(func() {
		c.mu.Lock()
		if c.pc == nil { // so Close reports the failure instead of panicking on it
			c.pc = main
		}
		c.mu.Unlock()
		_ = c.Close()
	})

	rx := func(from net.Addr, via net.PacketConn) {
		c.mu.Lock()
		c.rxFrom, c.rxVia, c.rxDatagramLen, c.rxHighest = from, via, 1200, true
		c.mu.Unlock()
	}

	// The client validates the offered preferred address: its PATH_CHALLENGE
	// reaches the preferred socket and the server probes back from it.
	challenge := append(varint.Append(nil, framePathChallenge), 1, 2, 3, 4, 5, 6, 7, 8)
	rx(peerA, pref)
	if err := c.frames(spaceApplication, challenge, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	armed, data := c.pathProbe.via == net.PacketConn(pref), c.pathProbe.data
	c.mu.Unlock()
	if !armed {
		t.Fatalf("the server did not probe from its preferred socket; the sequence under test cannot be reached")
	}

	// The client answers that probe: §9.6.2's second condition holds.
	rx(peerA, pref)
	if err := c.frames(spaceApplication, append(varint.Append(nil, framePathResponse), data[:]...), time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	validated := c.pathProbe.viaValidated
	c.mu.Unlock()
	if !validated {
		t.Fatalf("the answered probe did not set viaValidated; the sequence under test cannot be reached")
	}

	// The client moves to a new address, on the main socket: an ordinary
	// migration, which arms a fresh probe and so clears pathProbe.via.
	rx(peerB, main)
	c.maybeMigrate([]Frame{{Type: framePing}}, time.Now())
	c.mu.Lock()
	via, stale := c.pathProbe.via, c.pathProbe.viaValidated
	c.mu.Unlock()
	if via != nil {
		t.Fatalf("the migration left pathProbe.via at %v; the sequence under test cannot be reached", via)
	}
	if stale {
		t.Errorf("the migration cleared pathProbe.via and kept viaValidated: a validation that belongs to no socket")
	}

	// A non-probing packet from that same address on the preferred socket.
	// §9.6.2's first condition is recorded; the second must not be believed.
	rx(peerB, pref)
	c.maybeMigrate([]Frame{{Type: framePing}}, time.Now())
	c.mu.Lock()
	pc, migrations := c.pc, c.migrations
	c.mu.Unlock()
	if pc == nil {
		t.Fatalf("the connection moved to a nil socket: the next send dereferences it")
	}
	if pc != net.PacketConn(main) {
		t.Errorf("the connection sends from %v, want the socket it migrated to", pc)
	}
	// One move, the client's migration to peerB. The preferred socket was
	// never moved to: its probe belongs to the path left behind.
	if migrations != 1 {
		t.Errorf("migrations = %d, want 1: only the client's migration happened", migrations)
	}
}

// RFC 9000 §8.1: "Prior to validating the client address, servers MUST NOT
// send more than three times as many bytes as the number of bytes they have
// received." §9.3.3 has the path a connection migrated away from challenged
// even when it was never validated, and "any subsequent migration to another
// path restarts this entire process".
//
// The first challenge leaves before c.peer moves, so the path in use pays
// for it. The resends leave afterwards, toward an address that is by then
// neither c.peer nor c.offPath.addr — the only off-path address
// writePacketLocked kept books for — so until 2026-10-26 both of its checks
// were skipped and nothing counted those bytes: 3780 bytes toward an address
// credited with 60, four datagrams expanded to 1200 each, and a fresh
// unaccounted series for every forged migration. Two authenticated packets
// copied from two successive addresses were enough, and the address in the
// middle is a victim whose source may have been forged. Whether each
// challenge carries fresh data is TestLeftPathResendsCarryFreshData's: on
// this budget only the first challenge leaves.
func TestLeftPathChallengeStaysUnderItsBudget(t *testing.T) {
	c, pc := newMigratableServer(t, "left04")
	b := fakeFuzzAddr("left04:peerB")
	d := fakeFuzzAddr("left04:peerC")
	const fromB = 48 // what B is credited with, one small datagram

	toB := func() (total int, sizes []int, payloads [][]byte) {
		for _, w := range pc.recorded() {
			if sameAddr(w.to, b) {
				total += len(w.data)
				sizes = append(sizes, len(w.data))
				payloads = append(payloads, w.data)
			}
		}
		return total, sizes, payloads
	}

	// A -> B on one small authenticated datagram: B is the path now, and
	// unvalidated.
	rxFromNewAddress(c, b, fromB, true)
	c.maybeMigrate([]Frame{{Type: framePing}}, time.Now())
	c.mu.Lock()
	onB, amplB, recvB := sameAddr(c.peer, b), c.amplActive, c.amplRecv
	c.mu.Unlock()
	if !onB || !amplB || recvB != fromB {
		t.Fatalf("no move to B under its own books (onB=%v amplActive=%v amplRecv=%d); the sequence under test was not reached",
			onB, amplB, recvB)
	}

	// B -> C before B ever answered: B is the unproven path left behind.
	rxFromNewAddress(c, d, fromB, true)
	now := time.Now()
	c.maybeMigrate([]Frame{{Type: framePing}}, now)
	c.mu.Lock()
	onC := sameAddr(c.peer, d)
	oldIsB := c.pathProbe.oldPeer != nil && sameAddr(c.pathProbe.oldPeer, b)
	oldVal, oldPending := c.pathProbe.oldValidated, c.pathProbe.oldPending
	offIsC := c.offPath.addr != nil && sameAddr(c.offPath.addr, d)
	c.mu.Unlock()
	if !onC || !oldIsB || oldVal || !oldPending {
		t.Fatalf("after B -> C: onC=%v oldPeer==B=%v oldValidated=%v oldPending=%v; want true true false true",
			onC, oldIsB, oldVal, oldPending)
	}
	if !offIsC {
		t.Fatalf("offPath.addr is not C, so the off-path books might still cover B; the sequence under test was not reached")
	}

	// Every resend §9.4 allows.
	for range pathProbeMaxRetransmits + 2 {
		c.mu.Lock()
		now = now.Add(time.Hour)
		c.pathProbeDeadlineLocked(now)
		c.mu.Unlock()
	}

	total, sizes, _ := toB()
	if total > 3*fromB {
		t.Errorf("%d bytes left toward B, credited with %d: past the three times §8.1 allows toward an address this end never validated (datagrams %v)",
			total, fromB, sizes)
	}
}

// RFC 9000 §8.2.1: "The endpoint MUST use unpredictable data in every
// PATH_CHALLENGE frame". The path a connection migrated away from is
// challenged again on every resend §9.4 allows, and each resend carries
// data of its own, never the first challenge's again. The address left
// behind is credited with a full datagram, so the budget of §8.1 lets the
// resends leave and the data of each can be compared; under a smaller
// credit only the first leaves and nothing is compared at all.
func TestLeftPathResendsCarryFreshData(t *testing.T) {
	c, pc := newMigratableServer(t, "left05")
	b := fakeFuzzAddr("left05:peerB")
	d := fakeFuzzAddr("left05:peerC")
	const fromB = 1200
	toB := func() (n int) {
		for _, w := range pc.recorded() {
			if sameAddr(w.to, b) {
				n++
			}
		}
		return n
	}

	// A -> B, then B -> C before B answered: B is the path left behind.
	rxFromNewAddress(c, b, fromB, true)
	c.maybeMigrate([]Frame{{Type: framePing}}, time.Now())
	rxFromNewAddress(c, d, fromB, true)
	now := time.Now()
	c.maybeMigrate([]Frame{{Type: framePing}}, now)

	// The challenge data is read between the resends: the recorded
	// datagrams are sealed, so the payload of each PATH_CHALLENGE is only
	// visible here. Counted only for a fire that put a datagram on the
	// wire: a challenge given up sends nothing, and its unchanged data is
	// not a repeated challenge.
	seen := map[[8]byte]int{}
	sent := toB()
	c.mu.Lock()
	seen[c.pathProbe.oldData]++
	c.mu.Unlock()
	challenges := 1
	for range pathProbeMaxRetransmits + 2 {
		c.mu.Lock()
		now = now.Add(time.Hour)
		c.pathProbeDeadlineLocked(now)
		data := c.pathProbe.oldData
		c.mu.Unlock()
		if n := toB(); n > sent {
			sent = n
			seen[data]++
			challenges++
		}
	}
	if challenges < 2 {
		t.Fatalf("%d challenge toward B under a credit of %d bytes: no resend left, and nothing is compared", challenges, fromB)
	}
	for data, n := range seen {
		if n > 1 {
			t.Errorf("the challenge data %x was used for %d of the %d challenges toward B: §8.2.1 wants unpredictable data in every PATH_CHALLENGE frame", data, n, challenges)
		}
	}
}

// §9.3.3's "any subsequent migration to another path restarts this entire
// process": what one victim address receives must not grow with the number
// of forged migrations away from it, since nothing it sent grows alongside.
func TestRepeatedMigrationsDoNotRearmTheLeftPathBudget(t *testing.T) {
	c, pc := newMigratableServer(t, "left04r")
	b := fakeFuzzAddr("left04r:peerB")
	d := fakeFuzzAddr("left04r:peerC")
	const small = 48

	toB := func() (n int) {
		for _, w := range pc.recorded() {
			if sameAddr(w.to, b) {
				n += len(w.data)
			}
		}
		return n
	}

	now := time.Now()
	credited := 0
	for range 3 {
		rxFromNewAddress(c, b, small, true)
		credited += small
		now = now.Add(time.Second)
		c.maybeMigrate([]Frame{{Type: framePing}}, now)
		rxFromNewAddress(c, d, small, true)
		now = now.Add(time.Second)
		c.maybeMigrate([]Frame{{Type: framePing}}, now)
		for range pathProbeMaxRetransmits + 2 {
			c.mu.Lock()
			now = now.Add(time.Hour)
			c.pathProbeDeadlineLocked(now)
			c.mu.Unlock()
		}
	}

	if total := toB(); total > 3*credited {
		t.Errorf("%d bytes toward B for %d credited: §8.1's factor of three is exceeded, and the excess grows with the number of migrations",
			total, credited)
	}
}

// newConnectionIDFrame encodes one NEW_CONNECTION_ID frame as a peer sends it
// (RFC 9000 §19.15): sequence, Retire Prior To, length, identifier, then
// the sixteen-byte stateless reset token.
func newConnectionIDFrame(seq, retire uint64, cid string, tok byte) []byte {
	b := varint.Append(nil, frameNewConnectionID)
	b = varint.Append(b, seq)
	b = varint.Append(b, retire)
	b = append(b, byte(len(cid)))
	b = append(b, cid...)
	for range 16 {
		b = append(b, tok)
	}
	return b
}

// §19.15 again, for a sequence a Retire Prior To retired: each copy of its
// NEW_CONNECTION_ID is answered with RETIRE_CONNECTION_ID (§19.16), and a
// retirement still waiting in the control queue — a shut congestion window
// holds it there — is not queued twice. Until 2026-10-29 every copy queued
// one more, against the bound queueRetireLocked keeps on retirements, and
// twenty copies in one datagram ended the connection with
// CONNECTION_ID_LIMIT_ERROR.
func TestCopiesOfARetiredNewConnectionIDQueueOneRetirement(t *testing.T) {
	c := newConn(&fuzzSink{addr: "ncidcopies:self"}, fakeFuzzAddr("ncidcopies:peer"),
		[]byte("initial0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	c.pinPeerSCID([]byte("srv-cid0"))
	tok := make([]byte, 16)
	one := ncidFrame(1, 0, []byte("srv-cid1"), tok)
	if err := c.frames(spaceApplication, one, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := c.frames(spaceApplication, ncidFrame(2, 2, []byte("srv-cid2"), tok), time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	queued := len(c.controlRetires)
	c.mu.Unlock()
	var packet []byte
	for range 20 {
		packet = append(packet, one...)
	}
	if err := c.frames(spaceApplication, packet, time.Now()); err != nil {
		t.Fatalf("twenty copies of one NEW_CONNECTION_ID ended the connection: %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.controlRetires) != queued {
		t.Errorf("%d retirements queued after twenty copies, %d before: the one waiting answers them all", len(c.controlRetires), queued)
	}
}

// RFC 9000 §19.15: "Receipt of the same frame multiple times MUST NOT be
// treated as a connection error", and §13.3 retransmits a lost
// NEW_CONNECTION_ID under the same sequence number with no exemption for a
// sequence the receiver has since retired of its own accord. Two validated
// Rebind calls retire sequences 0 and 1 and the peer replaces them, so the
// pool sits at the advertised active_connection_id_limit; the
// retransmission of sequence 1 was then pooled as if new and the pool
// crossed the limit — CONNECTION_ID_LIMIT_ERROR, connection closed, on a
// peer doing exactly what §13.3 asks. retirePeerCIDLocked now records what
// this end retired of its own accord (peerRetiredSelf), so the frame is
// answered with RETIRE_CONNECTION_ID again instead of pooled.
func TestRetransmittedNewConnectionIDOfARetiredSequence(t *testing.T) {
	params := DefaultConfig()
	c := newConn(&recordingPC{addr: fakeFuzzAddr("rp07:first")}, fakeFuzzAddr("rp07:peer"),
		[]byte("peercid0"), []byte("selfcid0"), true, params)
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	limit := c.params.ActiveConnIDLimit
	c.mu.Unlock()
	if limit < 3 {
		t.Fatalf("active_connection_id_limit %d is too small for this probe", limit)
	}

	now := time.Now()
	// Fill the pool to the limit: the handshake identifier (sequence 0) plus
	// one NEW_CONNECTION_ID per remaining slot.
	seqOne := newConnectionIDFrame(1, 0, "peercid1", 0x11)
	if err := c.frames(spaceApplication, seqOne, now); err != nil {
		t.Fatalf("NEW_CONNECTION_ID sequence 1: %v", err)
	}
	for seq := uint64(2); seq < limit; seq++ {
		f := newConnectionIDFrame(seq, 0, "peercid"+string(rune('0'+seq)), byte(0x10+seq))
		if err := c.frames(spaceApplication, f, now); err != nil {
			t.Fatalf("NEW_CONNECTION_ID sequence %d: %v", seq, err)
		}
	}

	// Two Rebind calls, each validated, each retiring the identifier its
	// path sent under: sequence 0, then sequence 1. The peer replaces both.
	next := limit
	for i, addr := range []string{"rp07:second", "rp07:third"} {
		if err := c.Rebind(&recordingPC{addr: fakeFuzzAddr(addr)}); err != nil {
			t.Fatalf("Rebind %d: %v", i+1, err)
		}
		c.mu.Lock()
		data := c.pathProbe.data
		c.mu.Unlock()
		c.handlePathResponse(Frame{Type: framePathResponse, Data: data[:]}, now)
		f := newConnectionIDFrame(next, 0, "peercid"+string(rune('0'+next)), byte(0x10+next))
		if err := c.frames(spaceApplication, f, now); err != nil {
			t.Fatalf("the peer's replacement, sequence %d: %v", next, err)
		}
		next++
	}

	c.mu.Lock()
	pooled := make([]uint64, 0, len(c.peerCIDs))
	for _, e := range c.peerCIDs {
		pooled = append(pooled, e.seq)
	}
	c.mu.Unlock()
	for _, seq := range pooled {
		if seq == 1 {
			t.Fatalf("sequence 1 is still pooled after its Rebind was validated: pool %v", pooled)
		}
	}

	// The retransmission §13.3 describes: same sequence, same identifier,
	// same token.
	err := c.frames(spaceApplication, seqOne, now)
	c.mu.Lock()
	after := make([]uint64, 0, len(c.peerCIDs))
	for _, e := range c.peerCIDs {
		after = append(after, e.seq)
	}
	c.mu.Unlock()
	if err != nil {
		var te *transportError
		code := uint64(0)
		if errors.As(err, &te) {
			code = te.code
		}
		t.Fatalf("the retransmitted NEW_CONNECTION_ID of a self-retired sequence is a connection error: %v (code %#x); pool before %v, after %v",
			err, code, pooled, after)
	}
	for _, seq := range after {
		if seq == 1 {
			t.Fatalf("the retransmission re-pooled the retired sequence 1: pool %v", after)
		}
	}
}

// A Rebind holds the identifier of the path it left until the new one
// validates: what left the old socket may still be on its way. A second
// Rebind before that validation loses neither identifier: the one of the
// path proven goes on waiting, the one of the path that never was is retired
// at once, and the validation retires what is left (RFC 9000 §5.1.2).
func TestASecondRebindDoesNotLoseThePendingRetirement(t *testing.T) {
	params := DefaultConfig()
	c := newConn(&recordingPC{addr: fakeFuzzAddr("rb07:first")}, fakeFuzzAddr("rb07:peer"),
		[]byte("peercid0"), []byte("selfcid0"), true, params)
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	limit := c.params.ActiveConnIDLimit
	c.mu.Unlock()
	if limit < 4 {
		t.Fatalf("active_connection_id_limit %d is too small for this test", limit)
	}
	for seq := uint64(1); seq < limit; seq++ {
		f := newConnectionIDFrame(seq, 0, "peercid"+string(rune('0'+seq)), byte(0x10+seq))
		if err := c.frames(spaceApplication, f, time.Now()); err != nil {
			t.Fatalf("NEW_CONNECTION_ID sequence %d: %v", seq, err)
		}
	}

	// A first Rebind, validated, so the identifier in use from here on is a
	// pooled one — sequence 0 is the handshake's and was never pooled, so a
	// retirement naming it has nothing to remove.
	if err := c.Rebind(&recordingPC{addr: fakeFuzzAddr("rb07:second")}); err != nil {
		t.Fatalf("first Rebind: %v", err)
	}
	c.mu.Lock()
	data := c.pathProbe.data
	c.mu.Unlock()
	c.handlePathResponse(Frame{Type: framePathResponse, Data: data[:]}, time.Now())

	c.mu.Lock()
	pending := c.currentPeerSeq
	pooled := slices.ContainsFunc(c.peerCIDs, func(e peerCID) bool { return e.seq == pending })
	c.mu.Unlock()
	if !pooled {
		t.Fatalf("the identifier in use (sequence %d) is not pooled; the sequence under test was not reached", pending)
	}

	// Two more Rebinds, neither validated. The identifier of the last path
	// proven waits for the one in use to be; that of the path between them,
	// left unproven, serves nothing.
	if err := c.Rebind(&recordingPC{addr: fakeFuzzAddr("rb07:third")}); err != nil {
		t.Fatalf("second Rebind: %v", err)
	}
	c.mu.Lock()
	between := c.currentPeerSeq
	c.mu.Unlock()
	if err := c.Rebind(&recordingPC{addr: fakeFuzzAddr("rb07:fourth")}); err != nil {
		t.Fatalf("third Rebind: %v", err)
	}
	c.mu.Lock()
	if retired(c, pending) || !retired(c, between) {
		t.Errorf("before the path in use validates: the proven path's identifier %d retired %v, the unproven one's %d retired %v; want only the second",
			pending, retired(c, pending), between, retired(c, between))
	}
	data = c.pathProbe.data
	c.mu.Unlock()
	c.handlePathResponse(Frame{Type: framePathResponse, Data: data[:]}, time.Now())
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := stranded(c); len(s) != 0 {
		t.Errorf("identifiers %v serve no path and were never retired: this end never uses them again and the peer is never told", s)
	}
}

// RFC 9000 §8.2.2: "On receiving a PATH_CHALLENGE frame, an endpoint MUST
// respond by echoing the data contained in the PATH_CHALLENGE frame in a
// PATH_RESPONSE frame."
//
// A challenge that reached a server's preferred-address socket from an
// address other than the client's current one got no identifier from
// preferredPathChallengeLocked, and answerPathChallengesLocked then gave up
// before ever asking newPathCIDLocked — the function written for exactly
// that case. Nothing left, by either socket, although the pool held unused
// identifiers, and the client's validation of the offered path failed in
// silence: the move to the preferred address never happened for any client
// whose access network gives a distinct binding toward it, which is the case
// §9.6.3 names.
//
// The per-datagram state is stamped the way rxFromNewAddress does it, so the
// off-path §8.1 books are seeded by the challenge's own datagram and cannot
// be what withholds the answer.
func TestAChallengeOnThePreferredSocketIsAnswered(t *testing.T) {
	c, main := newMigratableServer(t, "xr11")
	pref := &recordingPC{addr: fakeFuzzAddr("xr11:preferred")}
	tok := make([]byte, 16)

	// Two spare peer identifiers: §9.5 can be honoured on a new path.
	for _, s := range []struct {
		seq uint64
		cid string
	}{{1, "cli-cid1"}, {2, "cli-cid2"}} {
		if err := c.frames(spaceApplication, ncidFrame(s.seq, 0, []byte(s.cid), tok), time.Now()); err != nil {
			t.Fatal(err)
		}
	}

	newAddr := fakeFuzzAddr("xr11:peerB")
	rxFromNewAddress(c, newAddr, 1200, true)
	c.mu.Lock()
	c.rxVia = net.PacketConn(pref)
	c.rxLocalCIDSeq = 1 // a local identifier other than the path's
	spareBefore := 0
	for _, e := range c.peerCIDs {
		if !e.used {
			spareBefore++
		}
	}
	c.mu.Unlock()
	if spareBefore < 2 {
		t.Fatalf("%d unused peer identifiers in the pool, want 2: the premise is not set up", spareBefore)
	}

	data := []byte{9, 8, 7, 6, 5, 4, 3, 2}
	challenge := append(varint.Append(nil, framePathChallenge), data...)
	if err := c.frames(spaceApplication, challenge, time.Now()); err != nil {
		t.Fatal(err)
	}

	writes := append(append([]recordedWrite{}, main.recorded()...), pref.recorded()...)
	bytesOut := 0
	for _, w := range writes {
		bytesOut += len(w.data)
	}
	if bytesOut == 0 {
		t.Errorf("no datagram left either socket after a PATH_CHALLENGE that reached the preferred-address socket from an address other than the path's, with %d unused peer identifiers in the pool (§8.2.2 MUST respond)", spareBefore)
	}
}

// RFC 9000 §9.3.3: "In response to an apparent migration, endpoints MUST
// validate the previously active path using a PATH_CHALLENGE frame." A
// client may choose a zero-length connection ID (§5.1), and then the one
// identifier its server holds for it is empty: it is the old path's all the
// same, and the challenge leaves under it. It used to be taken for an
// identifier retired since, and with no fresh one in a pool of one the
// challenge was given up — the client's previous address never challenged.
func TestAZeroLengthCIDPeersOldPathIsChallenged(t *testing.T) {
	main := &recordingPC{addr: fakeFuzzAddr("zcid:self")}
	peerA := fakeFuzzAddr("zcid:peerA")
	peerB := fakeFuzzAddr("zcid:peerB")

	// A server whose client chose a zero-length connection ID.
	c := newConn(main, peerA, nil, []byte("selfcid0"), false, DefaultConfig())
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.mu.Unlock()
	t.Cleanup(func() { _ = c.Close() })

	// A non-probing packet from a new address: an apparent migration (§9.3).
	c.mu.Lock()
	c.rxFrom, c.rxVia, c.rxDatagramLen, c.rxHighest = net.Addr(peerB), main, 1200, true
	c.mu.Unlock()
	c.maybeMigrate([]Frame{{Type: framePing}}, time.Now())

	c.mu.Lock()
	moved := sameAddr(c.peer, peerB)
	oldPending := c.pathProbe.oldPending
	c.mu.Unlock()
	if !moved {
		t.Fatal("the connection did not follow the client's new address; the case under test is not reached")
	}
	toOld := 0
	for _, w := range main.recorded() {
		if sameAddr(w.to, peerA) {
			toOld++
		}
	}
	if toOld == 0 || !oldPending {
		t.Errorf("after the migration %d datagrams went to the address left behind, and the old-path challenge is pending=%v: a zero-length-CID client's previous path is not challenged",
			toOld, oldPending)
	}
}

// RFC 9000 §8.2 lets a peer probe several paths, and a challenge goes
// again at every probe timeout: two addresses probing in turn are an
// ordinary sequence. Each is answered under its own fresh identifier, the
// same one every time (§9.5), and the pool is not spent by the alternation.
// Remembering one answered address only, every return to the first took
// another identifier, until the pool ran dry and the answers fell back to
// the identifier in use — linking the paths.
func TestTwoAddressesProbingInTurnKeepTheirIdentifiers(t *testing.T) {
	c, pc, addrB, seal := challengeFromNewAddress(t, []byte("selfcid1"), 4)
	addrC := fakeFuzzAddr("np:peerC")
	challenge := func(n byte) []byte {
		p := varint.Append(nil, framePathChallenge)
		p = append(p, n, n, n, n, n, n, n, n)
		return append(p, make([]byte, 1200-len(p)-1-8-4-16)...)
	}
	pn := uint64(2)
	for round := range 3 {
		for _, to := range []net.Addr{addrB, addrC} {
			if err := c.receive(seal(pn, challenge(byte(pn))), to); err != nil {
				t.Fatal(err)
			}
			pn++
		}
		if got := answerDCID(t, pc, addrB, round+1); !bytes.Equal(got, []byte("peercid1")) {
			t.Fatalf("round %d: the answer to B names %q, want peercid1, B's from the start", round, got)
		}
		if got := answerDCID(t, pc, addrC, round); !bytes.Equal(got, []byte("peercid2")) {
			t.Fatalf("round %d: the answer to C names %q, want peercid2, C's from the start", round, got)
		}
	}
	c.mu.Lock()
	unused := 0
	for _, e := range c.peerCIDs {
		if !e.used {
			unused++
		}
	}
	c.mu.Unlock()
	if unused != 2 {
		t.Fatalf("%d peer identifiers left unused after three rounds, want 2: the alternation spent the pool", unused)
	}
}

// RFC 9000 §5.1.2: an endpoint SHOULD retire a connection ID it no longer
// uses on the address it was used on. A server following a client from
// address to address moved to a fresh identifier each time and retired
// none, so a client keeping its pool full issued no replacement, and after
// a few moves the server had no fresh identifier left and sent under one
// another path had used (§9.5). Each move now retires the identifier it
// left once the new path answers its challenge.
func TestPassiveMigrationRetiresTheIdentifierItLeaves(t *testing.T) {
	c, _ := newMigratableServer(t, "retire16")
	c.mu.Lock()
	for seq := uint64(1); seq <= 3; seq++ {
		c.peerCIDs = append(c.peerCIDs, peerCID{seq: seq, cid: []byte(fmt.Sprintf("peercid%d", seq))})
	}
	c.mu.Unlock()

	now := time.Now()
	used := map[uint64]string{0: "retire16:peerA"}
	for i := range 3 {
		addr := fakeFuzzAddr(fmt.Sprintf("retire16:peer%c", 'B'+i))
		rxFromNewAddress(c, addr, 1200, true)
		now = now.Add(time.Second)
		c.maybeMigrate([]Frame{{Type: framePing}}, now)
		c.mu.Lock()
		seq, data := c.currentPeerSeq, c.pathProbe.data
		c.mu.Unlock()
		if prev, ok := used[seq]; ok {
			t.Fatalf("move %d sends under sequence %d, which %s used", i+1, seq, prev)
		}
		used[seq] = addr.String()
		c.handlePathResponse(Frame{Type: framePathResponse, Data: data[:]}, now)

		// The queue drains into the next packet — the next move's
		// challenge — so each retirement is read as it is queued.
		left := uint64(i)
		c.mu.Lock()
		queued := bytes.Contains(c.control, appendFrame(nil, frameRetireConnectionID, left))
		pooled := slices.ContainsFunc(c.peerCIDs, func(e peerCID) bool { return e.seq == left })
		c.mu.Unlock()
		if !queued || pooled {
			t.Errorf("after move %d, sequence %d: RETIRE_CONNECTION_ID queued %v, still pooled %v", i+1, left, queued, pooled)
		}
	}
}

// RFC 9000 §5.1.2 on the client: once it moves to the server's preferred
// address, the identifier the handshake's path used serves no address.
func TestPreferredAddressMoveRetiresTheHandshakeIdentifier(t *testing.T) {
	c := newConn(&recordingPC{addr: fakeFuzzAddr("retirepa:self")}, fakeFuzzAddr("retirepa:peer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	c.pinPeerSCID([]byte("peercid0")) // sequence 0 enters the pool, as at the server's first packet
	installAppSealer(t, c)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.handshakeConfirmed = true
	c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("peercid1"), used: true})
	c.pathProbe.target = fakeFuzzAddr("retirepa:preferred")
	c.pathProbe.targetCID = []byte("peercid1")
	c.adoptPreferredPathLocked()
	if c.currentPeerSeq != 1 {
		t.Fatalf("sending under sequence %d, want 1", c.currentPeerSeq)
	}
	if !bytes.Contains(c.control, appendFrame(nil, frameRetireConnectionID, 0)) {
		t.Error("no RETIRE_CONNECTION_ID for sequence 0 after the move to the preferred address")
	}
}

// RFC 9000 §8.2.2: a PATH_RESPONSE is expanded to 1200 bytes unless the
// anti-amplification limit does not permit it. Toward an off-path address
// the limit is three times what that address sent (Conn.offPath), and an
// answer to a challenge of 400 to 1199 bytes was left unexpanded although
// the budget covered 1200: only a challenge that arrived at full size was
// answered at full size. The expansion now goes as far as the budget.
func TestOffPathResponseIsExpandedWithinTheBudget(t *testing.T) {
	c, pc := newMigratableServer(t, "expand21")
	c.mu.Lock()
	c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("peercid1")}, peerCID{seq: 2, cid: []byte("peercid2")})
	c.mu.Unlock()
	challenge := varint.Append(nil, framePathChallenge)
	challenge = append(challenge, 1, 2, 3, 4, 5, 6, 7, 8)
	for i, tc := range []struct {
		received int
		min, max int
	}{
		{600, 1200, 1200},
		{100, 0, 300},
	} {
		addr := fakeFuzzAddr(fmt.Sprintf("expand21:peer%c", 'B'+i))
		rxFromNewAddress(c, addr, tc.received, true)
		if err := c.frames(spaceApplication, challenge, time.Now()); err != nil {
			t.Fatal(err)
		}
		writes := pc.recorded()
		if len(writes) != i+1 || !sameAddr(writes[i].to, addr) {
			t.Fatalf("challenge of %d bytes: %d datagrams left, want the answer to %v", tc.received, len(writes), addr)
		}
		if n := len(writes[i].data); n < tc.min || n > tc.max {
			t.Errorf("challenge of %d bytes answered in %d bytes, want %d to %d", tc.received, n, tc.min, tc.max)
		}
	}
}

// RFC 9000 §9.5: "an endpoint MUST NOT reuse a connection ID when sending to
// more than one destination address." The fallback to the last validated
// path (§9.3.2) goes back under the identifier used there; when the peer has
// retired that one since, it takes one never used, and with none left it
// sends nothing there — the connection keeps the path in use — rather than
// reuse one another address has seen.
func TestFallbackNeverReusesAnIdentifierSentToAnotherAddress(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pool    []peerCID
		wantSeq uint64
		stays   bool
	}{
		{name: "a never-used identifier is taken", pool: []peerCID{
			{seq: 1, cid: []byte("peercid1"), used: true},
			{seq: 2, cid: []byte("peercid2"), used: true},
			{seq: 3, cid: []byte("peercid3")},
		}, wantSeq: 3},
		{name: "with none left, nothing is sent", pool: []peerCID{
			{seq: 1, cid: []byte("peercid1"), used: true},
			{seq: 2, cid: []byte("peercid2"), used: true},
		}, wantSeq: 1, stays: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pc := &recordingPC{addr: fakeFuzzAddr("fb:self")}
			validated := fakeFuzzAddr("fb:validated")
			failed := fakeFuzzAddr("fb:failed")
			c := newConn(pc, failed, []byte("peercid1"), []byte("selfcid0"), false, DefaultConfig())
			defer c.Close()
			installAppSealer(t, c)
			c.mu.Lock()
			c.handshakeConfirmed = true
			// Sequence 0, the validated path's, was retired by the peer
			// during the probe: it is no longer in the pool.
			c.peerCIDs = tc.pool
			c.currentPeerSeq, c.dcid = 1, []byte("peercid1")
			c.lastValidatedPeer, c.lastValidatedPC, c.lastValidatedSeq = validated, pc, 0
			// The two paths' packets name two identifiers of this end: no
			// NAT rebinding, which could keep the one in use.
			c.lastValidatedLocalSeq, c.pathLocalSeq = 0, 1
			c.revertToValidatedLocked()
			peer, seq, closeErr := c.peer, c.currentPeerSeq, c.closeErr
			_ = c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{}) // the traffic that follows
			c.mu.Unlock()
			if closeErr != nil {
				t.Fatalf("the connection ended with a validated path known: %v", closeErr)
			}
			if sameAddr(peer, failed) != tc.stays || seq != tc.wantSeq {
				t.Fatalf("the fallback sends to %v under sequence %d, want %d, on the path in use %v", peer, seq, tc.wantSeq, tc.stays)
			}
			want := fmt.Sprintf("peercid%d", tc.wantSeq)
			for _, w := range pc.recorded() {
				if cid := string(w.data[1:9]); cid != want || sameAddr(w.to, validated) == tc.stays {
					t.Errorf("a datagram left for %v under %q, sent to another address", w.to, cid)
				}
			}
			if len(pc.recorded()) == 0 {
				t.Error("no datagram left at all")
			}
		})
	}
}

// The same challenge, under the identifier of this end the path in use
// names. newPathCIDLocked took that for the NAT rebinding of §9.5 and
// answered "the identifier in use", whatever the socket, where
// mayFollowLocked grants the exception on the socket in use only; on the
// preferred-address socket the answer then had no identifier and nothing
// left, although the pool held unused ones. Only a peer outside §9.5 sends
// it, but the answer it is owed (§8.2.2) costs a fresh identifier.
func TestAChallengeOnThePreferredSocketUnderTheIdentifierInUseIsAnswered(t *testing.T) {
	c, main := newMigratableServer(t, "xr12")
	pref := &recordingPC{addr: fakeFuzzAddr("xr12:preferred")}
	tok := make([]byte, 16)
	for _, s := range []struct {
		seq uint64
		cid string
	}{{1, "cli-cid1"}, {2, "cli-cid2"}} {
		if err := c.frames(spaceApplication, ncidFrame(s.seq, 0, []byte(s.cid), tok), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	rxFromNewAddress(c, fakeFuzzAddr("xr12:peerB"), 1200, true)
	c.mu.Lock()
	c.rxVia = net.PacketConn(pref)
	c.rxLocalCIDSeq = c.pathLocalSeq // the identifier the path in use names
	inUse := append([]byte(nil), c.dcid...)
	c.mu.Unlock()

	data := []byte{9, 8, 7, 6, 5, 4, 3, 1}
	challenge := append(varint.Append(nil, framePathChallenge), data...)
	if err := c.frames(spaceApplication, challenge, time.Now()); err != nil {
		t.Fatal(err)
	}
	out := append(main.recorded(), pref.recorded()...)
	if len(out) == 0 {
		t.Fatal("no datagram left either socket after a PATH_CHALLENGE on the preferred-address socket under the identifier in use, with unused peer identifiers in the pool (§8.2.2 MUST respond)")
	}
	// And the answer costs that fresh identifier: the lowest pooled one
	// never used on any path, not the one the path in use sends under,
	// which §9.5 forbids from another local address. Counting datagrams
	// alone, an answer under the identifier in use passed.
	d := out[0].data
	if len(d) < 1+len(inUse) {
		t.Fatalf("a datagram of %d bytes", len(d))
	}
	if got := d[1 : 1+len(inUse)]; bytes.Equal(got, inUse) {
		t.Errorf("the answer left under the identifier in use %q (§9.5)", got)
	}
	if got := d[1 : 1+len("cli-cid1")]; !bytes.Equal(got, []byte("cli-cid1")) {
		t.Errorf("the answer left under %q, want cli-cid1, the lowest pooled identifier never used", got)
	}
}

// An answer toward another path that countOffPathAnswerLocked refuses — the
// off-path packets already waiting for their acknowledgement at
// maxOffPathAnswers — leaves nothing, and must spend nothing either: the
// identifier was taken from the pool first (newPathCIDLocked), and with the
// answered list full it made the oldest address give its own back, for an
// answer that never left.
func TestARefusedOffPathAnswerTakesNoIdentifier(t *testing.T) {
	c, _ := newMigratableServer(t, "xr13")
	tok := make([]byte, 16)
	for _, s := range []struct {
		seq uint64
		cid string
	}{{1, "cli-cid1"}, {2, "cli-cid2"}} {
		if err := c.frames(spaceApplication, ncidFrame(s.seq, 0, []byte(s.cid), tok), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	rxFromNewAddress(c, fakeFuzzAddr("xr13:peerB"), 1200, true)
	unused := func() int {
		n := 0
		for _, e := range c.peerCIDs {
			if !e.used {
				n++
			}
		}
		return n
	}
	c.mu.Lock()
	c.rxLocalCIDSeq = 1
	c.spaces[spaceApplication].sent.offPathOut = maxOffPathAnswers
	before, answered := unused(), len(c.answered)
	c.mu.Unlock()

	challenge := append(varint.Append(nil, framePathChallenge), 1, 2, 3, 4, 5, 6, 7, 8)
	if err := c.frames(spaceApplication, challenge, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	after, answeredAfter := unused(), len(c.answered)
	c.mu.Unlock()
	if after != before || answeredAfter != answered {
		t.Errorf("a refused off-path answer: unused peer identifiers %d → %d, answered addresses %d → %d; want both unchanged", before, after, answered, answeredAfter)
	}
}

// RFC 9000 §10.2.2: an endpoint that receives a CONNECTION_CLOSE "MUST NOT
// send further packets" once draining. A close arriving from a new address
// (a NAT rebinding, then the client giving up) is not use of that path: the
// server drains, writes nothing there or at the old address, and leaves the
// path in service where it was. The witness is the same close from the
// address in use.
func TestConnectionCloseFromNewAddressDoesNotMigrate(t *testing.T) {
	ping := []byte{framePing}
	for _, tc := range []struct {
		name    string
		payload []byte
		moved   bool
	}{
		{"transport close", []byte{frameConnectionClose, 0, 0, 0}, true},
		{"application close", []byte{frameConnectionClose | 1, 0, 0}, true},
		{"ping then close", append(slices.Clone(ping), frameConnectionClose, 0, 0, 0), true},
		{"close from the address in use", []byte{frameConnectionClose, 0, 0, 0}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, pc := newMigratableServer(t, "closemig")
			if err := c.frames(spaceApplication, ncidFrame(1, 0, []byte("cli-cid1"), make([]byte, 16)), time.Now()); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			peer := c.peer
			c.mu.Unlock()
			pc.mu.Lock()
			before := len(pc.writes)
			pc.mu.Unlock()

			from := peer
			if tc.moved {
				from = fakeFuzzAddr("closemig:peerB")
			}
			rxFromNewAddress(c, from, 1200, true)
			_ = c.frames(spaceApplication, tc.payload, time.Now())

			c.mu.Lock()
			draining, now := c.draining, c.peer
			c.mu.Unlock()
			if !draining {
				t.Fatal("precondition lost: the server did not enter the draining state")
			}
			if !sameAddr(now, peer) {
				t.Errorf("path in service moved to %v, want %v", now, peer)
			}
			pc.mu.Lock()
			defer pc.mu.Unlock()
			for _, w := range pc.writes[before:] {
				t.Errorf("wrote %d bytes to %v after the CONNECTION_CLOSE, want nothing", len(w.data), w.to)
			}
		})
	}
}

// repeatedFrameConn builds the state the two tests below start from: the
// pool holds sequences 0 (in use) to 3, and this end retired sequence 5 of
// its own accord (noteRetiredSelfLocked, what retirePeerCIDLocked records), so
// a repeat of the peer's NEW_CONNECTION_ID for it is answered, not pooled.
func repeatedFrameConn(t *testing.T, name string) (*Conn, time.Time) {
	t.Helper()
	c := newConn(&recordingPC{addr: fakeFuzzAddr(name + ":first")}, fakeFuzzAddr(name+":peer"),
		[]byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	t.Cleanup(func() { c.Close() })
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.peerCIDs = []peerCID{{seq: 0, cid: []byte("peercid0"), used: true}}
	limit := c.params.ActiveConnIDLimit
	c.mu.Unlock()
	if limit < 4 {
		t.Fatalf("active_connection_id_limit %d is too small for this probe", limit)
	}
	now := time.Now()
	for seq := uint64(1); seq <= 3; seq++ {
		f := newConnectionIDFrame(seq, 0, "peercid"+string(rune('0'+seq)), byte(0x10+seq))
		if err := c.frames(spaceApplication, f, now); err != nil {
			t.Fatalf("NEW_CONNECTION_ID sequence %d: %v", seq, err)
		}
	}
	c.mu.Lock()
	c.noteRetiredSelfLocked(5)
	c.mu.Unlock()
	return c, now
}

// RFC 9000 §5.1.2: "Upon receipt of an increased Retire Prior To field, the
// peer MUST stop using the corresponding connection IDs and retire them with
// RETIRE_CONNECTION_ID frames." §13.3 fixes only the sequence number of a
// retransmitted NEW_CONNECTION_ID, so the peer may resend sequence 5, which
// this end retired, with a higher Retire Prior To. The frame was answered
// with a RETIRE_CONNECTION_ID for sequence 5 and its Retire Prior To
// dropped, so the identifiers below it stayed in the pool and in use.
func TestRepeatedNewConnectionIDRaisesRetirePriorTo(t *testing.T) {
	c, now := repeatedFrameConn(t, "rp28a")
	if err := c.frames(spaceApplication, newConnectionIDFrame(5, 2, "peercid5", 0x15), now); err != nil {
		t.Fatalf("repeated NEW_CONNECTION_ID of a retired sequence: %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.peerRetirePrior != 2 {
		t.Errorf("peerRetirePrior = %d after the repeated frame asked for 2", c.peerRetirePrior)
	}
	pooled := make([]uint64, 0, len(c.peerCIDs))
	for _, e := range c.peerCIDs {
		pooled = append(pooled, e.seq)
	}
	if !slices.Equal(pooled, []uint64{2, 3}) {
		t.Errorf("pool %v after Retire Prior To 2, want [2 3]", pooled)
	}
	for _, seq := range []uint64{0, 1, 5} {
		if !slices.Contains(c.controlRetires, seq) {
			t.Errorf("no RETIRE_CONNECTION_ID queued for sequence %d: %v", seq, c.controlRetires)
		}
	}
	if c.currentPeerSeq != 2 || !bytes.Equal(c.dcid, []byte("peercid2")) {
		t.Errorf("sending under sequence %d (%q), want the pooled sequence 2", c.currentPeerSeq, c.dcid)
	}
}

// Same §5.1.2 MUST, when the repeated frame's Retire Prior To takes every
// identifier of the pool, the one in use included. Nothing is left to send
// under: the connection stays open and sends on under the identifier in use,
// whose RETIRE_CONNECTION_ID is held back — §19.16: the frame "MUST NOT refer
// to the Destination Connection ID field of the packet in which the frame is
// contained" — and goes out once the first identifier the peer issues
// afterwards has taken over, whatever that frame's own Retire Prior To
// (§19.15: "smaller values … have no effect").
func TestRepeatedNewConnectionIDThatEmptiesThePoolWaitsForTheNext(t *testing.T) {
	for _, nextRetire := range []uint64{5, 0} {
		t.Run(fmt.Sprintf("next frame retires prior to %d", nextRetire), func(t *testing.T) {
			c, now := repeatedFrameConn(t, "rp28b")
			rec := &tokenRecorder{testRegistrar: newTestRegistrar()}
			inUse := [16]byte{0xa0}
			c.mu.Lock()
			c.registrar = rec
			c.peerCIDs[0].token = inUse
			c.mu.Unlock()
			if err := c.frames(spaceApplication, newConnectionIDFrame(5, 5, "peercid5", 0x15), now); err != nil {
				t.Fatalf("repeated NEW_CONNECTION_ID that retires the whole pool: %v", err)
			}
			c.mu.Lock()
			if c.peerRetirePrior != 5 {
				t.Errorf("peerRetirePrior = %d, want 5", c.peerRetirePrior)
			}
			if len(c.peerCIDs) != 1 || c.peerCIDs[0].seq != c.currentPeerSeq {
				t.Errorf("pool %v, want the identifier in use alone", c.peerCIDs)
			}
			if slices.Contains(c.controlRetires, c.currentPeerSeq) {
				t.Errorf("RETIRE_CONNECTION_ID queued for sequence %d, the identifier sends go out under: %v",
					c.currentPeerSeq, c.controlRetires)
			}
			if c.currentPeerSeq != 0 || !bytes.Equal(c.dcid, []byte("peercid0")) {
				t.Errorf("sending under sequence %d (%q), want to go on under sequence 0", c.currentPeerSeq, c.dcid)
			}
			if slices.Contains(rec.retired, inUse) {
				t.Errorf("the token of the identifier in use was lifted: %x", rec.retired)
			}
			c.mu.Unlock()

			next := newConnectionIDFrame(6, nextRetire, "peercid6", 0x16)
			if err := c.frames(spaceApplication, next, now); err != nil {
				t.Fatalf("the next NEW_CONNECTION_ID: %v", err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.currentPeerSeq != 6 || !bytes.Equal(c.dcid, []byte("peercid6")) {
				t.Errorf("sending under sequence %d (%q) after the next frame, want sequence 6", c.currentPeerSeq, c.dcid)
			}
			if !slices.Contains(c.controlRetires, 0) {
				t.Errorf("no RETIRE_CONNECTION_ID queued for sequence 0 once sending left it: %v", c.controlRetires)
			}
			if len(c.peerCIDs) != 1 || c.peerCIDs[0].seq != 6 {
				t.Errorf("pool %v, want sequence 6 alone", c.peerCIDs)
			}
			if !slices.Contains(rec.retired, inUse) {
				t.Errorf("the token of sequence 0 was not lifted: %x", rec.retired)
			}
		})
	}
}

// A repeated NEW_CONNECTION_ID moves this end's state only when its Retire
// Prior To does: the packet carrying it is productive then (§21.9), and is
// not when the frame changes nothing.
func TestRepeatedNewConnectionIDMarksProgressOnlyWhenItRetires(t *testing.T) {
	c, now := repeatedFrameConn(t, "rp28c")
	frame := func(seq, retire uint64, cid string, tok byte) bool {
		t.Helper()
		if err := c.frames(spaceApplication, newConnectionIDFrame(seq, retire, cid, tok), now); err != nil {
			t.Fatalf("NEW_CONNECTION_ID sequence %d: %v", seq, err)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.rxProgress
	}
	if !frame(5, 2, "peercid5", 0x15) {
		t.Error("a frame for a retired sequence that raised Retire Prior To left rxProgress clear")
	}
	if frame(5, 2, "peercid5", 0x15) {
		t.Error("a frame for a retired sequence that changed nothing set rxProgress")
	}
	if frame(3, 0, "peercid3", 0x13) {
		t.Error("a repeat of a pooled sequence that changed nothing set rxProgress")
	}
	if !frame(3, 3, "peercid3", 0x13) {
		t.Error("a repeat of a pooled sequence that raised Retire Prior To left rxProgress clear")
	}
}
