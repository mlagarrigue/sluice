package quic

import (
	"crypto/tls"
	"fmt"
	"slices"
	"testing"
	"time"
)

// A client that calls Rebind has no path to go back to: when its server has
// no identifier left to answer the new one under, the client has to bring
// them (RFC 9000 §9.5).

// renewalEnd is one end of a pair of connections joined by hand: what it
// sent is delivered, or lost, when the test says so.
type renewalEnd struct {
	c  *Conn
	pc *recordingPC
	n  int // datagrams already delivered, or lost
}

func newRenewalEnd(t *testing.T, isClient bool, limit uint64) *renewalEnd {
	t.Helper()
	self, peer := "server", "client"
	if isClient {
		self, peer = peer, self
	}
	e := &renewalEnd{pc: &recordingPC{addr: fakeFuzzAddr("renew:" + self)}}
	p := DefaultConfig()
	p.ActiveConnIDLimit = limit
	e.c = newConn(e.pc, fakeFuzzAddr("renew:"+peer), []byte(peer + "00")[:8], []byte(self + "00")[:8], isClient, p)
	t.Cleanup(func() { _ = e.c.Close() })
	e.c.pinPeerSCID(e.c.dcid)
	sec, err := initialSecrets([]byte("appkeys0"))
	if err != nil {
		t.Fatal(err)
	}
	for _, write := range []bool{true, false} {
		if err := e.c.install(tls.QUICEncryptionLevelApplication, tls.TLS_AES_128_GCM_SHA256, sec.Client, write); err != nil {
			t.Fatal(err)
		}
	}
	e.c.mu.Lock()
	defer e.c.mu.Unlock()
	e.c.registrar = newTestRegistrar()
	e.c.handshakeConfirmed = true
	e.c.hasPeerParams, e.c.peerParams.ActiveConnIDLimit = true, limit
	return e
}

// carry delivers to the other end what e sent it since the last call, from
// e's address; what went elsewhere is lost. It reports how many arrived.
func (e *renewalEnd) carry(t *testing.T, to *renewalEnd) int {
	t.Helper()
	sent, arrived := e.pc.recorded(), 0
	for _, w := range sent[e.n:] {
		if sameAddr(w.to, to.pc.addr) {
			arrived++
			if err := to.c.receive(slices.Clone(w.data), e.pc.addr); err != nil {
				t.Fatalf("a datagram of %v's ends the connection at %v: %v", e.pc.addr, to.pc.addr, err)
			}
		}
	}
	e.n = len(sent)
	return arrived
}

// say has e send a packet that is no probe.
func (e *renewalEnd) say(t *testing.T) {
	t.Helper()
	e.c.mu.Lock()
	defer e.c.mu.Unlock()
	if err := e.c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{}); err != nil {
		t.Fatal(err)
	}
}

// renewalPair is a client and its server, each at its limit of identifiers.
func renewalPair(t *testing.T, limit uint64) (client, server *renewalEnd) {
	t.Helper()
	client, server = newRenewalEnd(t, true, limit), newRenewalEnd(t, false, limit)
	client.say(t)
	server.say(t)
	for client.carry(t, server)+server.carry(t, client) > 0 {
	}
	for _, e := range []*renewalEnd{client, server} {
		e.c.mu.Lock()
		if got := uint64(len(e.c.peerCIDs)); got != limit {
			t.Fatalf("setup: %d identifiers of its peer's at %v, want %d", got, e.pc.addr, limit)
		}
		e.c.mu.Unlock()
	}
	return client, server
}

// rebindTo moves the client to a socket of the name given.
func (e *renewalEnd) rebindTo(t *testing.T, name string) {
	t.Helper()
	pc := &recordingPC{addr: fakeFuzzAddr("renew:" + name)}
	if err := e.c.Rebind(pc); err != nil {
		t.Fatal(err)
	}
	e.pc, e.n = pc, 0
}

// resendChallenge runs the client's path timer out once.
func (e *renewalEnd) resendChallenge() {
	e.c.mu.Lock()
	defer e.c.mu.Unlock()
	e.c.pathProbeDeadlineLocked(e.c.pathProbe.sentAt.Add(time.Hour))
}

// renewals reads what the client sent from its socket: the Retire Prior To of
// each set of identifiers issued there. It fails on more identifiers active
// at once than limit, which the peer would close on (RFC 9000 §5.1.1).
func (e *renewalEnd) renewals(t *testing.T, limit uint64, active []uint64) (sets []uint64) {
	t.Helper()
	for _, w := range e.pc.recorded() {
		for _, f := range openShort(t, slices.Clone(w.data), 8) {
			if f.Type != frameNewConnectionID {
				continue
			}
			if retire := f.offset; !slices.Contains(sets, retire) {
				sets = append(sets, retire)
			}
			active = append(active, f.value)
			active = slices.DeleteFunc(active, func(seq uint64) bool { return seq < f.offset })
			if uint64(len(active)) > limit {
				t.Errorf("identifiers %v active at once, over the peer's limit of %d", active, limit)
			}
		}
	}
	return sets
}

// RFC 9000 §9.5: "If a peer might have exhausted available connection IDs, a
// migrating endpoint could include a NEW_CONNECTION_ID frame in all packets
// sent on a new network path." The server has sent under every identifier of
// its client's, and the retirements that ask for others went to the address
// the client left: without new ones on the new path, no challenge is answered
// and the connection ends.
func TestARebindReachesAServerWithNoIdentifierLeft(t *testing.T) {
	for _, limit := range []uint64{2, 3, 4} {
		t.Run(fmt.Sprintf("limit %d", limit), func(t *testing.T) {
			client, server := renewalPair(t, limit)
			server.c.mu.Lock()
			for _, _, ok := server.c.pickFreshPeerCIDLocked(); ok; _, _, ok = server.c.pickFreshPeerCIDLocked() {
			}
			server.c.retireUnusedPeerCIDsLocked()
			server.c.mu.Unlock()

			client.rebindTo(t, "new")
			client.say(t)
			client.carry(t, server)
			if server.carry(t, client) != 0 {
				t.Fatal("setup: the server had an identifier to answer under")
			}
			client.resendChallenge()
			client.say(t)
			for client.carry(t, server)+server.carry(t, client) > 0 {
			}
			client.say(t)
			for client.carry(t, server)+server.carry(t, client) > 0 {
			}

			client.c.mu.Lock()
			defer client.c.mu.Unlock()
			if client.c.pathProbe.pending || client.c.closeErr != nil {
				t.Errorf("the client's path is still unproven, ended with %v", client.c.closeErr)
			}
			if got := server.c.RemoteAddr(); !sameAddr(got, client.pc.addr) {
				t.Errorf("the server sends to %v, want %v", got, client.pc.addr)
			}
			server.c.mu.Lock()
			defer server.c.mu.Unlock()
			if server.c.pathUnprovenLocked() {
				t.Error("the server has not validated its client's new path")
			}
		})
	}
}

// One set of identifiers a Rebind, on the first challenge left unanswered and
// never again, toward a server that says nothing: the series ends, and the
// connection with it.
func TestARebindRenewsItsIdentifiersOnce(t *testing.T) {
	for _, limit := range []uint64{2, 3, 4} {
		t.Run(fmt.Sprintf("limit %d", limit), func(t *testing.T) {
			client, _ := renewalPair(t, limit)
			var active []uint64
			for seq := range limit {
				active = append(active, seq)
			}
			client.rebindTo(t, "silent")
			if got := client.renewals(t, limit, active); len(got) != 0 {
				t.Errorf("identifiers renewed at once, before any challenge went unanswered: Retire Prior To %v", got)
			}
			for range 2 * (pathProbeMaxRetransmits + 1) {
				client.resendChallenge()
			}
			if got := client.renewals(t, limit, active); !slices.Equal(got, []uint64{limit}) {
				t.Errorf("Retire Prior To %v over the whole series, want %d once", got, limit)
			}
			if err := client.c.Err(); err == nil {
				t.Error("the connection outlived its last challenge")
			}
		})
	}
}

// RFC 9000 §5.1.2 has a peer track retirements up to "at least twice the
// value of the active_connection_id_limit transport parameter", and lets it
// close past that: Rebinds that follow one another, nothing coming back, ask
// for two sets at most, and for a third once the first two have come back.
func TestRebindsInARowAskForTwoSetsAtMost(t *testing.T) {
	const limit = 4
	client, _ := renewalPair(t, limit)
	var got []uint64
	for _, name := range []string{"first", "second", "third"} {
		client.rebindTo(t, name)
		client.resendChallenge()
		client.resendChallenge()
		got = append(got, client.renewals(t, limit, nil)...)
	}
	if want := []uint64{limit, 2 * limit}; !slices.Equal(got, want) {
		t.Fatalf("Retire Prior To %v over three Rebinds, want %v", got, want)
	}
	client.c.mu.Lock()
	client.c.rxLocalCIDSeq = 2 * limit
	client.c.mu.Unlock()
	var back []byte
	for seq := range uint64(2 * limit) {
		back = appendFrame(back, frameRetireConnectionID, seq)
	}
	for seq := uint64(limit); seq < 2*limit; seq++ { // what the next Rebind goes under
		back = append(back, ncidFrame(seq, limit, fmt.Appendf(nil, "srv-cid%d", seq), make([]byte, 16))...)
	}
	if err := client.c.frames(spaceApplication, back, time.Now()); err != nil {
		t.Fatal(err)
	}
	client.rebindTo(t, "fourth")
	client.resendChallenge()
	if got, want := client.renewals(t, limit, nil), []uint64{3 * limit}; !slices.Equal(got, want) {
		t.Errorf("Retire Prior To %v once the sets asked for have come back, want %v", got, want)
	}
}
