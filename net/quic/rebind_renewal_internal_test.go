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

// fillWindow has e send small packets until its congestion window has no room
// for one more.
func (e *renewalEnd) fillWindow(t *testing.T) {
	t.Helper()
	e.c.mu.Lock()
	defer e.c.mu.Unlock()
	for e.c.canSendLocked(100) {
		if err := e.c.sendPacketLocked(spaceApplication, append([]byte{framePing}, make([]byte, 30)...), sendOpts{}); err != nil {
			t.Fatal(err)
		}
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

// exhaust has a server send under every identifier of its client's, and lose
// the retirements that ask for others.
func (e *renewalEnd) exhaust() {
	e.c.mu.Lock()
	defer e.c.mu.Unlock()
	for _, _, ok := e.c.pickFreshPeerCIDLocked(); ok; _, _, ok = e.c.pickFreshPeerCIDLocked() {
	}
	e.c.retireUnusedPeerCIDsLocked()
}

// wantFollowed fails unless the client's path is proven and its server has
// followed it there.
func wantFollowed(t *testing.T, client, server *renewalEnd) {
	t.Helper()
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
}

// heldCIDs is what a server counts of its client's identifiers, frame by
// frame (RFC 9000 §5.1.1), from every datagram the client sent.
type heldCIDs struct {
	limit  uint64
	active []uint64
	prior  uint64
	frames map[uint64]string // each sequence, and what the frame said of it
	sets   []uint64          // each Retire Prior To, once
}

// newHeldCIDs starts with the identifiers a server at its limit holds.
func newHeldCIDs(limit uint64) *heldCIDs {
	h := &heldCIDs{limit: limit, frames: make(map[uint64]string)}
	for seq := range limit {
		h.active = append(h.active, seq)
	}
	return h
}

// read counts the NEW_CONNECTION_ID frames e sent from its socket, and
// returns how many each datagram brought, those without any left out. It
// fails on more identifiers active at once than the limit, which the server
// would close on (§5.1.1), and on a sequence repeated with anything changed
// (§19.15).
func (h *heldCIDs) read(t *testing.T, e *renewalEnd) (perDatagram []int) {
	t.Helper()
	for _, w := range e.pc.recorded() {
		if len(w.data) > 1200 {
			t.Errorf("a datagram of %d bytes on a path not proven to carry more than 1200", len(w.data))
		}
		n := 0
		for _, f := range openShort(t, slices.Clone(w.data), 8) {
			if f.Type != frameNewConnectionID {
				continue
			}
			n++
			said := fmt.Sprintf("%d %x", f.offset, f.Data)
			if before, ok := h.frames[f.value]; ok {
				if said != before {
					t.Errorf("sequence %d repeated as %s, first sent as %s", f.value, said, before)
				}
				continue
			}
			h.frames[f.value] = said
			if !slices.Contains(h.sets, f.offset) {
				h.sets = append(h.sets, f.offset)
			}
			h.prior = max(h.prior, f.offset)
			h.active = slices.DeleteFunc(append(h.active, f.value), func(seq uint64) bool { return seq < h.prior })
			if uint64(len(h.active)) > h.limit {
				t.Errorf("identifiers %v active at once, over the peer's limit of %d", h.active, h.limit)
			}
		}
		if n > 0 {
			perDatagram = append(perDatagram, n)
		}
	}
	return perDatagram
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
			server.exhaust()

			client.rebindTo(t, "new")
			client.say(t)
			client.resendChallenge()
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
			wantFollowed(t, client, server)
		})
	}
}

// Nothing is acknowledged on the new path, so what the client writes there
// fills its congestion window, and only a server that can answer opens it
// again: the identifiers it needs for that do not wait for the window. Nor
// does the loss of the datagram that brings them end anything: the next
// challenge brings the same.
func TestNewIdentifiersDoNotWaitForTheWindow(t *testing.T) {
	for _, limit := range []uint64{2, 3, 4} {
		for _, lost := range []bool{false, true} {
			t.Run(fmt.Sprintf("limit %d, first lost %v", limit, lost), func(t *testing.T) {
				client, server := renewalPair(t, limit)
				server.exhaust()

				client.rebindTo(t, "new")
				client.fillWindow(t)
				client.resendChallenge()
				client.carry(t, server)
				if server.carry(t, client) != 0 {
					t.Fatal("setup: the server had an identifier to answer under")
				}
				client.resendChallenge()
				if lost {
					client.n = len(client.pc.recorded())
					client.resendChallenge()
				}
				client.c.mu.Lock()
				if n := len(client.c.controlNewCIDs); n != 0 {
					t.Errorf("%d identifiers wait in the control queue as well", n)
				}
				client.c.mu.Unlock()
				for range 8 { // the probe timeouts of both, which no window holds
					client.carry(t, server)
					server.carry(t, client)
					client.say(t)
					server.say(t)
				}
				wantFollowed(t, client, server)
			})
		}
	}
}

// A limit past what one datagram brings leaves the rest to the control queue:
// each identifier by one way only, and the challenge no larger for it.
func TestNewIdentifiersPastADatagramGoByTheQueue(t *testing.T) {
	const limit = 64
	client, server := renewalPair(t, limit)
	held := newHeldCIDs(limit)
	client.rebindTo(t, "new")
	client.resendChallenge()
	client.resendChallenge()
	client.resendChallenge()
	client.c.mu.Lock()
	riding := 0
	for _, e := range client.c.localCIDs {
		if e.frame != nil {
			riding++
		}
	}
	client.c.mu.Unlock()
	if want := limit / 2; riding < want || riding == limit {
		t.Fatalf("%d of %d identifiers ride the challenge, want %d at least and not all", riding, limit, want)
	}
	if got, want := held.read(t, client), []int{limit - riding, riding, riding}; !slices.Equal(got, want) {
		t.Errorf("identifiers in each datagram %v, want %v: the queue once, then the challenge and its resend", got, want)
	}
	if got, want := held.sets, []uint64{limit}; !slices.Equal(got, want) {
		t.Errorf("Retire Prior To %v, want %v", got, want)
	}
	client.c.mu.Lock()
	if n, queued := len(client.c.controlNewCIDs), len(client.c.control); n != 0 || queued != 0 {
		t.Errorf("%d identifiers counted in a queue of %d bytes, want an empty one", n, queued)
	}
	client.c.mu.Unlock()
	for client.carry(t, server)+server.carry(t, client) > 0 {
	}
	client.c.mu.Lock()
	defer client.c.mu.Unlock()
	for _, e := range client.c.localCIDs {
		if e.frame != nil {
			t.Errorf("identifier %d would ride the next challenge, after the answer to one that brought it", e.seq)
		}
	}
}

// One set of identifiers a Rebind, once two challenges were left unanswered
// and never again, toward a server that says nothing: each challenge after
// that repeats it, the series ends, and the connection with it.
func TestARebindRenewsItsIdentifiersOnce(t *testing.T) {
	for _, limit := range []uint64{2, 3, 4} {
		t.Run(fmt.Sprintf("limit %d", limit), func(t *testing.T) {
			client, _ := renewalPair(t, limit)
			client.rebindTo(t, "silent")
			client.resendChallenge()
			if got := newHeldCIDs(limit).read(t, client); len(got) != 0 {
				t.Errorf("identifiers renewed with a first answer perhaps on its way: %v", got)
			}
			for range 2 * (pathProbeMaxRetransmits + 1) {
				client.resendChallenge()
			}
			held := newHeldCIDs(limit)
			if got, want := held.read(t, client), []int{int(limit), int(limit)}; !slices.Equal(got, want) {
				t.Errorf("identifiers in each datagram %v, want %v: the last two challenges", got, want)
			}
			if !slices.Equal(held.sets, []uint64{limit}) {
				t.Errorf("Retire Prior To %v over the whole series, want %d once", held.sets, limit)
			}
			if err := client.c.Err(); err == nil {
				t.Error("the connection outlived its last challenge")
			}
		})
	}
}

// A server's challenge left unanswered renews nothing: it has the last
// validated path to return to, and its client's retirements come by it.
func TestAServersChallengeRenewsNoIdentifier(t *testing.T) {
	_, server := renewalPair(t, 2)
	server.c.mu.Lock()
	defer server.c.mu.Unlock()
	server.c.startPathChallengeLocked(time.Now())
	next, prior := server.c.nextLocalSeq, server.c.localRetirePrior
	for range pathProbeMaxRetransmits {
		server.c.newPathDeadlineLocked(server.c.pathProbe.sentAt.Add(time.Hour))
	}
	if got := server.c.pathProbe.retransmits; got != pathProbeMaxRetransmits {
		t.Fatalf("setup: %d resends, want %d", got, pathProbeMaxRetransmits)
	}
	if server.c.nextLocalSeq != next || server.c.localRetirePrior != prior {
		t.Errorf("next identifier %d and Retire Prior To %d, want %d and %d", server.c.nextLocalSeq, server.c.localRetirePrior, next, prior)
	}
}

// RFC 9000 §5.1.2 has a peer track retirements up to "at least twice the
// value of the active_connection_id_limit transport parameter", and lets it
// close past that: Rebinds that follow one another, nothing coming back, ask
// for two sets at most, and for a third once the first two have come back.
// What an earlier one issued goes along with the next one's challenges, from
// the first: the server may have heard none of it, and would never retire an
// identifier it was not given.
func TestRebindsInARowAskForTwoSetsAtMost(t *testing.T) {
	const limit = 4
	client, _ := renewalPair(t, limit)
	held := newHeldCIDs(limit)
	for i, name := range []string{"first", "second", "third"} {
		client.rebindTo(t, name)
		client.resendChallenge()
		client.resendChallenge()
		want := [][]int{{limit}, {limit, limit, 2 * limit}, {2 * limit, 2 * limit, 2 * limit}}[i]
		if got := held.read(t, client); !slices.Equal(got, want) {
			t.Errorf("%s Rebind: identifiers in each datagram %v, want %v", name, got, want)
		}
	}
	if want := []uint64{limit, 2 * limit}; !slices.Equal(held.sets, want) {
		t.Fatalf("Retire Prior To %v over three Rebinds, want %v", held.sets, want)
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
	client.resendChallenge()
	held.read(t, client)
	if want := []uint64{limit, 2 * limit, 3 * limit}; !slices.Equal(held.sets, want) {
		t.Errorf("Retire Prior To %v once the sets asked for have come back, want %v", held.sets, want)
	}
}

// A client that moves while it probes its server's preferred address
// challenges both addresses (RFC 9000 §9.6.3), and the answer to either ends
// the series: whichever of the two the server was reached at, the new
// identifiers came with the challenge it answers.
func TestNewIdentifiersGoToThePreferredAddressToo(t *testing.T) {
	const limit = 4
	client, _ := renewalPair(t, limit)
	client.c.mu.Lock()
	client.c.preferred = fakeFuzzAddr("renew:preferred")
	client.c.probePreferredAddressLocked(time.Now())
	client.c.mu.Unlock()
	client.rebindTo(t, "new")
	client.resendChallenge()
	client.resendChallenge()

	carried := map[string]int{}
	for _, w := range client.pc.recorded() {
		for _, f := range openShort(t, slices.Clone(w.data), 8) {
			switch f.Type {
			case frameNewConnectionID:
				carried[w.to.String()]++
			case framePathChallenge:
				// §8.2.1: "An endpoint MUST expand datagrams that contain a
				// PATH_CHALLENGE frame to at least the smallest allowed maximum
				// datagram size of 1200 bytes".
				if len(w.data) != 1200 {
					t.Errorf("a challenge to %v in %d bytes, want 1200", w.to, len(w.data))
				}
			}
		}
	}
	for _, to := range []string{"renew:server", "renew:preferred"} {
		if carried[to] != limit {
			t.Errorf("%d new identifiers went to %s, want %d", carried[to], to, limit)
		}
	}
	client.c.mu.Lock()
	answer := client.c.preferredCandidate.data
	client.c.mu.Unlock()
	client.c.handlePathResponse(Frame{Type: framePathResponse, Data: answer[:]}, time.Now())
	client.c.mu.Lock()
	defer client.c.mu.Unlock()
	if got := client.c.peer; !sameAddr(got, client.c.preferred) {
		t.Fatalf("setup: the client sends to %v after the answer, want %v", got, client.c.preferred)
	}
	for _, e := range client.c.localCIDs {
		if e.frame != nil {
			t.Errorf("identifier %d would ride the next challenge, after the answer to one that brought it", e.seq)
		}
	}
}

// The identifiers of an earlier Rebind, never answered, take their room in
// the challenges of the next: of its own set only what there is room for goes
// along, and the datagram stays at the size the path is owed.
func TestTwoSetsOfNewIdentifiersShareOneDatagram(t *testing.T) {
	const limit = 24
	client, _ := renewalPair(t, limit)
	held := newHeldCIDs(limit)
	for _, name := range []string{"first", "second"} {
		client.rebindTo(t, name)
		client.resendChallenge()
		client.resendChallenge()
		got := held.read(t, client)
		if len(got) == 0 || got[len(got)-1] < limit {
			t.Errorf("%s Rebind: identifiers in each datagram %v, want %d at least in the last challenge", name, got, limit)
		}
	}
	if want := 3 * limit; len(held.frames)+limit != want {
		t.Errorf("%d identifiers issued in all, want %d: each set whole, by one way or the other", len(held.frames)+limit, want)
	}
}
