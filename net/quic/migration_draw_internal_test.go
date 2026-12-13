package quic

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// splitMix is the SplitMix64 generator: a sequence the seed alone decides, so
// that a failure replays from the number it prints.
type splitMix uint64

func (s *splitMix) intn(n int) int {
	*s += 0x9e3779b97f4a7c15
	z := uint64(*s)
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return int((z ^ z>>31) % uint64(n))
}

// drawChallenge is a PATH_CHALLENGE the client received, and where.
type drawChallenge struct {
	data [8]byte
	to   string
}

// pathDraw is one server under a random sequence of what its client, and
// whoever copies the client's packets, can make arrive: challenges and data
// from five addresses on two sockets, answers, new identifiers, silence.
type pathDraw struct {
	t    *testing.T
	r    splitMix
	c    *Conn
	pcs  []*recordingPC // the socket in use at first, the preferred one
	seen []int          // datagrams of each already read
	now  time.Time
	// nat has every address name one of two identifiers of the server's, as
	// rebindings do; else each address and socket names its own.
	nat     bool
	retire  bool // the client raises Retire Prior To
	nextCID uint64
	learnt  []drawChallenge   // challenges the client may still answer
	sentTo  map[string]string // the path each identifier was sent on
	// What each address sent and was sent, and whether it answered a
	// challenge: RFC 9000 §8.1 holds one that did not to three times what it
	// sent.
	recv, sent map[string]int
	proven     map[string]bool
	log        []string
}

var drawAddrs = []net.Addr{fakeFuzzAddr("draw:A"), fakeFuzzAddr("draw:B"), fakeFuzzAddr("draw:C"), fakeFuzzAddr("draw:V1"), fakeFuzzAddr("draw:V2")}

func newPathDraw(t *testing.T, seed, limit uint64, nat, retire bool) *pathDraw {
	t.Helper()
	d := &pathDraw{
		t: t, r: splitMix(seed), now: time.Now(), nat: nat, retire: retire, nextCID: 1,
		pcs:  []*recordingPC{{addr: "draw:self"}, {addr: "draw:preferred"}},
		seen: make([]int, 2), sentTo: map[string]string{},
		recv: map[string]int{}, sent: map[string]int{}, proven: map[string]bool{"draw:A": true},
	}
	p := DefaultConfig()
	p.ActiveConnIDLimit = limit
	// Assembled, not started: no loop of its own runs beside the draw.
	d.c = assembleConn(d.pcs[0], drawAddrs[0], []byte("cid00000"), []byte("selfcid0"), false, p)
	installAppSealer(t, d.c)
	d.c.handshakeConfirmed = true
	return d
}

func (d *pathDraw) fail(format string, args ...any) {
	d.t.Helper()
	d.t.Fatalf("%s\nafter %s", fmt.Sprintf(format, args...), strings.Join(d.log, ", "))
}

func (d *pathDraw) frames(payload []byte) {
	d.t.Helper()
	if err := d.c.frames(spaceApplication, payload, d.now); err != nil {
		d.fail("the connection refuses its client's frames: %v", err)
	}
	d.c.control, d.c.controlRetires = nil, nil // sent and acknowledged
}

// issue has the client fill the pool up to the limit the server advertised.
func (d *pathDraw) issue() {
	d.t.Helper()
	for uint64(len(d.c.peerCIDs)) < d.c.params.ActiveConnIDLimit {
		retire := uint64(0)
		if d.retire && d.r.intn(15) == 0 {
			retire = uint64(d.r.intn(int(d.nextCID) + 1))
		}
		d.log = append(d.log, fmt.Sprintf("cid %d retire %d", d.nextCID, retire))
		d.frames(ncidFrame(d.nextCID, retire, fmt.Appendf(nil, "cid%05d", d.nextCID), make([]byte, 16)))
		d.nextCID++
	}
}

// arrive stamps a datagram from a random address on a random socket.
func (d *pathDraw) arrive(what string) {
	i, size := d.r.intn(len(drawAddrs)), []int{40, 120, 400, 1200}[d.r.intn(4)]
	via, names := net.PacketConn(nil), uint64(i)
	if d.r.intn(3) == 0 {
		via, names = d.pcs[1], names+10
	}
	if d.nat {
		names = uint64(d.r.intn(2))
	}
	d.log = append(d.log, fmt.Sprintf("%s %v preferred %v %d", what, drawAddrs[i], via != nil, size))
	if sameAddr(drawAddrs[i], d.c.peer) && d.c.amplActive {
		d.c.amplRecv += int64(size)
	}
	d.recv[drawAddrs[i].String()] += size
	rxFromNewAddress(d.c, drawAddrs[i], size, true)
	d.c.rxVia, d.c.rxLocalCIDSeq = via, names
	d.c.spaces[spaceApplication].sent.offPathOut = 0 // acknowledged
}

func (d *pathDraw) step() {
	d.t.Helper()
	if d.r.intn(4) != 0 {
		d.issue()
	}
	switch d.r.intn(6) {
	case 0:
		d.arrive("challenge")
		d.frames(append(varint.Append(nil, framePathChallenge), 1, 2, 3, 4, 5, 6, 7, 8))
	case 1:
		for _, ch := range d.learnt {
			if d.r.intn(2) == 0 {
				d.log = append(d.log, "answer")
				d.proven[ch.to] = true
				d.frames(pathResponse(ch.data))
			}
		}
		d.learnt = nil
	case 2, 3:
		d.arrive("data")
		d.c.maybeMigrate([]Frame{{Type: framePing}}, d.now)
	default:
		d.now = d.now.Add(time.Duration(d.r.intn(5)) * time.Second)
		d.log = append(d.log, "timer")
		d.c.pathProbeDeadlineLocked(d.now)
	}
}

// check reads what was sent: nothing under an identifier retired, nor, but
// for a rebinding, under one sent on another path (RFC 9000 §5.1.2, §9.5).
// The client learns the challenges sent anywhere but to V1 and V2, whose
// packets are copies.
func (d *pathDraw) check() {
	d.t.Helper()
	for i, pc := range d.pcs {
		sent := pc.recorded()
		for _, w := range sent[d.seen[i]:] {
			cid, path := string(w.data[1:9]), fmt.Sprintf("%v from %v", w.to, pc.addr)
			prev, used := d.sentTo[cid]
			if prev == "retired" {
				d.fail("%s was sent to under %s, retired", path, cid)
			}
			if used && prev != path && !d.nat {
				d.fail("%s was sent to %s, then to %s", cid, prev, path)
			}
			d.sentTo[cid] = path
			to := w.to.String()
			if d.sent[to] += len(w.data); !d.proven[to] && d.sent[to] > 3*d.recv[to] {
				d.fail("%d bytes were sent to %s, which proved nothing and sent %d", d.sent[to], to, d.recv[to])
			}
			if strings.HasPrefix(w.to.String(), "draw:V") {
				continue
			}
			for _, f := range openShort(d.t, w.data, 8) {
				if f.Type == framePathChallenge {
					d.learnt = append(d.learnt, drawChallenge{[8]byte(f.Data), w.to.String()})
				}
			}
		}
		d.seen[i] = len(sent)
	}
	for _, seq := range d.c.peerRetiredSelf {
		d.sentTo[fmt.Sprintf("cid%05d", seq)] = "retired"
	}
	for seq := range d.c.peerRetirePrior {
		d.sentTo[fmt.Sprintf("cid%05d", seq)] = "retired"
	}
	if d.c.closeErr != nil {
		d.fail("the connection ended, its client still there: %v", d.c.closeErr)
	}
	if p := &d.c.pathProbe; p.owed && p.pending && p.via == nil {
		d.fail("the path in use is owed a validation it has under way")
	}
	for _, e := range d.c.peerCIDs {
		if e.used && !d.c.peerCIDNeededLocked(e) {
			d.fail("identifier %d serves no path any more and was not retired", e.seq)
		}
	}
}

// silence runs the path timers, without a packet of the client's, until none
// is armed.
func (d *pathDraw) silence() {
	d.t.Helper()
	d.log = append(d.log, "silence")
	timers := 0
	for next := d.now; !next.IsZero(); next = d.c.pathProbeDeadlineLocked(d.now) {
		timers++
		if timers > 4*(pathProbeMaxRetransmits+2) {
			d.fail("the path timers never run out")
		}
		d.now = next
		d.check()
	}
	d.check()
}

// moveOn has the client, its identifiers replaced as they are retired, go to
// an address it never used: the server follows within a few packets, and
// stays once the client answers.
func (d *pathDraw) moveOn() {
	d.t.Helper()
	d.retire = false
	to := fakeFuzzAddr("draw:new")
	d.log = append(d.log, "on to "+to.String())
	for packets := 1; !sameAddr(d.c.peer, to); packets++ {
		if packets > 3 {
			d.fail("the client's packets from a new address are never followed, its pool %v", d.c.peerCIDs)
		}
		d.issue()
		d.recv[to.String()] += 1200
		rxFromNewAddress(d.c, to, 1200, true)
		d.c.rxVia, d.c.rxLocalCIDSeq = d.c.pc, 100
		d.c.maybeMigrate([]Frame{{Type: framePing}}, d.now)
		d.check()
	}
	d.proven[to.String()] = true
	d.frames(pathResponse(d.c.pathProbe.data))
	d.silence()
	if !sameAddr(d.c.peer, to) || d.c.pathUnprovenLocked() || d.c.pathProbe.oldPending {
		d.fail("after the client answered from %v: on %v, unproven %v", to, d.c.peer, d.c.pathUnprovenLocked())
	}
}

// settle lets every probe run out, then forgets the addresses answered: the
// identifier in use is the only one held, and the client may issue up to the
// limit again.
func (d *pathDraw) settle() {
	d.t.Helper()
	d.silence()
	if d.c.pathUnprovenLocked() {
		// Only a client that retired the validated path's identifier leaves
		// none to return under. It issues another, and its next packet, from
		// wherever the server sends to, lets the server decide.
		if unused := d.c.pickPeerCIDLocked(true) >= 0; !d.retire || unused {
			d.fail("the path in use is unproven, the client retired some %v, an identifier is unused %v", d.retire, unused)
		}
		d.retire = false
		d.issue()
		d.c.rxFrom, d.c.rxVia, d.c.rxLocalCIDSeq = d.c.peer, d.c.pc, d.c.pathLocalSeq
		d.c.maybeMigrate([]Frame{{Type: framePing}}, d.now)
		d.silence()
	}
	if d.c.pathUnprovenLocked() || d.c.pathProbe.oldPending {
		d.fail("after the last probe: path in use unproven %v, path left challenged %v", d.c.pathUnprovenLocked(), d.c.pathProbe.oldPending)
	}
	d.moveOn()
	d.c.dropProbeLocked() // one answered waits for the client on that socket, without a timer
	d.c.answered = nil
	d.c.retireUnusedPeerCIDsLocked()
	if s := stranded(d.c); len(s) != 0 {
		d.fail("identifiers %v serve no path and were never retired", s)
	}
	if _, ok := seqOf(d.c, d.c.dcid); !ok {
		d.fail("the identifier in use, %s, left the pool", d.c.dcid)
	}
	d.retire = false
	d.issue()
	if n := len(slices.DeleteFunc(slices.Clone(d.c.peerCIDs), func(e peerCID) bool { return e.used })); uint64(n) != d.c.params.ActiveConnIDLimit-1 {
		d.fail("%d unused identifiers once the client refilled the pool, want %d", n, d.c.params.ActiveConnIDLimit-1)
	}
}

// Whatever the order of moves, probes, answers and silences, an identifier
// of the client's is kept while a path needs it and retired after: never
// sent on two paths nor once retired, none held for good, and no connection
// ended while its client is there, whatever it retired.
func TestIdentifiersFollowThePathsInAnyOrder(t *testing.T) {
	for _, tc := range []struct{ nat, retire bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
		for limit := uint64(2); limit <= 5; limit++ {
			t.Run(fmt.Sprintf("rebindings %v retire prior to %v limit %d", tc.nat, tc.retire, limit), func(t *testing.T) {
				for seed := range uint64(50) {
					d := newPathDraw(t, seed, limit, tc.nat, tc.retire)
					d.log = append(d.log, fmt.Sprintf("seed %d", seed))
					for range 30 {
						d.step()
						d.check()
					}
					d.settle()
				}
			})
		}
	}
}
