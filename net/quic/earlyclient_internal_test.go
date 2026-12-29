package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// A 0-RTT writer that parks on flow-control credit while another writer is
// counted in (writersIn > 1) flushes the datagram it gathered: held, the
// peer would never see the bytes that open the window it waits for.
func TestParkedWriterDoesNotHoldAGatheredDatagram(t *testing.T) {
	tap := newTap(&fuzzSink{addr: "parked:self"})
	dcid, scid := []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}
	c := assembleConn(tap, fakeFuzzAddr("parked:peer"), dcid, scid, true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	c.initialDCID = dcid

	const remembered = 100
	c.remembered = TransportParameters{
		InitialMaxData:          remembered,
		InitialMaxStreamDataUni: remembered,
		InitialMaxStreamsUni:    4,
		ActiveConnIDLimit:       4,
	}
	if err := c.installEarlySealer(tls.TLS_AES_128_GCM_SHA256, make([]byte, 32)); err != nil {
		t.Fatalf("early sealer: %v", err)
	}
	srv := DefaultConfig()
	srv.initialSourceCID = dcid
	srv.originalDCID = dcid
	if err := c.handlePeerParameters(appendParameters(nil, srv.TransportParameters)); err != nil {
		t.Fatalf("server parameters: %v", err)
	}
	s, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatalf("OpenUniStream: %v", err)
	}
	// Another writer is on its way: counted in, as Stream.write counts itself
	// before taking mu.
	c.writersIn.Add(1)
	go func() { _, _ = s.Write(make([]byte, 3*remembered)) }()

	deadline := time.Now().Add(10 * time.Second)
	for {
		c.mu.Lock()
		off := int(s.writeOff)
		c.mu.Unlock()
		if off >= remembered {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the write never reached the remembered limit (writeOff %d)", off)
		}
		time.Sleep(time.Millisecond)
	}
	// Parked on credit now, with the first bytes in a gathered datagram.
	for range 200 {
		if len(tap.recorded()) > 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("the writer parked on credit with %d bytes of stream data gathered and nothing sent: the peer cannot grant what it never received", remembered)
}

// A 0-RTT packet gathered while a second writer is on its way (writersIn >
// 1) is still pending when crypto/tls hands the client its 1-RTT write
// secret. The 0-RTT keys go then (RFC 9001 §4.9.3), but the packet built
// under them leaves first: its stream bytes were already counted as sent,
// and nothing would ever send them again (RFC 9000 §13.3). It leaves before
// the 1-RTT keys are installed, too: "once a client has installed 1-RTT
// keys, it MUST NOT send any more 0-RTT packets" (RFC 9001 §5.6).
func TestZeroRTTPacketPendingAtTheKeyChangeLeaves(t *testing.T) {
	tap := newTap(&fuzzSink{addr: "keychange:self"})
	watch := &oneRTTWatch{PacketConn: tap}
	dcid, scid := []byte("dcid0000"), []byte("scid0000")
	c := assembleConn(watch, fakeFuzzAddr("keychange:peer"), dcid, scid, true, DefaultConfig())
	watch.c = c
	t.Cleanup(func() { _ = c.Close() })
	c.initialDCID = dcid
	if err := c.installInitial(dcid); err != nil {
		t.Fatal(err)
	}
	c.remembered = TransportParameters{
		InitialMaxData:          1 << 20,
		InitialMaxStreamDataUni: 1 << 16,
		InitialMaxStreamsUni:    8,
		ActiveConnIDLimit:       4,
	}
	if err := c.installEarlySealer(tls.TLS_AES_128_GCM_SHA256, make([]byte, 32)); err != nil {
		t.Fatalf("early sealer: %v", err)
	}
	a, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// Writer B is counted on its way to mu (stream.go: writersIn.Add before
	// Lock), so writer A gathers its 0-RTT packet and leaves without flushing.
	marker := bytes.Repeat([]byte{0xA5}, 300)
	c.writersIn.Add(1)
	if _, err := a.Write(marker); err != nil {
		t.Fatalf("0-RTT write: %v", err)
	}
	c.mu.Lock()
	pending := c.dgramPend != nil && c.dgramPend.early
	c.mu.Unlock()
	if !pending {
		t.Fatal("precondition lost: writer A's 0-RTT packet is not pending")
	}
	wireBefore := len(tap.recorded())

	// The handshake goroutine takes mu before B: the 1-RTT write secret.
	if _, err := c.handleTLSEvent(tls.QUICEvent{
		Kind: tls.QUICSetWriteSecret, Level: tls.QUICEncryptionLevelApplication,
		Suite: tls.TLS_AES_128_GCM_SHA256, Data: make([]byte, 32),
	}); err != nil {
		t.Fatalf("1-RTT write secret: %v", err)
	}

	// B gets mu now; its first packet flushes whatever is still gathered.
	c.writersIn.Add(-1)
	if _, err := b.Write([]byte("b")); err != nil {
		t.Fatalf("1-RTT write: %v", err)
	}

	zeroRTT := 0
	for _, w := range tap.recorded()[wireBefore:] {
		for _, ty := range packetTypes(t, w.data) {
			if ty == packetZeroRTT {
				zeroRTT++
			}
		}
	}
	c.mu.Lock()
	sp := &c.spaces[spaceApplication]
	recorded := false
	for _, r := range sp.sent.packets {
		recorded = recorded || bytes.Contains(r.payload, marker[:64])
	}
	queued := false
	for _, r := range sp.retrans.all() {
		queued = queued || bytes.Contains(r.payload, marker[:64])
	}
	c.mu.Unlock()
	if zeroRTT == 0 || !recorded {
		t.Fatalf("writer A's 300 bytes: %d 0-RTT packets on the wire, recorded as sent %v, queued for retransmission %v; want one 0-RTT packet recorded as sent",
			zeroRTT, recorded, queued)
	}
	if n := watch.late.Load(); n > 0 {
		t.Fatalf("%d datagrams carried a 0-RTT packet after the 1-RTT sealer was installed (RFC 9001 §5.6)", n)
	}
}

// oneRTTWatch counts the datagrams that carry a 0-RTT packet while the
// connection already holds its 1-RTT sealer. A datagram is written under
// the connection's mu, so the sealer read here is the one in force when it
// left.
type oneRTTWatch struct {
	net.PacketConn
	c    *Conn
	late atomic.Int32
}

func (w *oneRTTWatch) WriteTo(p []byte, addr net.Addr) (int, error) {
	if w.c != nil && w.c.spaces[spaceApplication].sealer != nil {
		for d := p; len(d) > 0 && d[0]&0x80 != 0; {
			h, rest, err := parseLongHeader(d)
			if err != nil {
				break
			}
			if h.Type == packetZeroRTT {
				w.late.Add(1)
				break
			}
			d = rest
		}
	}
	return w.PacketConn.WriteTo(p, addr)
}

// sealLocked never drops a packet it cannot seal while its space lives: a
// 0-RTT packet whose keys left between building and sealing gives its
// frames back to the front of the retransmission queue, which sends them
// again under the 1-RTT keys.
func TestSealWithoutZeroRTTKeysRequeuesThePayload(t *testing.T) {
	tap := newTap(&fuzzSink{addr: "nosealer:self"})
	dcid, scid := []byte("dcid0000"), []byte("scid0000")
	c := assembleConn(tap, fakeFuzzAddr("nosealer:peer"), dcid, scid, true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })

	c.mu.Lock()
	defer c.mu.Unlock()
	sp := &c.spaces[spaceApplication]
	sp.retrans = queueOf([][]byte{[]byte("already queued")}...)
	frames := []byte("stream frames under 0-RTT")
	p := &pendingPacket{
		sp: sp, space: spaceApplication, early: true,
		prefix: []byte{0xd0}, payload: frames, retransPart: frames, pn: 7,
	}
	c.earlySealer = nil
	out, err := c.sealLocked(nil, p, 0, 0)
	if err != nil || len(out) != 0 {
		t.Fatalf("sealLocked without a sealer = %d bytes, %v; want nothing written and no error", len(out), err)
	}
	if sp.retrans.len() != 2 || !bytes.Equal(sp.retrans.first().payload, frames) {
		t.Fatalf("retransmission queue = %v; want the unsealed frames first", sp.retrans.all())
	}
}

// RFC 9000 §2.2 and sealLocked's model: a datagram the socket refuses after
// its packet was sealed and recorded is a packet the network lost, and
// recovery sends its frames again. A lone 0-RTT writer, whose packet is
// written at once, used to take the write error as a refusal: it gave the
// stream and connection credit back and left writeOff where it was, while
// the frame sat in the sent record — credit spent twice, and a Write
// replayed put other bytes at the same offset. The write counts as sent now.
func TestAZeroRTTWriteTheSocketRefusedStillAdvancesTheStream(t *testing.T) {
	pc := &failingWritePC{fuzzSink{addr: "refused:self"}}
	dcid, scid := []byte("dcid0000"), []byte("scid0000")
	c := assembleConn(pc, fakeFuzzAddr("refused:peer"), dcid, scid, true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	c.initialDCID = dcid
	if err := c.installInitial(dcid); err != nil {
		t.Fatal(err)
	}
	c.remembered = TransportParameters{
		InitialMaxData:          1 << 20,
		InitialMaxStreamDataUni: 1 << 16,
		InitialMaxStreamsUni:    8,
		ActiveConnIDLimit:       4,
	}
	if err := c.installEarlySealer(tls.TLS_AES_128_GCM_SHA256, make([]byte, 32)); err != nil {
		t.Fatalf("early sealer: %v", err)
	}
	s, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	marker := bytes.Repeat([]byte{0x5A}, 200)
	n, err := s.Write(marker)

	c.mu.Lock()
	defer c.mu.Unlock()
	recorded := false
	for _, p := range c.spaces[spaceApplication].sent.packets {
		recorded = recorded || bytes.Contains(p.payload, marker[:64])
	}
	if !recorded {
		t.Fatalf("the 0-RTT frame is not in the sent record (Write = %d, %v): the test proves nothing", n, err)
	}
	if s.writeOff != uint64(len(marker)) || c.connSend.sent != uint64(len(marker)) {
		t.Fatalf("Write = %d, %v; writeOff %d, connection credit spent %d; want both %d, the frame recovery will resend",
			n, err, s.writeOff, c.connSend.sent, len(marker))
	}
	if err != nil || n != len(marker) {
		t.Errorf("Write = %d, %v; want %d, nil: the bytes are sent as far as the stream goes", n, err, len(marker))
	}
}

// pendingEarlyClient is a 0-RTT client with a second writer counted on its way
// to mu (Stream.write counts itself in before taking the lock), so that the
// 0-RTT packet its first writer built stays gathered. The caller owes
// writersIn one Add(-1).
func pendingEarlyClient(t *testing.T, conn func(*tapPC) net.PacketConn, name string) (*Conn, *tapPC) {
	t.Helper()
	tp := newTap(&fuzzSink{addr: fakeFuzzAddr(name + ":self")})
	dcid, scid := []byte("dcid0000"), []byte("scid0000")
	c := assembleConn(conn(tp), fakeFuzzAddr(name+":peer"), dcid, scid, true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	c.initialDCID = dcid
	if err := c.installInitial(dcid); err != nil {
		t.Fatal(err)
	}
	c.wantsEarly = true
	c.remembered = TransportParameters{
		InitialMaxData:          1 << 20,
		InitialMaxStreamDataUni: 1 << 16,
		InitialMaxStreamsUni:    8,
		ActiveConnIDLimit:       4,
	}
	if err := c.installEarlySealer(tls.TLS_AES_128_GCM_SHA256, make([]byte, 32)); err != nil {
		t.Fatalf("early sealer: %v", err)
	}
	s, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c.writersIn.Add(1)
	if _, err := s.Write(bytes.Repeat([]byte{0xA5}, 300)); err != nil {
		t.Fatalf("0-RTT write: %v", err)
	}
	c.mu.Lock()
	pending := c.dgramPend != nil && c.dgramPend.early
	c.mu.Unlock()
	if !pending {
		t.Fatal("precondition lost: the 0-RTT packet is not pending")
	}
	return c, tp
}

// requireOneDestination fails when a datagram written carries long-header
// packets under different destination connection IDs (RFC 9000 §12.2:
// "Senders MUST NOT coalesce QUIC packets with different connection IDs
// into a single UDP datagram.").
func requireOneDestination(t *testing.T, wire []tapWrite) {
	t.Helper()
	if len(wire) == 0 {
		t.Fatal("precondition lost: nothing left")
	}
	for _, w := range wire {
		var ids [][]byte
		var types []byte
		for d := w.data; len(d) > 0 && d[0]&0x80 != 0; {
			h, rest, err := parseLongHeader(d)
			if err != nil {
				break // the padding that closes the datagram
			}
			ids, types = append(ids, h.DCID), append(types, h.Type)
			d = rest
		}
		for i := 1; i < len(ids); i++ {
			if !bytes.Equal(ids[i], ids[0]) {
				t.Fatalf("one datagram carries packet types %v under destination identifiers %q and %q", types, ids[0], ids[i])
			}
		}
	}
}

// The server's first Initial pins its identifier as the destination of
// everything the client sends (pinPeerSCID). A 0-RTT packet still gathered
// then carries the identifier the client chose, so it leaves before the
// change: the Initial that answers the server would otherwise join it in one
// datagram under two destination identifiers.
func TestGatheredZeroRTTPacketLeavesBeforeThePeerIdentifierIsPinned(t *testing.T) {
	c, tp := pendingEarlyClient(t, func(tp *tapPC) net.PacketConn { return tp }, "pin")
	before := len(tp.recorded())

	// The read loop takes mu before the second writer: processDatagram's
	// sequence for the server's first Initial.
	c.mu.Lock()
	c.gatherLocked(true)
	c.mu.Unlock()
	if !c.pinPeerSCID([]byte("srvscid0")) {
		t.Fatal("precondition lost: the server's identifier was not pinned")
	}
	c.mu.Lock()
	err := c.writePacketLocked(&c.spaces[spaceInitial], spaceInitial, []byte{0x01}, nil, sendOpts{}, time.Now())
	c.gatherLocked(false)
	c.mu.Unlock()
	c.writersIn.Add(-1)
	if err != nil {
		t.Fatalf("Initial packet: %v", err)
	}
	requireOneDestination(t, tp.recorded()[before:])
}

// A Retry changes the destination identifier too, and a client "uses the
// Source Connection ID supplied by the server as the Destination Connection
// ID for subsequent packets, including any 0-RTT packets" (RFC 9000 §7.2). A
// 0-RTT packet gathered before the Retry is not written under the old
// identifier toward a server that kept no state: the Retry takes its frames
// back with the packets already recorded, and they leave again, in their own
// packets, under the new one (§17.2.5.3: the 0-RTT data "will most likely be
// retransmitted on receiving a Retry packet").
func TestGatheredZeroRTTPacketGoesAgainUnderTheRetryDestination(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sealed bool // a second 0-RTT packet seals the first into the datagram
	}{
		{"pending", false},
		{"sealed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, tp := pendingEarlyClient(t, func(tp *tapPC) net.PacketConn { return tp }, "retry"+tc.name)
			markers := [][]byte{bytes.Repeat([]byte{0xA5}, 64)} // what pendingEarlyClient wrote
			if tc.sealed {
				second, err := c.OpenUniStream(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := second.Write(bytes.Repeat([]byte{0xB6}, 300)); err != nil {
					t.Fatalf("0-RTT write: %v", err)
				}
				markers = append(markers, bytes.Repeat([]byte{0xB6}, 64))
				c.mu.Lock()
				sealed := len(c.dgram) > 0
				c.mu.Unlock()
				if !sealed {
					t.Fatal("precondition lost: no 0-RTT packet is sealed into the datagram")
				}
			}
			before := len(tp.recorded())

			retrySCID := []byte("retryid0")
			pkt := appendRetryPacket(nil, c.scid, retrySCID, c.initialDCID, []byte("token"))
			h, _, err := parseLongHeader(pkt)
			if err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			c.spaces[spaceInitial].retrans.pushLast(nil, []byte{0x01}) // the ClientHello's place: an Initial to send again
			c.gatherLocked(true)                                       // processDatagram's, around receive
			c.mu.Unlock()
			c.handleRetry(h)
			c.mu.Lock()
			c.gatherLocked(false)
			retried := c.retried
			c.mu.Unlock()
			c.writersIn.Add(-1)
			if !retried {
				t.Fatal("precondition lost: the Retry was not taken")
			}

			suite, err := suiteFor(tls.TLS_AES_128_GCM_SHA256)
			if err != nil {
				t.Fatal(err)
			}
			opener, err := newOpenerSuite(make([]byte, 32), suite) // the early secret pendingEarlyClient installs
			if err != nil {
				t.Fatal(err)
			}
			wire := tp.recorded()[before:]
			requireOneDestination(t, wire)
			var seen []byte
			for _, w := range wire {
				for d := w.data; len(d) > 0 && d[0]&0x80 != 0; {
					h, rest, err := parseLongHeader(d)
					if err != nil {
						break // the padding that closes the datagram
					}
					if !bytes.Equal(h.DCID, retrySCID) {
						t.Errorf("a packet of type %d written after the Retry is addressed to %q; want %q", h.Type, h.DCID, retrySCID)
					}
					if h.Type == packetZeroRTT {
						payload, _, err := opener.Open(bytes.Clone(h.Raw), h.PNOffset, 0)
						if err != nil {
							t.Fatalf("0-RTT packet written after the Retry: %v", err)
						}
						seen = append(seen, payload...)
					}
					d = rest
				}
			}
			for _, m := range markers {
				if !bytes.Contains(seen, m) {
					t.Errorf("no 0-RTT packet written after the Retry carries the stream bytes %#x again", m[:1])
				}
			}
		})
	}
}

// The order crypto/tls gives a client at the end of the handshake, under the
// gathering pump runs with: the Finished to write at the Handshake level,
// then the 1-RTT write secret. The Handshake packet seals the 0-RTT packet
// that was pending into the gathered datagram and takes its place, so the
// 0-RTT packet is no longer the pending one when the secret arrives; it
// still leaves before the 1-RTT sealer is installed (RFC 9001 §5.6: "Once a
// client has installed 1-RTT keys, it MUST NOT send any more 0-RTT
// packets.").
func TestSealedZeroRTTPacketLeavesBeforeTheOneRTTSealerIsInstalled(t *testing.T) {
	var watch *oneRTTWatch
	c, tp := pendingEarlyClient(t, func(tp *tapPC) net.PacketConn {
		watch = &oneRTTWatch{PacketConn: tp}
		return watch
	}, "sealed")
	watch.c = c
	c.mu.Lock()
	c.gatherLocked(true) // pump's
	c.mu.Unlock()

	events := []tls.QUICEvent{
		{Kind: tls.QUICSetWriteSecret, Level: tls.QUICEncryptionLevelHandshake, Suite: tls.TLS_AES_128_GCM_SHA256, Data: make([]byte, 32)},
		{Kind: tls.QUICWriteData, Level: tls.QUICEncryptionLevelHandshake, Data: bytes.Repeat([]byte{0x14}, 36)}, // the Finished
		{Kind: tls.QUICSetWriteSecret, Level: tls.QUICEncryptionLevelApplication, Suite: tls.TLS_AES_128_GCM_SHA256, Data: make([]byte, 32)},
	}
	for i, e := range events {
		if _, err := c.handleTLSEvent(e); err != nil {
			t.Fatalf("event %d: %v", i, err)
		}
	}
	c.mu.Lock()
	installed := c.spaces[spaceApplication].sealer != nil
	c.gatherLocked(false)
	c.mu.Unlock()
	c.writersIn.Add(-1)
	if !installed {
		t.Fatal("precondition lost: the 1-RTT sealer is not installed")
	}

	zeroRTT := 0
	for _, w := range tp.recorded() {
		for _, ty := range packetTypes(t, w.data) {
			if ty == packetZeroRTT {
				zeroRTT++
			}
		}
	}
	if zeroRTT == 0 {
		t.Fatal("precondition lost: no 0-RTT packet reached the wire")
	}
	if n := watch.late.Load(); n > 0 {
		t.Fatalf("%d datagram(s) carried a 0-RTT packet after the 1-RTT sealer was installed", n)
	}
}

// refusalWatch counts the datagrams that carry a 0-RTT packet and, among
// them, those written after the server's refusal of 0-RTT was taken
// (earlyRejected). A datagram is written under the connection's mu, so the
// flag read here is the one in force when it left.
type refusalWatch struct {
	net.PacketConn
	c    *Conn
	all  atomic.Int32
	late atomic.Int32
}

func (w *refusalWatch) WriteTo(p []byte, addr net.Addr) (int, error) {
	for d := p; len(d) > 0 && d[0]&0x80 != 0; {
		h, rest, err := parseLongHeader(d)
		if err != nil {
			break
		}
		if h.Type == packetZeroRTT {
			w.all.Add(1)
			if w.c != nil && w.c.earlyRejected {
				w.late.Add(1)
			}
			break
		}
		d = rest
	}
	return w.PacketConn.WriteTo(p, addr)
}

// refuse plays the server's refusal of 0-RTT as crypto/tls reports it, and
// the end of the gathering that pump runs under, with the second writer gone.
func refuse(t *testing.T, c *Conn) {
	t.Helper()
	if _, err := c.handleTLSEvent(tls.QUICEvent{Kind: tls.QUICRejectedEarlyData}); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	rejected := c.earlyRejected
	c.gatherLocked(false)
	c.mu.Unlock()
	c.writersIn.Add(-1)
	if !rejected {
		t.Fatal("precondition lost: the refusal was not taken")
	}
}

// Two 0-RTT packets are gathered: the second sealed the first into the
// datagram and is the pending one. The refusal then arrives (RFC 9001 §5.6:
// "A client SHOULD stop sending 0-RTT data if it receives an indication that
// 0-RTT data has been rejected."). What is sealed in the datagram already
// counts as sent and leaves before the refusal is taken, as the packet that
// has not been sealed yet does not leave at all: one 0-RTT
// packet is written, and none after the refusal.
func TestSealedZeroRTTPacketLeavesBeforeTheRefusalIsTaken(t *testing.T) {
	var watch *refusalWatch
	c, _ := pendingEarlyClient(t, func(tp *tapPC) net.PacketConn {
		watch = &refusalWatch{PacketConn: tp}
		return watch
	}, "refusal")
	watch.c = c
	second, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.Write(bytes.Repeat([]byte{0xA5}, 300)); err != nil {
		t.Fatalf("0-RTT write: %v", err)
	}
	c.mu.Lock()
	c.gatherLocked(true) // pump's
	sealed := len(c.dgram) > 0
	pending := c.dgramPend != nil && c.dgramPend.early
	c.mu.Unlock()
	if !sealed || !pending {
		t.Fatalf("precondition lost: sealed bytes in the datagram %v, pending 0-RTT %v", sealed, pending)
	}
	refuse(t, c)
	if n := watch.all.Load(); n != 1 {
		t.Fatalf("%d datagram(s) carried a 0-RTT packet; want the one holding the packet sealed before the refusal", n)
	}
	if n := watch.late.Load(); n > 0 {
		t.Fatalf("%d datagram(s) carried a 0-RTT packet after the refusal was taken", n)
	}
}

// With a single 0-RTT packet, pending when the refusal arrives, nothing is
// sealed: the refusal drops it and nothing leaves.
func TestPendingZeroRTTPacketIsDroppedWhenTheRefusalIsTaken(t *testing.T) {
	var watch *refusalWatch
	c, _ := pendingEarlyClient(t, func(tp *tapPC) net.PacketConn {
		watch = &refusalWatch{PacketConn: tp}
		return watch
	}, "refusalone")
	watch.c = c
	c.mu.Lock()
	c.gatherLocked(true) // pump's
	c.mu.Unlock()
	refuse(t, c)
	if n := watch.all.Load(); n > 0 {
		t.Fatalf("%d datagram(s) carried a 0-RTT packet after the refusal", n)
	}
}

// A client's ACK of the server's Initial is sealed without padding while it
// is gathered, and its datagram is padded when it closes (RFC 9000 §14.1: "A
// client MUST expand the payload of all UDP datagrams carrying Initial
// packets to at least the smallest allowed maximum datagram size of 1200
// bytes"). When the refusal of 0-RTT drops the packet that was to close it,
// nothing is left to carry the padding, and the datagram still leaves
// expanded.
func TestInitialDatagramStaysExpandedWhenTheRefusalDropsItsClosingPacket(t *testing.T) {
	c, tp := pendingEarlyClient(t, func(tp *tapPC) net.PacketConn { return tp }, "refusalpad")
	c.mu.Lock()
	c.gatherLocked(false) // what the helper's writer left pending leaves now
	c.mu.Unlock()
	before := len(tp.recorded())

	c.mu.Lock()
	c.gatherLocked(true) // pump's
	err := c.writePacketLocked(&c.spaces[spaceInitial], spaceInitial, []byte{0x02, 0, 0, 0, 0}, nil, sendOpts{ackOnly: true}, time.Now())
	c.mu.Unlock()
	if err != nil {
		t.Fatalf("Initial acknowledgement: %v", err)
	}
	second, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.Write(bytes.Repeat([]byte{0xA5}, 300)); err != nil {
		t.Fatalf("0-RTT write: %v", err)
	}
	c.mu.Lock()
	sealed := len(c.dgram) > 0 && c.dgramPad
	pending := c.dgramPend != nil && c.dgramPend.early
	c.mu.Unlock()
	if !sealed || !pending {
		t.Fatalf("precondition lost: Initial sealed in the datagram and owed padding %v, pending 0-RTT %v", sealed, pending)
	}
	refuse(t, c)

	initial := 0
	for _, w := range tp.recorded()[before:] {
		if w.data[0]&0x80 == 0 || (w.data[0]>>4)&3 != packetInitial {
			continue
		}
		initial++
		if len(w.data) < 1200 {
			t.Errorf("a datagram led by an Initial packet is %d bytes; want at least 1200", len(w.data))
		}
	}
	if initial == 0 {
		t.Fatal("precondition lost: no datagram led by an Initial packet was written")
	}
}

// A NEW_CONNECTION_ID whose Retire Prior To retires the identifier in use
// moves the client to another (adoptPeerCIDAtLocked), and the handshake need
// not be confirmed for it to arrive: the 1-RTT packets deferred for want of
// keys are read under the pump's gathering when they land. A Handshake packet
// gathered before the move leaves under the identifier it was built with,
// since RFC 9000 §12.2 says "Senders MUST NOT coalesce QUIC packets with
// different connection IDs into a single UDP datagram".
func TestGatheredPacketLeavesBeforeANewConnectionIDMovesTheDestination(t *testing.T) {
	tp := newTap(&fuzzSink{addr: fakeFuzzAddr("retire:self")})
	c := assembleConn(tp, fakeFuzzAddr("retire:peer"), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.spaces[spaceHandshake].sealer = c.spaces[spaceInitial].sealer // stand-in handshake keys
	c.gatherLocked(true)                                            // the pump's
	err := c.writePacketLocked(&c.spaces[spaceHandshake], spaceHandshake, []byte{framePing}, nil, sendOpts{}, time.Now())
	c.mu.Unlock()
	if err != nil {
		t.Fatalf("first Handshake packet: %v", err)
	}
	before := len(tp.recorded())

	// Sequence 1, Retire Prior To 1: sequence 0, the identifier in use, goes.
	if err := c.frames(spaceApplication, newConnectionIDFrame(1, 1, "peercid1", 7), time.Now()); err != nil {
		t.Fatalf("NEW_CONNECTION_ID: %v", err)
	}
	c.mu.Lock()
	moved := string(c.dcid) == "peercid1"
	err = c.writePacketLocked(&c.spaces[spaceHandshake], spaceHandshake, []byte{framePing}, nil, sendOpts{}, time.Now())
	c.gatherLocked(false)
	c.mu.Unlock()
	if !moved {
		t.Fatal("precondition lost: the destination did not move")
	}
	if err != nil {
		t.Fatalf("second Handshake packet: %v", err)
	}
	requireOneDestination(t, tp.recorded())
	if n := len(tp.recorded()); n < before+2 {
		t.Fatalf("%d datagram(s) written after the move; want the gathered one and the next", n-before)
	}
}
