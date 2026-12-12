package quic

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// The packet-path harness an allocation inventory of net/quic is taken on:
// one benchmark per direction, each counting ns and allocations per packet
// with the socket stubbed out (fuzzSink), so the inventory's candidates —
// payload copies on send, parseFrames and Open copies on receive, the lock
// takes of settleBatchConsumption — can be A/B-measured where they run.

// newBenchConn is a server-role connection with application keys installed
// and every limit opened wide, so what the loop measures is the packet path
// and not a quota refusing to play.
func newBenchConn(tb testing.TB) (*Conn, *packetSealer) {
	tb.Helper()
	peer := fakeFuzzAddr("bench:peer")
	params := DefaultConfig()
	params.InitialMaxData = 1 << 50
	params.InitialMaxStreamDataBidiRemote = 1 << 50
	params.InitialMaxStreamDataBidiLocal = 1 << 50
	params.InitialMaxStreamsBidi = 1 << 20
	c := newConn(&fuzzSink{addr: "bench:self"}, peer, []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte{9, 10, 11, 12, 13, 14, 15, 16}, false, params)
	secrets, err := initialSecrets([]byte("bench secrets"))
	if err != nil {
		tb.Fatal(err)
	}
	opener, err := newPacketOpener(secrets.Client)
	if err != nil {
		tb.Fatal(err)
	}
	sealer, err := newPacketSealer(secrets.Server)
	if err != nil {
		tb.Fatal(err)
	}
	peerSealer, err := newPacketSealer(secrets.Client)
	if err != nil {
		tb.Fatal(err)
	}
	c.mu.Lock()
	c.spaces[spaceApplication].opener = opener
	c.spaces[spaceApplication].sealer = sealer
	c.hasPeerParams = true
	c.peerParams = params.TransportParameters
	c.handshakeConfirmed = true
	c.reno().cwnd = 1 << 30
	c.connSend.max = 1 << 50
	c.mu.Unlock()
	return c, peerSealer
}

// BenchmarkStreamWritePacket measures one Stream.Write of a 512-byte chunk:
// frame build, seal, the stubbed socket write, and the recovery bookkeeping
// — the send-side packet path of the allocation inventory (frame build copy,
// Seal(nil,…) copy, the retransmission copy).
func BenchmarkStreamWritePacket(b *testing.B) {
	c, _ := newBenchConn(b)
	defer c.Close()

	c.mu.Lock()
	s := newStream(c, 1) // the peer's bidi stream: this end may send on it
	s.sendQ.max = 1 << 50
	c.streams[1] = s
	c.mu.Unlock()

	payload := make([]byte, 512)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := s.Write(payload); err != nil {
			b.Fatal(err)
		}
		// Keep the loop's state flat: the recovery log and the in-flight
		// count grow per packet, and eight million sealed packets would
		// trip the AEAD limit mid-benchmark.
		c.mu.Lock()
		c.spaces[spaceApplication].sent = sentTracker{}
		c.spaces[spaceApplication].sealer.sealed = 0
		c.reno().inFlight = 0
		c.mu.Unlock()
	}
}

// benchSealStreamPacket seals one short-header packet carrying four STREAM
// frames for four streams at the given offset — the multiplexed shape one
// datagram of a busy connection carries.
func benchSealStreamPacket(sealer *packetSealer, dcid []byte, pn uint64, offset uint64, chunk []byte) []byte {
	var payload []byte
	for i := range uint64(4) {
		id := 4 * i // client-initiated bidi: 0, 4, 8, 12 — the peer’s streams, from a server’s seat
		payload = varint.Append(payload, frameStream|streamOFF|streamLEN)
		payload = varint.Append(payload, id)
		payload = varint.Append(payload, offset)
		payload = varint.Append(payload, uint64(len(chunk)))
		payload = append(payload, chunk...)
	}
	const pnLen = 4
	header := []byte{0x40 | byte(pnLen-1)}
	header = append(header, dcid...)
	pnOffset := len(header)
	for i := pnLen - 1; i >= 0; i-- {
		header = append(header, byte(pn>>(8*uint(i))))
	}
	pkt, err := sealer.Seal(nil, header, payload, pn, pnOffset, pnLen)
	if err != nil {
		panic(err)
	}
	return pkt
}

// BenchmarkConnReceivePacket measures one datagram through the batch-mode
// receive path: header parse, Open, parseFrames, delivery to the batch
// callback and settleBatchConsumption — the receive side of the allocation
// inventory, and nothing else. The peer's seal is not this connection's
// work: packets are sealed ahead in blocks with the timer stopped (a packet
// must be fresh — packet numbers do not repeat — so they cannot be sealed
// once for the whole run), and only receive is timed. Its allocations are
// therefore receive's own; BenchmarkConnReceivePacketWithSeal keeps the
// combined figure the earlier inventory was taken against.
func BenchmarkConnReceivePacket(b *testing.B) { benchConnReceive(b, false) }

// BenchmarkConnReceivePacketWithSeal is BenchmarkConnReceivePacket with the
// peer's seal inside the timed loop, as the benchmark measured before the
// seal was moved out: the difference between the two is the seal.
func BenchmarkConnReceivePacketWithSeal(b *testing.B) { benchConnReceive(b, true) }

func benchConnReceive(b *testing.B, timeSeal bool) {
	b.Helper()
	c, peerSealer := newBenchConn(b)
	defer c.Close()
	delivered := 0
	c.OnStreamFrames(CreditOnDelivery, func(frames []Frame) error {
		for i := range frames {
			if frames[i].IsStream() {
				delivered++
			}
		}
		return nil
	})

	from := fakeFuzzAddr("bench:peer")
	dcid := []byte{9, 10, 11, 12, 13, 14, 15, 16}
	chunk := make([]byte, 256)
	var pn, offset uint64
	seal := func() []byte {
		pkt := benchSealStreamPacket(peerSealer, dcid, pn, offset, chunk)
		pn++
		offset += uint64(len(chunk))
		return pkt
	}
	const block = 4096
	ready := make([][]byte, block)
	next := block // index of the next sealed packet; block means "seal more"
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		var pkt []byte
		if timeSeal {
			pkt = seal()
		} else {
			if next == block {
				b.StopTimer()
				for j := range ready {
					ready[j] = seal()
				}
				next = 0
				b.StartTimer()
			}
			pkt = ready[next]
			next++
		}
		if err := c.receive(pkt, from); err != nil {
			b.Fatal(err)
		}
		if i&0x3fff == 0x3fff {
			// Keep the seal counter clear of the AEAD limit on long runs.
			c.mu.Lock()
			if sp := c.spaces[spaceApplication].sealer; sp != nil {
				sp.sealed = 0
			}
			c.mu.Unlock()
		}
	}
	b.StopTimer()
	if delivered == 0 {
		b.Fatal("no stream frames reached the batch callback")
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(delivered), "ns/frame")
}

var _ net.Addr = fakeFuzzAddr("")

// BenchmarkCreditGrantHerd measures what one stream's MAX_STREAM_DATA costs
// as a function of how many OTHER writers are parked on the connection's
// one sync.Cond: every grant broadcasts, every parked writer wakes, re-takes
// mu, finds nothing for it and sleeps again. A fix for that thundering herd
// stands or falls on how this number scales with the herd.
func BenchmarkCreditGrantHerd(b *testing.B) {
	for _, parked := range []int{0, 64, 512} {
		b.Run(fmt.Sprintf("parked=%d", parked), func(b *testing.B) {
			c, _ := newBenchConn(b)
			defer c.Close()

			// The herd: writers parked on streams whose quota is spent and
			// never granted. They wake per broadcast and re-sleep.
			var wg sync.WaitGroup
			for i := range parked {
				id := StreamID(4*(i+1) + 1)
				c.mu.Lock()
				s := newStream(c, id)
				c.streams[id] = s
				c.mu.Unlock()
				wg.Go(func() {
					_, _ = s.Write([]byte("x")) // parks: no credit ever comes
				})
			}
			// The working stream: granted exactly one chunk per iteration.
			c.mu.Lock()
			w := newStream(c, 1)
			c.streams[1] = w
			c.mu.Unlock()

			payload := make([]byte, 64)
			var granted uint64
			b.ReportAllocs()
			for b.Loop() {
				granted += uint64(len(payload))
				c.mu.Lock()
				w.sendQ.grant(granted)
				c.cond.Broadcast()
				c.spaces[spaceApplication].sent = sentTracker{}
				c.spaces[spaceApplication].sealer.sealed = 0
				c.reno().inFlight = 0
				c.mu.Unlock()
				if _, err := w.Write(payload); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			_ = c.Close() // unparks the herd
			wg.Wait()
		})
	}
}

// BenchmarkFlushAckOnly measures what answering one received packet costs when
// the answer is an ACK alone: a packet that asks for an acknowledgement is
// recorded, and flushAcksLocked sends the ACK. The peer is made to acknowledge
// what this end records every few thousand packets, so the sent record stays
// bounded and the loop never measures a closing connection.
func BenchmarkFlushAckOnly(b *testing.B) {
	c, _ := newBenchConn(b)
	defer c.Close()
	now := time.Now()
	var next uint64
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		c.mu.Lock()
		sp := &c.spaces[spaceApplication]
		for range 2 {
			sp.ack.record(next, now)
			sp.ack.onAckEliciting(spaceApplication, now, false)
			next++
		}
		c.flushAcksLocked(now)
		if i&0x3fff == 0x3fff {
			// What a peer's acknowledgement does: empty the record, and keep
			// the seal counter clear of the AEAD limit on long runs.
			sp.sent.takeAll()
			sp.sent.largestAcked, sp.sent.hasLargestAcked = sp.nextPN-1, true
			sp.sealer.sealed = 0
		}
		c.mu.Unlock()
	}
}
