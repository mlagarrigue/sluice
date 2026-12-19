package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"testing"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// otherStreamPayload is one in-flight packet's payload: a STREAM frame of
// stream id carrying n bytes.
func otherStreamPayload(id uint64, n int) []byte {
	p := varint.Append(nil, frameStream|streamOFF|streamLEN)
	p = varint.Append(p, id)
	p = varint.Append(p, 0)
	p = varint.Append(p, uint64(n))
	return append(p, make([]byte, n)...)
}

// dataRecvdUnderAFlight returns a connection with stream 0 in "Data Recvd" —
// its FIN sent, every byte acknowledged, so nothing tracked carries it — and
// flight packets of another stream in flight.
func dataRecvdUnderAFlight(flight int) (*Conn, *Stream) {
	c := assembleConn(&fuzzSink{addr: "drecvd:self"}, fakeFuzzAddr("drecvd:peer"), []byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
	s := newStream(c, 0)
	s.sendClosed = true
	c.streams[0] = s
	sp := &c.spaces[spaceApplication]
	for i := range flight {
		payload := otherStreamPayload(4, 1200)
		sp.sent.record(sentPacket{pn: uint64(i), size: len(payload) + 32, payload: payload, ackEliciting: true})
	}
	return c, s
}

// RFC 9000 §3.1: "Data Recvd" is terminal. A peer may keep a stream open on
// its side and send STOP_SENDING for this end's finished direction again and
// again (§3.5 has it answered with nothing); each one is answered without a
// change of state, at a cost that does not grow with what else is in
// flight: the verdict, found once, is kept.
func TestARepeatedStopSendingOnDataRecvdChangesNothing(t *testing.T) {
	c, s := dataRecvdUnderAFlight(4096)
	t.Cleanup(func() { _ = c.Close() })
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range 3 {
		if s.onStopSendingLocked(0x10c) {
			t.Fatalf("STOP_SENDING %d on a Data Recvd stream stopped it", i+1)
		}
		if s.writeReset {
			t.Fatalf("STOP_SENDING %d reset a direction in Data Recvd", i+1)
		}
	}
	if !s.dataRecvd {
		t.Fatal("the Data Recvd verdict was not kept: the next STOP_SENDING walks the whole flight again")
	}
}

// BenchmarkStopSendingOnDataRecvd measures one STOP_SENDING on a Data Recvd
// stream under a flight of 64 and of 4,096 packets of another stream: with
// the verdict kept, the figure does not move with the flight.
func BenchmarkStopSendingOnDataRecvd(b *testing.B) {
	for _, flight := range []int{64, 4096} {
		b.Run(fmt.Sprintf("flight=%d", flight), func(b *testing.B) {
			c, s := dataRecvdUnderAFlight(flight)
			b.Cleanup(func() { _ = c.Close() })
			c.mu.Lock()
			defer c.mu.Unlock()
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if s.onStopSendingLocked(0) {
					b.Fatal("the stream was not read as Data Recvd")
				}
			}
		})
	}
}

// A 0-RTT packet built while another writer is counted in (writersIn above
// one) waits unsealed in the gathered datagram, out of the sent record,
// once its writer has released mu. A stream whose last STREAM frame, FIN
// included, waits there has no byte acknowledged: it is not in "Data Recvd"
// (RFC 9000 §3.1), and Reset abandons its sending direction, as it does once
// the same packet is sealed into the record.
func TestAFinStillGatheredIsNotDataRecvd(t *testing.T) {
	for _, gathered := range []bool{false, true} {
		t.Run(fmt.Sprintf("gathered=%v", gathered), func(t *testing.T) {
			tap := newTap(&fuzzSink{addr: "drpend:self"})
			dcid, scid := []byte("dcid0000"), []byte("scid0000")
			c := assembleConn(tap, fakeFuzzAddr("drpend:peer"), dcid, scid, true, DefaultConfig())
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
			if gathered {
				c.writersIn.Add(1) // a second writer counted on its way to mu
				defer c.writersIn.Add(-1)
			}
			if _, err := s.WriteFinal(bytes.Repeat([]byte{0xA5}, 300)); err != nil {
				t.Fatalf("0-RTT write: %v", err)
			}
			c.mu.Lock()
			pending := c.dgramPend != nil && c.dgramPend.early && carriesStream(c.dgramPend.payload, s.id)
			c.mu.Unlock()
			if pending != gathered {
				t.Fatalf("precondition lost: the stream's packet gathered = %v", pending)
			}
			if err := s.Reset(0x10); err != nil {
				t.Fatalf("Reset: %v", err)
			}
			c.mu.Lock()
			reset, recvd := s.writeReset, s.dataRecvd
			c.mu.Unlock()
			if !reset || recvd {
				t.Errorf("after Reset, writeReset=%v dataRecvd=%v; want the direction abandoned and not Data Recvd: no byte of it was acknowledged", reset, recvd)
			}
		})
	}
}
