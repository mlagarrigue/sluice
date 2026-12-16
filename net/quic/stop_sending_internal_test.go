package quic

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

// A packet that carries only a STOP_SENDING reaches the batch callback: the
// frame used to be answered by the transport and dropped, so an application
// whose stream the peer refused to read — HTTP/3's control stream, a
// connection error under RFC 9114 §6.2.1 — learned of it only at the next
// datagram that carried stream data. A retransmission of the same frame is
// not handed up a second time.
func TestStopSendingAloneReachesTheCallback(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()

	// Application keys, so the RESET_STREAM that answers the STOP_SENDING
	// (RFC 9000 §3.5) has somewhere to go.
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
	c.peerMaxStreamsBidi = 1 // the grant the handshake would have brought
	c.mu.Unlock()

	var got [][]Frame
	c.OnStreamFrames(CreditOnDelivery, func(frames []Frame) error {
		got = append(got, cloneFrames(frames))
		return nil
	})
	s, err := c.OpenStreamsTo(0) // this client's first bidirectional stream
	if err != nil {
		t.Fatal(err)
	}

	payload := appendFrame(nil, FrameStopSending, 0, 0x10c)
	if err := c.frames(spaceApplication, payload, time.Now()); err != nil {
		t.Fatalf("STOP_SENDING on a local stream: %v", err)
	}
	if len(got) != 1 || len(got[0]) != 1 {
		t.Fatalf("the callback saw %v, want one batch of one frame", got)
	}
	if f := got[0][0]; f.Type != FrameStopSending || f.StreamID != 0 {
		t.Fatalf("the callback saw type %#x on stream %d, want STOP_SENDING (%#x) on stream 0",
			f.Type, f.StreamID, FrameStopSending)
	}
	if code, reset := s.WasReset(); !reset || code != 0x10c {
		t.Fatalf("WasReset = (%#x, %v), want (0x10c, true)", code, reset)
	}

	if err := c.frames(spaceApplication, payload, time.Now()); err != nil {
		t.Fatalf("the retransmitted STOP_SENDING: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("the retransmitted STOP_SENDING reached the callback again: %v", got)
	}
}

// A peer that answers a request whole — its bytes, its FIN — and refuses
// the rest of ours with STOP_SENDING, all in one packet, is read to the end:
// nginx's HTTP/0.9 server does exactly this. The STOP_SENDING ended the last
// open direction of a stream this end opened, which retired it before the
// packet's stream data was dispatched, and the 1024 bytes were dropped; the
// reader waited for them until the idle timeout, its own deadline unheard,
// since the deadline timer walks the open streams.
func TestStopSendingBehindTheAnswerKeepsTheAnswer(t *testing.T) {
	// No read loop: frames is fed here alone, as the read loop would.
	client := newConn(&recordingPC{addr: "stop:self"}, fakeFuzzAddr("stop:peer"),
		[]byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	t.Cleanup(func() { _ = client.Close() })
	installAppSealer(t, client)
	client.mu.Lock()
	client.hasPeerParams, client.peerParams = true, DefaultConfig().TransportParameters
	client.peerMaxStreamsBidi = 1
	client.connSend.grant(1 << 20)
	client.handshakeConfirmed = true
	client.mu.Unlock()
	cs, err := client.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.WriteFinal([]byte("GET /x\r\n")); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, 1024)
	for i := range answer {
		answer[i] = byte(i)
	}
	payload := appendStreamFrame(nil, frameStream|streamOFF|streamLEN, cs.id, 0, uint64(len(answer)))
	payload = append(payload, answer...)
	payload = appendStreamFrame(payload, frameStream|streamOFF|streamLEN|streamFIN, cs.id, uint64(len(answer)), 0)
	payload = appendStreamFrame(payload, FrameStopSending, cs.id, 0)
	if err := client.frames(spaceApplication, payload, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := cs.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(cs)
	if err != nil || !bytes.Equal(got, answer) {
		t.Fatalf("read %d bytes, %v; want the %d-byte answer and its end", len(got), err, len(answer))
	}
}

// A peer may abandon both directions of a stream, each with a code of its
// own (RFC 9000 §3): WasReset gives the receiving side's, and the one of the
// STOP_SENDING stays readable where its godoc says, in the frame the
// callback is handed and in the text of the error a write returns.
func TestAStreamResetBothWaysKeepsBothCodesReadable(t *testing.T) {
	for _, order := range []struct {
		name  string
		first byte
		then  byte
	}{{"STOP_SENDING first", FrameStopSending, FrameResetStream}, {"RESET_STREAM first", FrameResetStream, FrameStopSending}} {
		t.Run(order.name, func(t *testing.T) {
			c := newConn(&recordingPC{addr: "both:self"}, fakeFuzzAddr("both:peer"),
				[]byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
			defer c.Close()
			installAppSealer(t, c)
			c.mu.Lock()
			c.peerMaxStreamsBidi = 1
			c.mu.Unlock()
			s, err := c.OpenStreamsTo(0)
			if err != nil {
				t.Fatal(err)
			}
			codes := map[byte]uint64{}
			c.OnStreamFrames(CreditOnDelivery, func(frames []Frame) error {
				for _, f := range frames {
					codes[f.Type] = f.Code()
				}
				return nil
			})
			frame := map[byte][]byte{
				FrameResetStream: appendFrame(nil, FrameResetStream, 0, 0x11, 0),
				FrameStopSending: appendFrame(nil, FrameStopSending, 0, 0x22),
			}
			for _, typ := range []byte{order.first, order.then} {
				if err := c.frames(spaceApplication, frame[typ], time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			if code, reset := s.WasReset(); !reset || code != 0x11 {
				t.Errorf("WasReset = (%#x, %v), want the receiving side's (0x11, true)", code, reset)
			}
			if codes[FrameStopSending] != 0x22 || codes[FrameResetStream] != 0x11 {
				t.Errorf("the callback read codes %#x, want 0x22 in the STOP_SENDING and 0x11 in the RESET_STREAM", codes)
			}
			if _, err := s.Write([]byte("x")); err == nil || !strings.Contains(err.Error(), "0x22") {
				t.Errorf("Write = %v, want an error naming the STOP_SENDING's code 0x22", err)
			}
		})
	}
}
