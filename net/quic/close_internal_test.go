package quic

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// Every violation RFC 9000 names leaves with its own code, not
// INTERNAL_ERROR (0x1): a conforming peer and an interop tool read the code
// to learn who was wrong. Each row provokes one violation on a server
// connection, aborts on the error exactly as the read path does, and reads
// the code of the CONNECTION_CLOSE that actually went out — the frame, not
// the Go error, because the two disagreed: closeCodeFor asserted the
// outermost error's type, and a transportError wrapped with %w by the
// stream or parameter layer lost its code on the way to the wire.
func TestProtocolViolationsCarryTheirNormativeCodes(t *testing.T) {
	appendParam := func(dst []byte, id uint64, val []byte) []byte {
		dst = varint.Append(dst, id)
		dst = varint.Append(dst, uint64(len(val)))
		return append(dst, val...)
	}
	// What a well-behaved client announces to the server under test, which
	// each parameter row then spoils in one way.
	clientParams := func(spoil func(p *TransportParameters, raw []byte) []byte) []byte {
		p := DefaultConfig()
		p.initialSourceCID = []byte("cscid000")
		raw := appendParameters(nil, p.TransportParameters)
		return spoil(&p.TransportParameters, raw)
	}
	stream := func(offset uint64, data []byte, fin bool) []byte {
		typ := uint64(frameStream | streamOFF | streamLEN)
		if fin {
			typ |= streamFIN
		}
		b := varint.Append(nil, typ)
		b = varint.Append(b, 0)
		b = varint.Append(b, offset)
		b = varint.Append(b, uint64(len(data)))
		return append(b, data...)
	}
	resetStream := func(finalSize uint64) []byte {
		b := varint.Append(nil, FrameResetStream)
		b = varint.Append(b, 0)
		b = varint.Append(b, 0)
		return varint.Append(b, finalSize)
	}

	cases := []struct {
		name    string
		section string
		want    uint64
		// wrapped rows return the code below a %w, the shape a direct
		// assertion on the outermost error used to turn into INTERNAL_ERROR.
		wrapped bool
		provoke func(c *Conn) error
	}{
		{
			name: "a STREAM frame past the stream's window", section: "§4.1", want: transportFlowControl, wrapped: true,
			provoke: func(c *Conn) error {
				window := DefaultConfig().InitialMaxStreamDataBidiRemote
				err := c.frames(spaceApplication, stream(window, []byte("x"), false), time.Now())
				return err
			},
		},
		{
			name: "a RESET_STREAM that moves a known final size", section: "§4.5", want: transportFinalSize,
			provoke: func(c *Conn) error {
				if err := c.frames(spaceApplication, stream(0, []byte("hello"), true), time.Now()); err != nil {
					return fmt.Errorf("the FIN itself was refused: %w", err)
				}
				err := c.frames(spaceApplication, resetStream(7), time.Now())
				return err
			},
		},
		{
			name: "an initial_source_connection_id that is not the packets'", section: "§7.3", want: transportParameterError,
			provoke: func(c *Conn) error {
				return c.handlePeerParameters(clientParams(func(p *TransportParameters, _ []byte) []byte {
					p.initialSourceCID = []byte("spliced0")
					return appendParameters(nil, *p)
				}))
			},
		},
		{
			name: "a client that sends original_destination_connection_id", section: "§18.2", want: transportParameterError,
			provoke: func(c *Conn) error {
				return c.handlePeerParameters(clientParams(func(_ *TransportParameters, raw []byte) []byte {
					return appendParam(raw, paramOriginalDCID, []byte("odcid000"))
				}))
			},
		},
		{
			name: "a transport parameter announced twice", section: "§7.4", want: transportParameterError,
			provoke: func(c *Conn) error {
				return c.handlePeerParameters(clientParams(func(_ *TransportParameters, raw []byte) []byte {
					return appendParam(raw, paramInitialMaxData, varint.Append(nil, 1<<20))
				}))
			},
		},
		{
			name: "a max_udp_payload_size below 1200", section: "§18.2", want: transportParameterError,
			provoke: func(c *Conn) error {
				return c.handlePeerParameters(clientParams(func(p *TransportParameters, _ []byte) []byte {
					p.MaxUDPPayloadSize = 1199
					return appendParameters(nil, *p)
				}))
			},
		},
		{
			name: "a transport parameter longer than what remains", section: "§7.4", want: transportParameterError,
			provoke: func(c *Conn) error {
				return c.handlePeerParameters(clientParams(func(_ *TransportParameters, raw []byte) []byte {
					raw = varint.Append(raw, paramInitialMaxData)
					return varint.Append(raw, 40) // forty bytes announced, none follow
				}))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pcA, pcB := newLoopbackPair(t)
			dcid := []byte("dcid0000")
			c := newConn(pcA, pcB.LocalAddr(), dcid, []byte("scid0000"), false, DefaultConfig())
			defer c.Close()
			if err := c.installInitial(dcid); err != nil {
				t.Fatal(err)
			}
			c.OnStreamFrames(CreditOnDelivery, func([]Frame) error { return nil })

			err := tc.provoke(c)
			if err == nil {
				t.Fatalf("%s: the violation was accepted", tc.section)
			}
			if tc.wrapped {
				if _, direct := err.(*transportError); direct { //nolint:errorlint // the point: the code sits below a %w
					t.Fatalf("the error reaches abort unwrapped; this row no longer proves the chain is searched: %v", err)
				}
			}
			c.abort(err)

			got := initialCloseCode(t, pcB, dcid)
			if got != tc.want {
				t.Errorf("%s: the CONNECTION_CLOSE carries %#x, want %#x (error: %v)", tc.section, got, tc.want, err)
			}
			if !errors.Is(err, ErrQUIC) {
				t.Errorf("the error does not wrap ErrQUIC: %v", err)
			}
		})
	}
}

// initialCloseCode reads the next packet the server under test sent, opens
// it under the client's Initial keys — public by construction — and
// returns the code of the one CONNECTION_CLOSE it carries.
func initialCloseCode(t *testing.T, pc net.PacketConn, dcid []byte) uint64 {
	t.Helper()
	if err := pc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no CONNECTION_CLOSE went out: %v", err)
	}
	h, _, err := parseLongHeader(buf[:n])
	if err != nil || h.Type != packetInitial {
		t.Fatalf("the close is not an Initial (%v)", err)
	}
	secrets, err := initialSecrets(dcid)
	if err != nil {
		t.Fatal(err)
	}
	opener, err := newPacketOpener(secrets.Server)
	if err != nil {
		t.Fatal(err)
	}
	payload, _, err := opener.Open(h.Raw, h.PNOffset, 0)
	if err != nil {
		t.Fatalf("the close does not open under the client's Initial keys: %v", err)
	}
	frames, err := parseFrames(nil, payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 || frames[0].Type != frameConnectionClose {
		t.Fatalf("frames %+v, want one transport CONNECTION_CLOSE", frames)
	}
	return frames[0].value
}

// The closing period is three probe timeouts (RFC 9000 §10.2) on any real
// path, and ten seconds at most: the peer chooses most of a PTO — its
// max_ack_delay, legal up to 2^14 ms, and a smoothed RTT its delayed
// acknowledgements inflate — and a Listener's connection holds its MaxConns
// slots for the whole period, so an uncapped one let a peer keep a slot for
// a minute or more after each close.
func TestClosingPeriodIsThreePTOsWithACeiling(t *testing.T) {
	c := &Conn{}
	c.rtt.sample(80*time.Millisecond, 0)
	if got, want := c.closingPeriodLocked(), 3*c.rtt.pto(25*time.Millisecond); got != want {
		t.Errorf("an 80 ms path closes over %v, want three PTOs, %v", got, want)
	}

	// The legal extremes a peer can reach: max_ack_delay at 2^14 - 1 ms
	// and acknowledgements held back for seconds.
	c.hasPeerParams = true
	c.peerParams.sawMaxAckDelay = true
	c.peerParams.maxAckDelay = (1<<14 - 1) * time.Millisecond
	for range 8 {
		c.rtt.sample(20*time.Second, 0)
	}
	if uncapped := 3 * c.rtt.pto(c.peerMaxAckDelayLocked()); uncapped < time.Minute {
		t.Fatalf("the extremes give an uncapped period of %v; the case no longer tests the ceiling", uncapped)
	}
	if got := c.closingPeriodLocked(); got != 10*time.Second {
		t.Errorf("the extremes close over %v, want the %v ceiling", got, 10*time.Second)
	}
}

// A stream-frame callback that returns an error closes the connection the
// same way whether it was registered before the frames arrived — the read
// loop hands them and aborts on the error — or after, when OnStreamFrames
// replays what was held on the caller's goroutine: Err reports the error,
// and the peer reads INTERNAL_ERROR, or CRYPTO_ERROR for an error that
// wraps a TLS alert (0x0100 + 80 for internal_error). The replay recorded
// the error and then called Close, which sent NO_ERROR: the peer read a
// clean goodbye for a refusal of what it sent.
func TestACallbackErrorClosesAlikeLiveOrReplayed(t *testing.T) {
	refused := errors.New("the layer above refused the bytes")
	for _, r := range []struct {
		name string
		err  error
		code uint64
	}{
		{"an error of its own", refused, transportInternalError},
		{"a TLS alert", fmt.Errorf("the layer above failed: %w", tls.AlertError(80)), transportCryptoErrorBase + 80},
	} {
		for _, replayed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/replayed=%v", r.name, replayed), func(t *testing.T) {
				refuse := func([]Frame) error { return r.err }
				client, server := plainPair(t)
				if !replayed {
					server.OnStreamFrames(CreditOnDelivery, refuse)
				}
				s, err := client.OpenStreamsTo(0)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := s.WriteFinal([]byte("hello")); err != nil {
					t.Fatal(err)
				}
				if replayed {
					waitFor(t, "the server to hold the frames for a later callback", func() bool {
						server.deliverMu.Lock()
						defer server.deliverMu.Unlock()
						return len(server.pending) > 0
					})
					server.OnStreamFrames(CreditOnDelivery, refuse)
				}
				select {
				case <-client.Done():
				case <-time.After(10 * time.Second):
					t.Fatal("the client never saw the server's close")
				}
				ce, ok := errors.AsType[*ConnectionError](client.Err())
				if !ok || ce.Application || ce.Code != r.code {
					t.Fatalf("client Err = %v, want the peer's transport close with code %#x", client.Err(), r.code)
				}
				if err := server.Err(); !errors.Is(err, r.err) {
					t.Errorf("server Err = %v, want the callback's error, %v", err, r.err)
				}
			})
		}
	}
}
