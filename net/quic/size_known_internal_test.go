package quic

import (
	"io"
	"testing"
)

// Once a stream's final size is known — its FIN has arrived — the peer has
// nothing left to send on it, and the receiver grants it no further
// MAX_STREAM_DATA (RFC 9000 §3.3: the frame leaves in "Recv" only; §13.3).
// Reading a finished body past the half-window used to queue one anyway:
// a redundant frame the peer ignored. The body is read only once the FIN is
// in, since a half-window crossed while the stream is still receiving earns
// a grant the rules allow — the control, on a stream without its FIN.
//
// The connection has no 1-RTT keys, so what Read queues for the peer stays
// in its grants, where the test reads it once Read has returned: the grant
// is queued synchronously by Read, and nothing has to cross a socket.
func TestNoMaxStreamDataOnceTheSizeIsKnown(t *testing.T) {
	const window = 1 << 18 // DefaultConfig's InitialMaxStreamDataBidiRemote
	const body = 192 << 10 // over half the stream window, under the window
	for _, tc := range []struct {
		name      string
		id        StreamID
		fin       bool
		wantGrant bool
	}{
		{"the FIN in, no grant", 0, true, false},
		{"control: still receiving, a grant", 4, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := boundsConn(t, false)
			in(t, c, streamFrame(nil, tc.id, 0, string(make([]byte, body)), tc.fin))
			s := c.streamIfOpen(tc.id)
			if s == nil {
				t.Fatal("the STREAM frame opened no stream")
			}
			s.mu.Lock()
			limit, fin := s.recvQ.window, s.fin
			s.mu.Unlock()
			if limit != window || fin != tc.fin {
				t.Fatalf("setup: the stream window is %d with the FIN %v, the test assumes %d and %v", limit, fin, window, tc.fin)
			}
			if _, err := io.ReadFull(s, make([]byte, body)); err != nil {
				t.Fatalf("reading the %d bytes received: %v", body, err)
			}
			c.mu.Lock()
			granted := queuesFrame(t, c.grants, frameMaxStreamData)
			c.mu.Unlock()
			if granted != tc.wantGrant {
				t.Errorf("MAX_STREAM_DATA queued %v after reading %d of a %d-byte window with the FIN %v, want %v",
					granted, body, window, tc.fin, tc.wantGrant)
			}
		})
	}
}

// queuesFrame reports whether the frames encoded in q hold one of type typ.
func queuesFrame(t *testing.T, q []byte, typ byte) bool {
	t.Helper()
	for len(q) > 0 {
		f, rest, err := parseFrame(q)
		if err != nil {
			t.Fatalf("the queue does not parse: %v", err)
		}
		if f.Type == typ {
			return true
		}
		q = rest
	}
	return false
}
