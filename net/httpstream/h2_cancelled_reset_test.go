package httpstream

import "testing"

// The streams a frame batch reset are the batch's: consume starts each batch
// with an empty list. Kept from one batch to the next, the list would grow by
// one identifier per RST_STREAM for the connection's whole life, and every
// later batch handed to a handler would walk all of them.
func TestH2CancelledStreamsAreForgottenAtEachBatch(t *testing.T) {
	s := newBenchH2Server(Config{})
	for i := range 8 {
		id := uint32(2*i + 1)
		head := h2HeadersFrame(id, "/")
		open := h2Frame{Type: head[3], Flags: head[4], StreamID: id, Payload: head[9:]}
		if ready, _, err := s.consume([]h2Frame{open}); err != nil || len(ready) != 1 {
			t.Fatalf("stream %d: %d ready, %v", id, len(ready), err)
		}
		rst := h2Frame{Type: frameRSTStream, StreamID: id, Payload: []byte{0, 0, 0, errCancel}}
		if _, _, err := s.consume([]h2Frame{rst}); err != nil {
			t.Fatalf("stream %d: reset: %v", id, err)
		}
		if len(s.cancelled) != 1 || s.cancelled[0] != id {
			t.Fatalf("after the reset of stream %d, the batch's cancelled list is %v, want [%d]", id, s.cancelled, id)
		}
	}
}

// The rapid-reset allowance — four batches of frames, plus two per request
// served — is counted without overflow at the ceiling of MaxFramesPerBatch
// and a connection that has served 2^30-1 requests: on a 32-bit word that sum
// passes the int, and the first reset used to end the connection.
func TestH2ResetAllowanceDoesNotOverflow(t *testing.T) {
	s := newBenchH2Server(Config{Advanced: AdvancedConfig{MaxFramesPerBatch: maxFramesPerBatch}})
	s.served = 1<<30 - 1
	if err := s.countReset(); err != nil {
		t.Errorf("the first reset after %d requests, MaxFramesPerBatch %d: %v", s.served, maxFramesPerBatch, err)
	}
}
