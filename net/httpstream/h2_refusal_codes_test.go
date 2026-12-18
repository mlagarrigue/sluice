package httpstream

import (
	"encoding/binary"
	"testing"
)

// What each of these frames is refused with is the code RFC 9113 names for
// it, on the connection or on the stream.
func TestH2RefusalsCarryTheCodeTheirSectionNames(t *testing.T) {
	setting := func(id uint16, v uint32) h2Frame {
		p := binary.BigEndian.AppendUint16(nil, id)
		return h2Frame{Type: frameSettings, Payload: binary.BigEndian.AppendUint32(p, v)}
	}
	for _, tc := range []struct {
		name  string
		frame h2Frame
		code  uint32 // of the GOAWAY, zero for an accepted frame
	}{
		{"§6.5.2, an initial window of 2^31-1", setting(settingInitialWindowSize, 1<<31-1), 0},
		{"§6.5.2, an initial window of 2^31", setting(settingInitialWindowSize, 1<<31), errFlowControlError},
		{"§6.5.2, a frame size of 2^14", setting(settingMaxFrameSize, 1<<14), 0},
		{"§6.5.2, a frame size under 2^14", setting(settingMaxFrameSize, 1<<14-1), errProtocolError},
		{"§6.5.2, a frame size of 2^24-1", setting(settingMaxFrameSize, 1<<24-1), 0},
		{"§6.5.2, a frame size of 2^24", setting(settingMaxFrameSize, 1<<24), errProtocolError},
		{
			"§4.3, a field block that does not decode",
			// An indexed field past both tables.
			h2Frame{Type: frameHeaders, Flags: flagEndHeaders | flagEndStream, StreamID: 1, Payload: []byte{0xfe}},
			errCompressionError,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := serveTest(t, Config{Logger: discardLogger()}, echoTarget)
			c := dialH2(t, addr)
			c.frame(tc.frame)
			c.frame(h2Frame{Type: framePing, Payload: make([]byte, 8)})
			c.flush()
			c.pump(func() bool { return c.sawGoAway || c.pings > 0 })
			switch {
			case tc.code == 0 && c.sawGoAway:
				t.Errorf("refused with code %#x, want it accepted", goAwayCode(c.goAway))
			case tc.code != 0 && !c.sawGoAway:
				t.Error("accepted, want a connection error")
			case tc.code != 0 && goAwayCode(c.goAway) != tc.code:
				t.Errorf("GOAWAY code %#x, want %#x", goAwayCode(c.goAway), tc.code)
			}
		})
	}
}

// RFC 9113 §6.9.1: a WINDOW_UPDATE that takes a stream's window past 2^31-1
// is a stream error of type FLOW_CONTROL_ERROR; the connection carries on.
func TestH2AStreamWindowPastItsMaximumResetsTheStream(t *testing.T) {
	addr, _ := serveTest(t, Config{}, echoTarget)
	c := dialH2(t, addr)
	c.frame(h2Frame{Type: frameHeaders, Flags: flagEndHeaders, StreamID: 1, Payload: headBlock("POST", "/a")})
	c.frame(h2Frame{Type: frameWindowUpdate, StreamID: 1, Payload: []byte{0x7f, 0xff, 0xff, 0xff}})
	c.frame(h2Frame{Type: framePing, Payload: make([]byte, 8)})
	c.flush()
	c.pump(func() bool { return c.sawGoAway || c.pings > 0 })
	if c.sawGoAway || c.resetCount[1] != 1 || c.resets[1] != errFlowControlError {
		t.Errorf("GOAWAY %v, %d RST_STREAM with code %#x; want one, FLOW_CONTROL_ERROR", c.sawGoAway, c.resetCount[1], c.resets[1])
	}
}

// RFC 9113 §6.7: a PING is acknowledged with the opaque data it carried.
func TestH2APingIsAcknowledgedWithItsOwnData(t *testing.T) {
	s := newBenchH2Server(Config{})
	ping := h2Frame{Type: framePing, Payload: []byte("opaque!!")}
	if _, _, err := s.consume([]h2Frame{ping}); err != nil {
		t.Fatal(err)
	}
	want, err := appendH2Frame(nil, h2Frame{Type: framePing, Flags: flagAck, Payload: ping.Payload})
	if err != nil {
		t.Fatal(err)
	}
	if got := s.w.ctrl; string(got) != string(want) {
		t.Errorf("answered %x, want %x", got, want)
	}
}
