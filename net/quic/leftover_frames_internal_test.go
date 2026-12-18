package quic

import (
	"testing"
	"time"
)

// A caller that reads first and registers OnStreamFrames after is handed what
// no Read took as a STREAM frame, which names its stream as the frames that
// arrive later do (Frame.Stream).
func TestWhatNoReadTookIsHandedWithItsStream(t *testing.T) {
	c, _ := appConn(t)
	if err := c.frames(spaceApplication, streamFrame(nil, 0, 0, "hello", false), time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(make([]byte, 2)); err != nil || n != 2 {
		t.Fatalf("setup: Read = %d, %v; want the first two bytes", n, err)
	}
	var got []Frame
	c.OnStreamFrames(CreditOnDelivery, func(fs []Frame) error {
		got = append(got, fs...)
		return nil
	})
	if len(got) != 1 || !got[0].IsStream() || string(got[0].Data) != "llo" {
		t.Fatalf("setup: handed %+v, want one STREAM frame with what no Read took", got)
	}
	if got[0].Stream() != s {
		t.Errorf("the frame names the stream %p, want %p, the one it was read from", got[0].Stream(), s)
	}
}
