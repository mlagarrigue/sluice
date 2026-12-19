package httpstream

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/net/quic"
)

// The connection's end against the delivery of a packet's last requests,
// interleaved the way the read goroutine and the serving goroutine can once
// the peer's CONNECTION_CLOSE has closed Done in the same packet as a
// complete request: onFrames holds amu (as the OnStreamFrames callback
// does), end cancels the batches in flight (leaveAll) without it, and the
// batch is registered afterwards. A sentinel batch registered beforehand
// tells when leaveAll has run. Registered after it, the batch kept a context
// with the forced stop for its only parent: the handler waiting on ctx was
// never cancelled although the client had closed, and end — ServeH3Conn's
// return — waited for it until the server's forced stop. The witness runs
// the other order. Now a batch registered once leaveAll has run is born
// cancelled.
func TestH3BatchHandedOverAfterTheEndIsCancelled(t *testing.T) {
	for _, order := range []string{"witness: onFrames then end", "end's leaveAll during onFrames"} {
		t.Run(order, func(t *testing.T) {
			server, _ := connPair(t, quic.DefaultConfig())
			control, err := server.OpenStreamsTo(3)
			if err != nil {
				t.Fatal(err)
			}
			cfg := Config{BodyDelivery: BodyWhole}.mustResolve()
			forced, cancelForced := context.WithCancel(context.Background())
			defer cancelForced()
			started := make(chan struct{})
			cancelled := make(chan bool, 1)
			s := &h3Serving{
				c: server, cfg: cfg, forced: forced, control: control, a: newH3Assembler(cfg),
				handle: func(ctx context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
					close(started)
					select {
					case <-ctx.Done():
						cancelled <- true
					case <-time.After(5 * time.Second):
						cancelled <- false
						<-ctx.Done() // held until forced, as a handler waiting on ctx is
					}
					return sluice.Batch[Response]{Items: make([]Response, b.Len())}
				},
			}
			_ = server.Close() // the peer's CONNECTION_CLOSE: Done is closed
			<-server.Done()
			deliver := func() error {
				return s.onFrames([]quic.Frame{streamFrame(0, h3Request("GET", "/"), true)})
			}
			endDone := make(chan error, 1)
			if order == "witness: onFrames then end" {
				s.amu.Lock()
				err := deliver()
				s.amu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				<-started
				go func() { endDone <- s.end() }()
			} else {
				sentinel := s.cancels.register(s.forced, []quic.StreamID{1 << 40})
				s.amu.Lock() // onFrames is in progress on the read goroutine
				go func() { endDone <- s.end() }()
				select {
				case <-sentinel.Done(): // end's leaveAll has run
				case <-time.After(10 * time.Second):
					s.amu.Unlock()
					t.Fatal("end never reached leaveAll")
				}
				err := deliver()
				s.amu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				select {
				case <-started:
				case <-time.After(10 * time.Second):
					t.Fatal("the batch delivered after leaveAll was not launched (launch refused it)")
				}
			}
			if !<-cancelled {
				t.Error("the handler's context was not cancelled although the client closed the connection")
			}
			select {
			case err := <-endDone:
				t.Logf("end returned without forced: %v", err)
			case <-time.After(2 * time.Second):
				t.Error("end (ServeH3Conn's return) still waiting on the handler; only forced releases it")
				cancelForced()
				t.Logf("after forced: %v", <-endDone)
			}
		})
	}
}

// A request completed by its FIN and cancelled in the same delivery reaches
// the handler with a cancelled context, as it does when the cancellation
// comes one delivery later (the witness). The cancellations of a delivery
// used to be applied before its requests were assembled and their batch
// registered: leave found nothing, the FIN had already put the request in
// the batch and retired its stream, and the request ran with a context only
// the forced stop would cancel. Each variant is what the transport can hand
// up: frames in packet order, STOP_SENDING alone, RESET_STREAM alone, or the
// cancellation ahead of the STREAM frame — in its delivery, or in the one
// before when the packet carrying the request was lost and sent again. Three
// hundred other cancellations beside it do not have it forgotten: within a
// delivery nothing is trimmed, and across two deliveries the streams
// charged are trimmed only as the second begins, to the larger of
// maxRefusedRemembered and MaxConcurrentStreams — 400 in the last case, which
// the 301 charged stay under. The same holds when the body streams, and for a
// RESET_STREAM ahead of the request: a request the cancellation drops with
// its stream before it is handed over honours it too, and only the rows that
// must reach the handler (runs) are held to doing so.
func TestH3CancelInTheDeliveryThatCompletesTheRequest(t *testing.T) {
	stop := quic.Frame{Type: quic.FrameStopSending, StreamID: 0}
	reset := quic.Frame{Type: quic.FrameResetStream, StreamID: 0}
	req := streamFrame(0, h3Request("GET", "/"), true)
	// A head whose body goes on past the delivery: under BodyStreamed it is
	// handed over at once, its body to come through Request.Stream.
	upload := streamFrame(0, append(h3Request("POST", "/"), data("ab")...), false)
	others := make([]quic.Frame, 300)
	for i := range others {
		others[i] = quic.Frame{Type: quic.FrameStopSending, StreamID: quic.StreamID(4 * (i + 1))}
	}
	for _, tc := range []struct {
		name     string
		streams  int  // MaxConcurrentStreams
		streamed bool // BodyStreamed, on an assembler that streams
		runs     bool // the request must reach the handler, not only be dropped
		packets  [][]quic.Frame
	}{
		{"witness next delivery", 100, false, true, [][]quic.Frame{{req}, {stop}}},
		{"stop_sending alone after fin", 100, false, true, [][]quic.Frame{{req, stop}}},
		{"reset_stream alone after fin", 100, false, true, [][]quic.Frame{{req, reset}}},
		{"stop_sending ahead of the stream frame", 100, false, true, [][]quic.Frame{{stop, req}}},
		{"stop_sending one delivery ahead", 100, false, true, [][]quic.Frame{{stop}, {req}}},
		{"300 cancellations behind it", 100, false, true, [][]quic.Frame{slices.Concat([]quic.Frame{req, stop}, others)}},
		{"one delivery ahead, 300 cancellations behind it", 400, false, true, [][]quic.Frame{slices.Concat([]quic.Frame{stop}, others), {req}}},
		{"reset_stream ahead of the stream frame", 100, false, false, [][]quic.Frame{{reset, req}}},
		{"reset_stream one delivery ahead", 100, false, false, [][]quic.Frame{{reset}, {req}}},
		{"streamed: stop_sending after the head", 100, true, false, [][]quic.Frame{{upload, stop}}},
		{"streamed: stop_sending ahead of the stream frame", 100, true, true, [][]quic.Frame{{stop, upload}}},
		{"streamed: stop_sending one delivery ahead", 100, true, true, [][]quic.Frame{{stop}, {upload}}},
		{"streamed: reset_stream ahead of the stream frame", 100, true, false, [][]quic.Frame{{reset, upload}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := connPair(t, quic.DefaultConfig())
			control, err := server.OpenStreamsTo(3)
			if err != nil {
				t.Fatal(err)
			}
			cfg := Config{BodyDelivery: BodyWhole, MaxConcurrentStreams: tc.streams}
			if tc.streamed {
				cfg.BodyDelivery = BodyStreamed
			}
			cfg = cfg.mustResolve()
			a := newH3Assembler(cfg)
			if tc.streamed {
				a.CreditStream, a.CreditConn = func(quic.StreamID, uint64) {}, func(uint64) {}
			}
			forced, cancelForced := context.WithCancel(context.Background())
			defer cancelForced()
			started, cancelled := make(chan struct{}), make(chan bool, 1)
			s := &h3Serving{
				c: server, cfg: cfg, forced: forced, control: control, a: a,
				handle: func(ctx context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
					close(started)
					select {
					case <-ctx.Done():
						cancelled <- true
					case <-time.After(3 * time.Second):
						cancelled <- false
					}
					return sluice.Batch[Response]{Items: make([]Response, b.Len())}
				},
			}
			for i, p := range tc.packets {
				if i > 0 && slices.ContainsFunc(tc.packets[i-1], quic.Frame.IsStream) {
					<-started // the request is in the handler's hands
				}
				s.amu.Lock()
				err := s.onFrames(p)
				s.amu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
			}
			// The calls onFrames launched are in s.calls by now: either one
			// starts, and its context must be cancelled, or all of them end
			// without the handler having run — the request was dropped with
			// its stream, which is the other way to honour the cancel. A
			// handler that has already returned leaves both ready, and a
			// select picks either: started is read again before concluding
			// it never ran, closed as it is before its call ends.
			idle := make(chan struct{})
			go func() { s.calls.Wait(); close(idle) }()
			select {
			case <-started:
			case <-idle:
			}
			select {
			case <-started:
				if !<-cancelled {
					t.Error("the client had cancelled the request, which ran with a live context")
				}
			default:
				if tc.runs {
					t.Error("the request never reached the handler")
				}
			}
			cancelForced()
			s.calls.Wait()
			s.writers.Wait()
		})
	}
}
