package httpstream

import (
	"context"
	"errors"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/internal/dgram"
	"github.com/mlagarrigue/sluice/internal/varint"
	"github.com/mlagarrigue/sluice/net/quic"
)

// A maxFrame of zero bounds nothing.
func TestParseH3FramesWithNoBound(t *testing.T) {
	frames, _, _, err := parseH3Frames(nil, appendH3Frame(nil, h3Data, make([]byte, 10)), 0)
	if err != nil || len(frames) != 1 {
		t.Fatalf("%d frames, %v; want the DATA frame", len(frames), err)
	}
}

func TestQPACKStaticIndexPastTheTable(t *testing.T) {
	d := newQPACKDecoder(nil, 0)
	if _, err := d.staticAt(uint64(len(d.static))); err == nil {
		t.Error("an index one past the static table resolved")
	}
	if _, err := d.staticAt(uint64(len(d.static) - 1)); err != nil {
		t.Errorf("the last static index: %v", err)
	}
}

// A section of exactly the list bound decodes, a Huffman value included;
// one byte under it does not.
func TestQPACKListBoundIsExactWithAHuffmanValue(t *testing.T) {
	block := []byte{0x00, 0x00}
	block = appendHPACKInt(block, 3, 3, 0x20)
	block = append(block, "x-a"...)
	value := huffmanEncode("hello world")
	block = appendHPACKInt(block, uint64(len(value)), 7, 0x80)
	block = append(block, value...)
	const size = 3 + 11 + 32
	fields, err := newQPACKDecoder(nil, size).Decode(nil, block)
	if err != nil || len(fields) != 1 || string(fields[0].Value) != "hello world" {
		t.Fatalf("at the bound: %q, %v", fields, err)
	}
	if _, err := newQPACKDecoder(nil, size-1).Decode(nil, block); !errors.Is(err, errHeadersTooLarge) {
		t.Errorf("one byte under: %v, want errHeadersTooLarge", err)
	}
}

func TestH3FieldSectionAtThePeersLimit(t *testing.T) {
	fields := []Header{{Name: []byte("a"), Value: []byte("bb")}}
	if err := checkH3FieldSection(fields, 35); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if err := checkH3FieldSection(fields, 34); err == nil {
		t.Error("one byte over the limit: accepted")
	}
}

func TestH3KnownCodeAtTheRangesEnds(t *testing.T) {
	for code, want := range map[uint64]bool{
		h3NoError - 1: false, h3NoError: true, h3VersionFallback: true, h3VersionFallback + 1: false,
		qpackDecompressionFailed - 1: false, qpackDecompressionFailed: true,
		qpackDecoderStreamError: true, qpackDecoderStreamError + 1: false,
	} {
		if got := h3KnownCode(code); got != want {
			t.Errorf("h3KnownCode(%#x) = %v, want %v", code, got, want)
		}
	}
}

// reserved reports a value of RFC 9114's reserved 0x1f*N+0x21 space.
func reserved(v uint64) bool { return v >= 0x21 && (v-0x21)%0x1f == 0 }

// The grease varies, stays reserved, and is the exception: in the graceful
// close one time in eight, and as the one extra setting of every SETTINGS.
func TestH3GreaseVaries(t *testing.T) {
	seen := map[uint64]bool{}
	greased := 0
	for range 1024 {
		if code := h3GracefulCode(); code != h3NoError {
			greased++
			seen[code] = true
		}
	}
	if greased == 0 || greased > 512 || len(seen) < 10 {
		t.Errorf("%d of 1024 closes greased, with %d codes", greased, len(seen))
	}

	ids := map[uint64]bool{}
	for range 64 {
		out := appendH3Control(nil, 100)
		_, rest, _ := varint.Read(out)     // the stream type
		_, rest, _ = varint.Read(rest)     // SETTINGS
		_, payload, _ := varint.Read(rest) // its length
		for len(payload) > 0 {
			var id uint64
			id, payload, _ = varint.Read(payload)
			_, payload, _ = varint.Read(payload)
			if id > 0x21 || id == 0x21 {
				if !reserved(id) {
					t.Fatalf("setting %#x is neither defined nor reserved", id)
				}
				ids[id] = true
			}
		}
	}
	if len(ids) < 10 {
		t.Errorf("64 SETTINGS greased with %d identifiers", len(ids))
	}
}

// When bodies stream, the stream window offered is the room for a head
// when that is larger than the transport's own.
func TestQUICConfigStreamedRoomsAHead(t *testing.T) {
	headers := int(quic.DefaultConfig().InitialMaxStreamDataBidiRemote)
	p := mustQUICConfig(Config{MaxHeaderBytes: headers})
	if want := uint64(headers) + h3FrameSlack; p.InitialMaxStreamDataBidiRemote != want {
		t.Errorf("InitialMaxStreamDataBidiRemote = %d, want %d", p.InitialMaxStreamDataBidiRemote, want)
	}
}

// serverConnWith is the server side of a fresh connection over an
// in-memory pair, with the transport parameters given.
func serverConnWith(t *testing.T, params quic.Config) *quic.Conn {
	t.Helper()
	server, _ := connPair(t, params)
	return server
}

// connPair is both ends of a fresh connection over an in-memory pair, the
// server's with the transport parameters given.
func connPair(t *testing.T, params quic.Config) (server, client *quic.Conn) {
	t.Helper()
	serverPC, clientPC := dgram.Pair()
	t.Cleanup(func() { _ = serverPC.Close(); _ = clientPC.Close() })
	accepted := make(chan *quic.Conn, 1)
	go func() {
		conn, err := acceptOne(t, serverPC, h3ServerTLS(t), params)
		if err != nil {
			t.Error(err)
		}
		accepted <- conn
	}()
	client, err := quic.Dial(context.Background(), clientPC, serverPC.LocalAddr(), h3ClientTLS(), quic.DefaultConfig())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	conn := <-accepted
	if conn == nil {
		t.FailNow()
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, client
}

// openedStream opens a client stream, puts a byte on it, and waits until
// the server knows it.
func openedStream(t *testing.T, server, client *quic.Conn) *quic.Stream {
	t.Helper()
	s, err := client.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, err := server.OpenStreamsTo(s.ID()); err == nil {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server never saw stream %d", s.ID())
		}
	}
}

// A streamed response without trailers, written to its end, is a whole
// answer: it earns the rapid-reset allowance like any other.
func TestH3StreamedResponseIsWhole(t *testing.T) {
	server, client := connPair(t, quic.DefaultConfig())
	s := openedStream(t, server, client)
	cfg := Config{}.mustResolve()
	r := Response{Status: 200, Stream: streamOf("a")}
	if !writeH3Response(server, s.ID(), nil, r, []byte("GET"), h3NoFieldSectionLimit, writeBoundOf(cfg), dateFor(time.Now()), func() {}) {
		t.Error("a streamed response written whole was not reported whole")
	}
}

// A delivery that refuses one request still hands over the one beside it,
// and the refused stream is told to stop sending as well as reset.
func TestH3DeliveryRefusesOneAndServesTheOther(t *testing.T) {
	server, client := connPair(t, quic.DefaultConfig())
	bad, good := openedStream(t, server, client), openedStream(t, server, client)
	cfg := Config{}.mustResolve()
	handled := make(chan string, 1)
	s := &h3Serving{
		c: server, cfg: cfg, forced: t.Context(), a: newH3Assembler(cfg),
		handle: func(ctx context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			handled <- string(b.Items[0].Target)
			return echoTarget(ctx, b)
		},
	}
	err := s.onFrames([]quic.Frame{
		streamFrame(bad.ID(), h3Request("GET", ""), true),
		streamFrame(good.ID(), h3Request("GET", "/ok"), true),
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case target := <-handled:
		if target != "/ok" {
			t.Errorf("the handler got %q", target)
		}
	case <-time.After(5 * time.Second):
		t.Error("the request beside the refused one was never handed over")
	}
	s.calls.Wait()
	s.writers.Wait()
	stopped := false
	for deadline := time.Now().Add(5 * time.Second); !stopped && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		_, err := bad.Write([]byte{0})
		stopped = err != nil
	}
	if !stopped {
		t.Error("the refused stream was never told to stop sending")
	}
}

// Manual credit needs windows that hold a request whole — or, when bodies
// stream, its head — and windows of exactly that are enough.
func TestH3CreditAtTheWindowsEdges(t *testing.T) {
	whole := Config{BodyDelivery: BodyWhole, MaxBodyBytes: 1 << 16}.mustResolve()
	streamed := Config{MaxBodyBytes: 1 << 16}.mustResolve()
	wholeStream := uint64(whole.MaxBodyBytes+whole.MaxHeaderBytes) + h3FrameSlack
	wholeConn := uint64(4*whole.MaxBodyBytes+whole.MaxHeaderBytes) + h3FrameSlack
	head := uint64(streamed.MaxHeaderBytes) + h3FrameSlack
	for _, tt := range []struct {
		name         string
		cfg          Config
		stream, data uint64
		want         quic.CreditPolicy
	}{
		{"whole, at the windows", whole, wholeStream, wholeConn, quic.CreditOnRelease},
		{"whole, a stream window short", whole, wholeStream - 1, wholeConn, quic.CreditOnDelivery},
		{"whole, a connection window short", whole, wholeStream, wholeConn - 1, quic.CreditOnDelivery},
		{"streamed, at the windows", streamed, head, head, quic.CreditOnRelease},
		{"streamed, a stream window short", streamed, head - 1, head, quic.CreditOnDelivery},
	} {
		params := quic.DefaultConfig()
		params.InitialMaxStreamDataBidiRemote, params.InitialMaxData = tt.stream, tt.data
		c := serverConnWith(t, params)
		if got := h3Credit(c, tt.cfg, newH3Assembler(tt.cfg)); got != tt.want {
			t.Errorf("%s: credit %v, want %v", tt.name, got, tt.want)
		}
	}
}

// The windows QUICConfig gives are the ones h3Credit asks for, at the
// largest MaxBodyBytes Config admits too, where the connection window stops
// at 2^62-1: a check that still wanted four bodies' worth would read the
// window QUICConfig announced as short and fall back to delivery-time
// credit without a word.
func TestH3CreditTakesTheWindowsQUICConfigGives(t *testing.T) {
	for _, body := range []int{1 << 16, math.MaxInt / 4} {
		cfg := Config{BodyDelivery: BodyWhole, MaxBodyBytes: body}
		c := serverConnWith(t, mustQUICConfig(cfg))
		resolved := cfg.mustResolve()
		if got := h3Credit(c, resolved, newH3Assembler(resolved)); got != quic.CreditOnRelease {
			t.Errorf("MaxBodyBytes %d: credit %v on QUICConfig's windows, want %v", body, got, quic.CreditOnRelease)
		}
	}
}

// Transport parameters at each of the bounds ServeH3Conn holds them to are
// served, not refused.
func TestServeH3AcceptsTransportParametersAtTheBounds(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(*quic.Config)
		cfg    Config
	}{
		{"the stream limit at its cap", func(p *quic.Config) { p.InitialMaxStreamsBidi = h3MaxServeStreams }, Config{}},
		{"the concurrency at its cap", func(*quic.Config) {}, Config{MaxConcurrentStreams: h3MaxServeStreams}},
		{"three unidirectional streams", func(p *quic.Config) { p.InitialMaxStreamsUni = 3 }, Config{}},
		{"every unidirectional stream read", func(p *quic.Config) { p.InitialMaxStreamsUni = maxUniStreams }, Config{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			params := quic.DefaultConfig()
			tt.mutate(&params)
			_, cancel, served := startH3With(t, tt.cfg, params, quic.DefaultConfig(), echoTarget)
			select {
			case err := <-served:
				t.Fatalf("ServeH3Conn returned %v", err)
			case <-time.After(500 * time.Millisecond):
			}
			cancel()
			<-served
		})
	}
}

// h3Ask sends one request on a new stream and returns the frames of its
// answer.
func h3Ask(t *testing.T, conn *quic.Conn, request []byte) []h3Frame {
	t.Helper()
	s, err := conn.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.WriteFinal(request); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(s)
	if err != nil {
		t.Fatalf("reading the answer: %v", err)
	}
	frames, _, _, err := parseH3Frames(nil, reply, 1<<20)
	if err != nil {
		t.Fatalf("the answer did not parse: %v", err)
	}
	return frames
}

// A streamed 204 sends no DATA; a response that cannot be framed is the
// 500 with its line of body.
func TestH3AnswersAtTheirEdges(t *testing.T) {
	conn, _, _ := startH3(t, quic.DefaultConfig(), func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		out := make([]Response, b.Len())
		for i := range b.Items {
			switch string(b.Items[i].Target) {
			case "/nc":
				out[i] = Response{Status: 204, Stream: streamOf("x")}
			default:
				out[i] = Response{Status: 200, Body: []byte("x"), Stream: streamOf("y")}
			}
		}
		return sluice.Batch[Response]{Items: out}
	})
	for _, f := range h3Ask(t, conn, h3Request("GET", "/nc")) {
		if f.Type == h3Data {
			t.Errorf("a streamed 204 carried DATA %q", f.Payload)
		}
	}
	var body []byte
	for _, f := range h3Ask(t, conn, h3Request("GET", "/bad")) {
		if f.Type == h3Data {
			body = append(body, f.Payload...)
		}
	}
	if string(body) != string(transportError(500).Body) {
		t.Errorf("the refused response's 500 carried %q", body)
	}
}

// A HEAD answered with a streamed response over HTTP/3 sends HEADERS and the
// FIN, no DATA (RFC 9110 §9.3.2), and the producer is never pulled.
func TestH3StreamedAnswerToHeadHasNoData(t *testing.T) {
	var pulled atomic.Bool
	stream := func(yield func(sluice.Batch[[]byte]) bool) {
		pulled.Store(true)
		yield(sluice.Batch[[]byte]{Items: [][]byte{[]byte("body")}})
	}
	conn, _, _ := startH3(t, quic.DefaultConfig(), func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		out := make([]Response, b.Len())
		for i := range out {
			out[i] = Response{Status: 200, Stream: stream}
		}
		return sluice.Batch[Response]{Items: out}
	})
	frames := h3Ask(t, conn, h3Request("HEAD", "/h"))
	if len(frames) != 1 || frames[0].Type != h3Headers {
		t.Fatalf("a streamed answer to HEAD is %d frames %+v, want one HEADERS", len(frames), frames)
	}
	if got := h3Status(t, frames[0]); got != "200" {
		t.Errorf("the answer to HEAD has :status %q, want 200", got)
	}
	if pulled.Load() {
		t.Error("the producer was pulled for a HEAD answer")
	}
}

// A batch's context is released by its last writer, a batch of one's too.
func TestH3BatchOfOneReleasesItsCalls(t *testing.T) {
	c := serverConnWith(t, quic.DefaultConfig())
	for _, ids := range [][]quic.StreamID{{400}, {404, 408}} {
		var calls streamCalls[quic.StreamID]
		b := h3Batch{reqs: make([]Request, len(ids)), ids: ids, streams: make([]*quic.Stream, len(ids)), after: make([]<-chan struct{}, len(ids)), fieldSection: h3NoFieldSectionLimit}
		for i := range b.reqs {
			b.reqs[i].Method = []byte("GET")
		}
		b.ctx, b.calls = calls.register(t.Context(), ids), &calls
		var writers sync.WaitGroup
		answerH3(t.Context(), c, nil, b, echoTarget, writeBoundOf(Config{}.mustResolve()), &writers, &warmGoroutines{})
		writers.Wait()
		deadline := time.Now().Add(5 * time.Second)
		for {
			calls.mu.Lock()
			left := len(calls.m)
			calls.mu.Unlock()
			if left == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("a batch of %d left %d streams registered", len(ids), left)
			}
			time.Sleep(time.Millisecond)
		}
	}
}

// The assembler reads no more than maxUniStreams unidirectional streams.
func TestH3AssemblerTracksAtMostItsUniStreams(t *testing.T) {
	a := testAssembler(Config{})
	var frames []quic.Frame
	for i := range maxUniStreams + 1 {
		frames = append(frames, streamFrame(quic.StreamID(4*i+2), []byte{0x21}, false)) // a reserved stream type
	}
	if _, _, _, err := a.Frames(frames); err != nil {
		t.Fatal(err)
	}
	if len(a.unis) != maxUniStreams {
		t.Errorf("%d unidirectional streams tracked, want %d", len(a.unis), maxUniStreams)
	}
}

// A frame too long on the control stream is a frame error when it is the
// SETTINGS that opens it, and an unexpected frame when a SETTINGS came
// before it in the same delivery.
func TestH3ControlStreamFrameTooLong(t *testing.T) {
	long := varint.Append(varint.Append(nil, h3Settings), 1<<20)
	for _, tt := range []struct {
		name string
		data []byte
		want uint64
	}{
		{"the opening SETTINGS", append(varint.Append(nil, h3StreamControl), long...), h3FrameError},
		{"a second SETTINGS", append(appendH3Frame(varint.Append(nil, h3StreamControl), h3Settings, nil), long...), h3FrameUnexpected},
	} {
		a := testAssembler(Config{})
		_, _, _, err := a.Frames([]quic.Frame{streamFrame(2, tt.data, false)})
		ce, ok := errors.AsType[h3ConnectionError](err)
		if !ok || ce.Code != tt.want {
			t.Errorf("%s: %v, want the code %#x", tt.name, err, tt.want)
		}
	}
}

// A streamed body's ring stops at what the stream's window lets the peer
// have in hand, as over HTTP/2: doubling past a window that is not a power
// of two allocated up to twice what limits.md counts per stream.
func TestH3StreamedBodyRingStopsAtTheStreamWindow(t *testing.T) {
	cfg := Config{MaxBodyBytes: 1 << 10, MaxStreamedBodyBytes: 1 << 20}.mustResolve()
	const window = 100_000
	params := quic.DefaultConfig()
	params.InitialMaxStreamDataBidiRemote, params.InitialMaxData = window, 1<<20
	a := newH3Assembler(cfg)
	if got := h3Credit(serverConnWith(t, params), cfg, a); got != quic.CreditOnRelease {
		t.Fatalf("credit %v: bodies would not stream", got)
	}
	delivery := h3Request("POST", "/upload")
	for range 9 {
		delivery = appendH3Frame(delivery, h3Data, make([]byte, 10_000))
	}
	if len(delivery) > window {
		t.Fatalf("the delivery is %d bytes, more than the window of %d lets the peer send", len(delivery), window)
	}
	if _, _, _, err := a.Frames([]quic.Frame{streamFrame(0, delivery, false)}); err != nil {
		t.Fatal(err)
	}
	st := a.streams[0]
	if st == nil || st.body == nil {
		t.Fatal("precondition lost: the body did not stream")
	}
	st.body.mu.Lock()
	held, ring := st.body.n, cap(st.body.buf)
	st.body.mu.Unlock()
	if held != 90_000 {
		t.Fatalf("precondition lost: %d bytes held, want 90000", held)
	}
	if ring > window {
		t.Errorf("the ring holding %d bytes is %d bytes, past the stream window of %d", held, ring, window)
	}
}
