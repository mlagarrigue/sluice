package quic

import (
	"context"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// A client's Rebind from end to end, on the bubble's clock: two connections,
// and between them a wire that takes its time and can lose a socket.

// rebindWire carries datagrams between the sockets plugged into it, each a
// fixed delay after it left and in the order they left.
type rebindWire struct {
	delay time.Duration
	home  *wireSocket // the client's first

	mu    sync.Mutex
	socks map[string]*wireSocket
	last  time.Time
}

type wireSocket struct {
	wire *rebindWire
	addr fakeFuzzAddr
	seen fakeFuzzAddr // where it is seen and reached, under the wire's mu
	in   chan wireDatagram

	mu       sync.Mutex
	deadline time.Time
	moved    chan struct{} // the deadline changed under a blocked ReadFrom
	closed   chan struct{}
	once     sync.Once
}

type wireDatagram struct {
	data []byte
	from net.Addr
}

func (w *rebindWire) socket(name string) *wireSocket {
	s := &wireSocket{
		wire: w, addr: fakeFuzzAddr("wire:" + name), in: make(chan wireDatagram, 1024),
		moved: make(chan struct{}, 1), closed: make(chan struct{}),
	}
	s.renumber(name)
	return s
}

// renumber has a NAT give the socket another address, and forget the one it
// had.
func (s *wireSocket) renumber(name string) {
	w := s.wire
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.socks == nil {
		w.socks = make(map[string]*wireSocket)
	}
	delete(w.socks, s.seen.String())
	s.seen = fakeFuzzAddr("wire:" + name)
	w.socks[s.seen.String()] = s
}

func (s *wireSocket) WriteTo(b []byte, to net.Addr) (int, error) {
	w := s.wire
	w.mu.Lock()
	defer w.mu.Unlock()
	d := wireDatagram{slices.Clone(b), s.seen}
	at := time.Now().Add(w.delay)
	if !at.After(w.last) {
		at = w.last.Add(time.Microsecond) // two timers of one instant fire in any order
	}
	w.last = at
	time.AfterFunc(time.Until(at), func() {
		w.mu.Lock()
		dst := w.socks[to.String()] // who is there when it arrives
		w.mu.Unlock()
		if dst == nil {
			return
		}
		select {
		case dst.in <- d:
		case <-dst.closed:
		}
	})
	return len(b), nil
}

func (s *wireSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		s.mu.Lock()
		deadline := s.deadline
		s.mu.Unlock()
		var expired <-chan time.Time
		if !deadline.IsZero() {
			if !time.Now().Before(deadline) {
				return 0, nil, os.ErrDeadlineExceeded
			}
			expired = time.After(time.Until(deadline))
		}
		select {
		case d := <-s.in:
			return copy(b, d.data), d.from, nil
		case <-expired:
		case <-s.moved:
		case <-s.closed:
			return 0, nil, net.ErrClosed
		}
	}
}

func (s *wireSocket) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.deadline = t
	s.mu.Unlock()
	select {
	case s.moved <- struct{}{}:
	default:
	}
	return nil
}

func (s *wireSocket) Close() error                     { s.once.Do(func() { close(s.closed) }); return nil }
func (s *wireSocket) LocalAddr() net.Addr              { return s.addr }
func (s *wireSocket) SetDeadline(t time.Time) error    { return s.SetReadDeadline(t) }
func (s *wireSocket) SetWriteDeadline(time.Time) error { return nil }

// onWire runs a test on a client and its server, joined by a wire of the
// delay given, each at the limit of identifiers given.
func onWire(t *testing.T, delay time.Duration, limit uint64, test func(t *testing.T, w *rebindWire, client, server *Conn)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		w := &rebindWire{delay: delay}
		w.home = w.socket("home")
		cfg := DefaultConfig()
		cfg.ActiveConnIDLimit = limit
		serverPC := w.socket("server")
		l, err := NewListener(serverPC, ServerTLSForTest(t), cfg, ListenerConfig{})
		if err != nil {
			t.Fatal(err)
		}
		accepted := make(chan *Conn, 1)
		go func() {
			c, err := l.Accept()
			if err != nil {
				t.Error(err)
			}
			accepted <- c
		}()
		client, err := Dial(context.Background(), w.home, serverPC.LocalAddr(), ClientTLSForTest(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		server := <-accepted
		defer func() {
			_ = client.Close()
			_ = server.Close()
			_ = l.Close()
			time.Sleep(time.Minute) // the closing periods run on the bubble's clock
			w.mu.Lock()
			defer w.mu.Unlock()
			for _, s := range w.socks {
				_ = s.Close()
			}
		}()
		time.Sleep(20 * delay) // the identifiers each end issues have come
		test(t, w, client, server)
	})
}

// A NAT gives the client a new address, its server follows under its last
// identifier, and before anything comes back the client moves on its own: the
// server has none left to follow it under. The client meanwhile writes a
// little at a time, which fills the congestion window of a path nothing is
// acknowledged on. The identifiers the server waits for have to leave all the
// same.
func TestAnUploadOutlivesANATAndARebind(t *testing.T) {
	const (
		oneWay = 40 * time.Millisecond
		chunk  = 40
		writes = 5000
	)
	onWire(t, oneWay, 2, func(t *testing.T, w *rebindWire, client, server *Conn) {
		t.Helper()
		received := make(chan int64, 1)
		go func() {
			s, err := server.AcceptStream(context.Background())
			if err != nil {
				t.Error(err)
				received <- 0
				return
			}
			n, _ := io.Copy(io.Discard, s)
			received <- n
		}()
		s, err := client.OpenStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for range writes {
				if _, err := s.Write(make([]byte, chunk)); err != nil {
					return
				}
				time.Sleep(time.Millisecond)
			}
			_ = s.CloseWrite()
		}()

		time.Sleep(time.Second)
		w.home.renumber("street")
		time.Sleep(3 * oneWay / 2) // the server has followed, and its answer is on the way
		train := w.socket("train")
		if err := client.Rebind(train); err != nil {
			t.Fatal(err)
		}
		server.mu.Lock()
		spare := server.pickPeerCIDLocked(true) >= 0
		server.mu.Unlock()
		if spare {
			t.Fatal("setup: the server has an identifier left to follow the Rebind under")
		}

		if got := <-received; got != writes*chunk {
			t.Errorf("the server read %d bytes of %d; the client ended with %v", got, writes*chunk, client.Err())
		}
		if got := server.RemoteAddr(); !sameAddr(got, train.addr) {
			t.Errorf("the server sends to %v, want %v", got, train.addr)
		}
	})
}

// A server that can answer keeps its identifiers for as long as its answer
// may be on its way: the one its new path goes under is not asked back, which
// a server that goes on sending under it there would lose the connection for.
// A round trip longer than the first challenge's timer changes nothing to it.
func TestAnAnswerSlowerThanAResendFindsItsIdentifierInPlace(t *testing.T) {
	const roundTrip = 1200 * time.Millisecond
	for _, limit := range []uint64{2, 3, 4} {
		onWire(t, roundTrip/2, limit, func(t *testing.T, w *rebindWire, client, server *Conn) {
			t.Helper()
			far := w.socket("far")
			if err := client.Rebind(far); err != nil {
				t.Fatal(err)
			}
			start, proven, resends := time.Now(), false, 0
			for ; !proven; time.Sleep(10 * time.Millisecond) {
				client.mu.Lock()
				proven, resends = !client.pathProbe.pending, client.pathProbe.retransmits
				asked := client.localRetirePrior
				client.mu.Unlock()
				server.mu.Lock()
				var used uint64 // the newest the server has sent under: the new path's
				for _, e := range server.peerCIDs {
					if e.used {
						used = max(used, e.seq)
					}
				}
				server.mu.Unlock()
				if asked > used {
					t.Fatalf("limit %d, %v into the move: Retire Prior To %d asks back identifier %d, which the server answers under",
						limit, time.Since(start), asked, used)
				}
				if time.Since(start) > 20*time.Second {
					t.Fatalf("limit %d: the path is unproven after 20 s: %v", limit, client.Err())
				}
			}
			if resends == 0 {
				t.Fatalf("limit %d: setup: the answer came before any challenge was resent", limit)
			}
			if got := server.RemoteAddr(); !sameAddr(got, far.addr) {
				t.Errorf("limit %d: the server sends to %v, want %v", limit, got, far.addr)
			}
		})
	}
}
