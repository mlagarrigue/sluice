package httpstream

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/net/quic"
)

// closedGracefully reports whether err is an application close with
// H3_NO_ERROR, or with a reserved code, which RFC 9114 §8.1 lets stand for it.
func closedGracefully(err error) bool {
	ce, ok := errors.AsType[*quic.ConnectionError](err)
	return ok && ce.Application && (ce.Code == h3NoError || reserved(ce.Code))
}

// RFC 9114 §5.2: a connection whose handshake completes while the server is
// stopping is closed with H3_NO_ERROR, and the stop still answers the request
// another connection holds.
func TestServeQUICClosesALateConnectionGracefully(t *testing.T) {
	listen := func() net.PacketConn {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}
	serverPC := listen()
	ln, err := quic.NewListener(serverPC, h3ServerTLS(t), quic.DefaultConfig(), quic.ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	h := newStopHandler()
	srv := &Server{Config: Config{Logger: discardLogger()}, Handler: h.handle}
	go func() { _ = srv.ServeQUIC(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	connect := func() (*quic.Conn, error) {
		ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
		defer stop()
		conn, err := quic.Dial(ctx, listen(), serverPC.LocalAddr(), h3ClientTLS(), quic.DefaultConfig())
		if err == nil {
			t.Cleanup(func() { _ = conn.Close() })
		}
		return conn, err
	}

	first, err := connect()
	if err != nil {
		t.Fatal(err)
	}
	held := askH3(t, first, h3Request("GET", "/slow"))
	<-h.entered
	shut := make(chan error, 1)
	go func() { shut <- srv.Shutdown(context.Background()) }()
	// The GOAWAY says the stop has begun; the held request keeps the
	// listener open.
	if ids := readH3GoAways(t, h3StreamOf(t, first, 3), 1); len(ids) == 0 {
		t.Fatal("the first connection read no GOAWAY")
	}

	// The close may arrive before Dial returns, which then reports it.
	late, closed := connect()
	if closed == nil {
		select {
		case <-late.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("the late connection was not closed")
		}
		closed = late.Err()
	}
	if !closedGracefully(closed) {
		t.Errorf("the late connection ended with %v, want H3_NO_ERROR or a reserved code", closed)
	}

	close(h.release)
	if body, _ := readH3Body(t, held); body != "/slow" {
		t.Errorf("the held request was answered %q, want its target", body)
	}
	select {
	case err := <-shut:
		if err != nil {
			t.Errorf("Shutdown returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("Shutdown did not return")
	}
}

// A request that outlasts ShutdownGrace has its connection closed under it,
// with the same code.
func TestH3TheForcedStopClosesWithTheGracefulCode(t *testing.T) {
	h := newStopHandler()
	defer close(h.release)
	cfg := Config{ShutdownGrace: 50 * time.Millisecond, Logger: discardLogger()}
	conn, cancel, served := startH3With(t, cfg, quic.DefaultConfig(), quic.DefaultConfig(), h.handle)
	_ = askH3(t, conn, h3Request("GET", "/slow"))
	<-h.entered
	cancel()
	select {
	case <-conn.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the connection outlived the grace")
	}
	if !closedGracefully(conn.Err()) {
		t.Errorf("the forced stop closed with %v, want H3_NO_ERROR or a reserved code", conn.Err())
	}
	<-served
}
