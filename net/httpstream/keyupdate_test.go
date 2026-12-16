package httpstream

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice"
)

// keyUpdater is a TLS 1.3 client that writes its own records, so that it can
// ask the server for a key update, which crypto/tls has no call for. Its
// tls.Conn only reads.
type keyUpdater struct {
	t      *testing.T
	raw    net.Conn
	tls    *tls.Conn
	secret []byte
	aead   cipher.AEAD
	iv     []byte
	seq    uint64
	// sending counts the goroutines that send while the test reads. They end
	// before the test does: an Errorf after it panics.
	sending sync.WaitGroup
}

// dialKeyUpdater completes a handshake over net.Pipe, where a write of the
// server's waits until the client reads, and returns the server's end too.
func dialKeyUpdater(t *testing.T) (*keyUpdater, net.Conn) {
	t.Helper()
	raw, server := net.Pipe()
	srvCfg := h3ServerTLS(t)
	srvCfg.SessionTicketsDisabled = true // nothing left to write once the handshake is done
	srvCfg.NextProtos = nil
	srv := tls.Server(server, srvCfg)
	var log bytes.Buffer
	cfg := h3ClientTLS()
	cfg.NextProtos = nil
	cfg.KeyLogWriter = &log
	k := &keyUpdater{t: t, raw: raw, tls: tls.Client(raw, cfg)}
	t.Cleanup(func() { _ = raw.Close(); k.sending.Wait() })
	shaken := make(chan error, 1)
	go func() { shaken <- srv.Handshake() }()
	if err := k.tls.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-shaken; err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(log.String()) {
		if f := strings.Fields(line); f[0] == "CLIENT_TRAFFIC_SECRET_0" {
			k.secret, _ = hex.DecodeString(f[2])
		}
	}
	k.rekey()
	return k, srv
}

// expand is HKDF-Expand-Label with an empty context (RFC 9846 §7.1).
func (k *keyUpdater) expand(label string, n int) []byte {
	label = "tls13 " + label
	info := append([]byte{0, byte(n), byte(len(label))}, label...)
	out, err := hkdf.Expand(sha256.New, k.secret, string(append(info, 0)), n)
	if err != nil {
		k.t.Error(err)
	}
	return out
}

func (k *keyUpdater) rekey() {
	b, err := aes.NewCipher(k.expand("key", 16))
	if err != nil {
		k.t.Error(err)
		return
	}
	if k.aead, err = cipher.NewGCM(b); err != nil {
		k.t.Error(err)
	}
	k.iv, k.seq = k.expand("iv", 12), 0
}

// send writes one record.
func (k *keyUpdater) send(contentType byte, p []byte) {
	k.t.Helper()
	inner := append(append([]byte(nil), p...), contentType)
	head := binary.BigEndian.AppendUint16([]byte{23, 3, 3}, uint16(len(inner)+k.aead.Overhead()))
	nonce := append([]byte(nil), k.iv...)
	binary.BigEndian.PutUint64(nonce[4:], binary.BigEndian.Uint64(nonce[4:])^k.seq)
	k.seq++
	_ = k.raw.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := k.raw.Write(k.aead.Seal(head, nonce, inner, head)); err != nil {
		k.t.Errorf("sending a record: %v", err)
	}
}

func (k *keyUpdater) data(s string) {
	k.t.Helper()
	k.send(23, []byte(s))
}

// update asks for a key update, which the server answers inside its read.
func (k *keyUpdater) update() {
	k.t.Helper()
	k.send(22, []byte{24, 0, 0, 1, 1})
	k.secret = k.expand("traffic upd", 32)
	k.rekey()
}

// updateUnread asks for a key update and returns once the server is writing
// its answer, of which one byte is read: the write waits for the rest.
func (k *keyUpdater) updateUnread() {
	k.t.Helper()
	k.update()
	_ = k.raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := k.raw.Read(make([]byte, 1)); err != nil {
		k.t.Fatalf("the server did not answer the key update: %v", err)
	}
}

// closedWithin fails the test unless the server closes the connection within
// d. Nothing is read meanwhile.
func (k *keyUpdater) closedWithin(d time.Duration) {
	k.t.Helper()
	_ = k.raw.SetWriteDeadline(time.Now().Add(d))
	for {
		_, err := k.raw.Write([]byte{0})
		if errors.Is(err, io.ErrClosedPipe) {
			return
		}
		if err != nil {
			k.t.Fatalf("the connection is still held after %v: %v", d, err)
		}
	}
}

// readUntil reads what the server sends until mark has come.
func (k *keyUpdater) readUntil(mark string) {
	k.t.Helper()
	_ = k.tls.SetReadDeadline(time.Now().Add(15 * time.Second))
	var got []byte
	buf := make([]byte, 4096)
	for !bytes.Contains(got, []byte(mark)) {
		n, err := k.tls.Read(buf)
		if err != nil {
			k.t.Fatalf("waiting for %q: %v", mark, err)
		}
		got = append(got, buf[:n]...)
	}
}

// response reads one response whole.
func (k *keyUpdater) response(br *bufio.Reader, what string) string {
	k.t.Helper()
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		k.t.Fatalf("%s: %v", what, err)
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		k.t.Fatalf("%s: the body: %v", what, err)
	}
	return string(body)
}

// servePipe serves one connection; stop closes the server and waits for it.
func servePipe(cfg Config, c net.Conn, h Handler) (srv *Server, stop func()) {
	ln := &pipeListener{ch: make(chan net.Conn, 1)}
	cfg.Logger = discardLogger()
	srv = &Server{Config: cfg, Handler: h}
	served := make(chan struct{})
	go func() { defer close(served); _ = srv.Serve(ln) }()
	ln.ch <- c
	return srv, func() { _ = srv.Close(); <-served }
}

// What a read writes is bounded as the read is: a peer that asks for a key
// update and does not read the answer is let go at ReadTimeout, whether its
// request or its body is the one being read, and at WriteTimeout past the
// handler when the read was the watch for its leaving.
func TestUnreadKeyUpdateDoesNotHoldTheConnection(t *testing.T) {
	// WriteTimeout is past every wait below for ReadTimeout, so that the
	// deadline of a write before the read, the 100 (Continue), is not what
	// lets the peer go.
	const timeout, writeTimeout = 2 * time.Second, 20 * time.Second
	cfg := Config{ReadTimeout: timeout, WriteTimeout: writeTimeout, IdleTimeout: timeout}
	for name, tc := range map[string]struct {
		sent    string
		handler Handler
		body    BodyDelivery
		wait    string        // what the client reads before its update
		past    time.Duration // what its case adds to the wait for ReadTimeout
	}{
		"request head": {sent: "GET / HTTP/1.1\r\nHost: x\r\nX: ", handler: echoTarget},
		"body asked for": {
			sent:    "POST / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 100\r\n\r\n",
			handler: echoTarget, body: BodyWhole, wait: "100 Continue\r\n\r\n",
		},
		"streamed body": {sent: "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc", handler: func(ctx context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			_, _ = b.Items[0].ReadAll(nil, 1000)
			return echoTarget(ctx, b)
		}},
		"watch": {sent: "GET / HTTP/1.1\r\nHost: x\r\n\r\n", past: writeTimeout, handler: func(ctx context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			select {
			case <-ctx.Done():
			case <-time.After(timeout):
			}
			return echoTarget(ctx, b)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				k, c := dialKeyUpdater(t)
				cfg := cfg
				cfg.BodyDelivery = tc.body
				_, stop := servePipe(cfg, c, tc.handler)
				defer stop()
				defer func() { _ = k.raw.Close() }()
				k.data(tc.sent)
				k.readUntil(tc.wait)
				synctest.Wait()
				k.updateUnread()
				k.closedWithin(5*timeout + tc.past)
			})
		})
	}
}

// A connection at rest past WriteTimeout answers a key update and serves what
// comes behind it: the last write's deadline is not the answer's.
func TestKeyUpdateAfterARestIsAnswered(t *testing.T) {
	const timeout = time.Second
	cfg := Config{ReadTimeout: 5 * timeout, WriteTimeout: timeout, IdleTimeout: 20 * timeout}
	// In each case the client writes on a goroutine of its own: over a pipe,
	// the server's answer to the key update waits for the client to read.
	for name, tc := range map[string]struct {
		handler Handler
		client  func(k *keyUpdater)
	}{
		"HTTP/1.1": {echoTarget, func(k *keyUpdater) {
			br := bufio.NewReader(k.tls)
			k.data("GET /1 HTTP/1.1\r\nHost: x\r\n\r\n")
			k.response(br, "the first response")
			time.Sleep(3 * timeout)
			k.sending.Go(func() { k.update(); k.data("GET /2 HTTP/1.1\r\nHost: x\r\n\r\n") })
			k.response(br, "the response after a rest and a key update")
		}},
		"HTTP/2": {echoTarget, func(k *keyUpdater) {
			k.sending.Go(func() {
				k.data(Preface + "\x00\x00\x00\x04\x00\x00\x00\x00\x00")
				time.Sleep(3 * timeout)
				k.update()
				k.data("\x00\x00\x08\x06\x00\x00\x00\x00\x00pingpong")
			})
			k.readUntil("pingpong")
		}},
		"between two batches of a streamed response": {func(context.Context, sluice.Batch[Request]) sluice.Batch[Response] {
			return sluice.Batch[Response]{Items: []Response{{Stream: func(yield func(sluice.Batch[[]byte]) bool) {
				if yield(sluice.Batch[[]byte]{Items: [][]byte{[]byte("one ")}}) {
					time.Sleep(3 * timeout)
					yield(sluice.Batch[[]byte]{Items: [][]byte{[]byte("two")}})
				}
			}}}}
		}, func(k *keyUpdater) {
			k.sending.Go(func() {
				k.data("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
				time.Sleep(2 * timeout)
				k.update()
			})
			if got := k.response(bufio.NewReader(k.tls), "the streamed response"); got != "one two" {
				k.t.Errorf("the body is %q", got)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				k, c := dialKeyUpdater(t)
				_, stop := servePipe(cfg, c, tc.handler)
				defer stop()
				defer func() { _ = k.raw.Close() }()
				tc.client(k)
			})
		})
	}
}

// A handler that returns while the watch for its client's leaving answers a
// key update does not cut that answer: the client reads it late, within
// WriteTimeout, and the response behind it.
func TestKeyUpdateAnsweredAsTheHandlerReturnsKeepsTheResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 4 * time.Second
		k, c := dialKeyUpdater(t)
		_, stop := servePipe(Config{WriteTimeout: timeout}, c, func(ctx context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			return echoTarget(ctx, b)
		})
		defer stop()
		defer func() { _ = k.raw.Close() }()
		k.data("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		synctest.Wait()
		k.update()
		time.Sleep(timeout / 2)
		k.response(bufio.NewReader(k.tls), "the response behind the answer to a key update")
	})
}

// An HTTP/2 stream still assembling at ReadTimeout is reset alone: the key
// update the connection is answering then, to a client slow to read it, is
// answered whole, and the PING behind it too.
func TestAStreamPastReadTimeoutDoesNotCutAKeyUpdate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = time.Second
		k, c := dialKeyUpdater(t)
		_, stop := servePipe(Config{ReadTimeout: timeout, WriteTimeout: 10 * timeout, IdleTimeout: time.Minute, BodyDelivery: BodyWhole}, c, echoTarget)
		defer stop()
		defer func() { _ = k.raw.Close() }()
		// HEADERS without END_STREAM: POST /, its body never sent.
		k.sending.Go(func() {
			k.data(Preface + "\x00\x00\x00\x04\x00\x00\x00\x00\x00" + "\x00\x00\x06\x01\x04\x00\x00\x00\x01\x83\x87\x84\x41\x01x")
		})
		k.readUntil("\x00\x00\x00\x04\x01\x00\x00\x00\x00") // the acknowledgement of the client's SETTINGS
		synctest.Wait()
		k.update()
		time.Sleep(2 * timeout)
		k.sending.Go(func() { k.data("\x00\x00\x08\x06\x00\x00\x00\x00\x00pingpong") })
		k.readUntil("pingpong")
	})
}

// The reader of Requests is bounded as a server's, though the caller owns
// the connection: a peer that does not read what TLS writes under a read, the
// handshake or the answer to a key update, is let go at ReadTimeout.
func TestRequestsIsNotHeldByAPeerThatReadsNothing(t *testing.T) {
	const timeout = 2 * time.Second
	hello := clientHello(t)
	for name, peer := range map[string]func(t *testing.T) (*keyUpdater, net.Conn, func()){
		"handshake": func(t *testing.T) (*keyUpdater, net.Conn, func()) {
			t.Helper()
			raw, server := net.Pipe()
			return &keyUpdater{t: t, raw: raw}, tls.Server(server, h3ServerTLS(t)), func() { _, _ = raw.Write(hello) }
		},
		"key update": func(t *testing.T) (*keyUpdater, net.Conn, func()) {
			t.Helper()
			k, c := dialKeyUpdater(t)
			return k, c, k.updateUnread
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				k, c, send := peer(t)
				defer func() { _ = k.raw.Close() }()
				ended := make(chan struct{})
				go func() {
					defer close(ended)
					Requests(c, Config{ReadTimeout: timeout}).Stream()(func(sluice.Batch[Request]) bool { return true })
				}()
				send()
				select {
				case <-ended:
				case <-time.After(5 * timeout):
					t.Errorf("Requests still reads after %v", 5*timeout)
				}
			})
		})
	}
}

// tardyConn is a connection whose reads return a moment after they end, as on
// a machine with more goroutines than time.
type tardyConn struct{ *writeDeadlineConn }

func (c tardyConn) Read(p []byte) (int, error) {
	n, err := c.writeDeadlineConn.Read(p)
	time.Sleep(readLateness / 2)
	return n, err
}

// The write deadline the caller of Requests has set stays the one it set,
// whether a read of the reader's is armed or has returned.
func TestRequestsLeavesItsCallersWriteDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = client.Close() }()
		sock := &writeDeadlineConn{Conn: server}
		c := borrow(tardyConn{sock})
		callers := time.Now().Add(time.Minute)
		_ = sock.SetWriteDeadline(callers)
		go func() {
			time.Sleep(time.Second)
			_, _ = client.Write([]byte("x"))
		}()
		for _, read := range []string{"that returns bytes", "that times out"} {
			if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if !sock.writeBy.Equal(callers) {
				t.Errorf("a read %s, armed, moved the caller's write deadline by %v", read, sock.writeBy.Sub(callers))
			}
			_, _ = c.Read(make([]byte, 1))
			time.Sleep(2 * readLateness)
			if !sock.writeBy.Equal(callers) {
				t.Errorf("a read %s, returned, moved the caller's write deadline by %v", read, sock.writeBy.Sub(callers))
			}
		}
	})
}

// cutReadConn is a connection whose read returns its bytes as the writes are
// being cut.
type cutReadConn struct {
	writeDeadlineConn
	cut chan struct{}
}

func (c *cutReadConn) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() {
		close(c.cut)
	}
	return c.writeDeadlineConn.SetWriteDeadline(t)
}

func (c *cutReadConn) Read([]byte) (int, error) {
	<-c.cut
	return 1, nil
}

// A read of Requests that returns bytes just as it is taken for stuck leaves
// the caller's next write no deadline in the past, then or later.
func TestALateReadOfRequestsDoesNotFailTheNextWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sock := &cutReadConn{cut: make(chan struct{})}
		c := borrow(sock)
		if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Read(make([]byte, 1)); n != 1 || err != nil {
			t.Fatalf("read %d, %v", n, err)
		}
		time.Sleep(10 * cutEvery)
		if !sock.writeBy.IsZero() {
			t.Errorf("the write deadline left is %v", sock.writeBy)
		}
	})
}

// A timer that goes off as the cutter is armed for a later time cuts nothing.
func TestACutterArmedAgainDoesNotCutEarly(t *testing.T) {
	var sock writeDeadlineConn
	w := writeCutter{c: &sock}
	w.arm(time.Now().Add(time.Hour))
	w.fire()
	if w.disarm() || !sock.writeBy.IsZero() {
		t.Error("the writes are cut an hour early")
	}
	w.fire()
	if !sock.writeBy.IsZero() {
		t.Error("the writes are cut once disarmed")
	}
}

// The timer behind a cut is moved as little as it can be: whatever it was
// set for before, the cut comes when it is due.
func TestACutComesWhenItIsDue(t *testing.T) {
	for name, before := range map[string]func(w *writeCutter){
		"armed for later before":  func(w *writeCutter) { w.arm(time.Now().Add(time.Hour)); w.disarm() },
		"armed for sooner before": func(w *writeCutter) { w.arm(time.Now().Add(time.Second)); w.disarm() },
		"gone off disarmed":       func(w *writeCutter) { w.arm(time.Now().Add(time.Second)); w.disarm(); time.Sleep(2 * time.Second) },
		"finished":                func(w *writeCutter) { w.arm(time.Now().Add(time.Second)); w.disarm(); w.finish() },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := writeCutter{c: &writeDeadlineConn{}}
				defer w.finish()
				before(&w)
				cutBy := func(d time.Duration) bool {
					w.arm(time.Now().Add(3 * time.Second))
					time.Sleep(d)
					return w.disarm()
				}
				if cutBy(2 * time.Second) {
					t.Error("cut a second early")
				}
				if !cutBy(4 * time.Second) {
					t.Error("not cut a second late")
				}
				if cutBy(2 * time.Second) {
					t.Error("the cut before is told again")
				}
			})
		})
	}
}

// A body its caller still reads as the stream of Requests ends is bounded as
// it was, and the read that ends it leaves no timer behind.
func TestABodyReadPastTheStreamIsNotHeld(t *testing.T) {
	const timeout = 2 * time.Second
	synctest.Test(t, func(t *testing.T) {
		k, server := dialKeyUpdater(t)
		c := borrow(server).(*borrowedConn)
		read := make(chan struct{})
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			(&h1Conn{conn: c, cfg: Config{ReadTimeout: timeout}.mustResolve(), borrowed: true}).stream(func(b sluice.Batch[Request]) bool {
				go func() {
					defer close(read)
					_, _ = b.Items[0].ReadAll(nil, 1000)
				}()
				synctest.Wait() // the read is under way
				return false
			})
		}()
		k.data("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc")
		<-ended
		k.updateUnread()
		select {
		case <-read:
		case <-time.After(5 * timeout):
			t.Errorf("the body is still read after %v", 5*timeout)
			_ = k.raw.Close()
			<-read
		}
		if c.late.timer == nil || c.late.timer.Stop() {
			t.Error("the timer was never set, or is still to go off")
		}
	})
}

// Closing a connection leaves nothing that goes on cutting its writes.
func TestAClosedConnectionIsCutNoMore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = client.Close() }()
		c := &writeDeadlineConn{Conn: server}
		closeConn(c)
		time.Sleep(2 * closeTimeout)
		synctest.Wait()
		if !c.writeBy.IsZero() {
			t.Error("the writes of a closed connection are still cut")
		}
	})
}

// Once the stream of Requests has ended, no timer holds the connection.
func TestRequestsLeavesNoTimerBehind(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	c := borrow(server).(*borrowedConn)
	// The read times out, long before its timer is due.
	(&h1Conn{conn: c, cfg: Config{ReadTimeout: 10 * time.Millisecond}.mustResolve(), borrowed: true}).stream(func(sluice.Batch[Request]) bool { return true })
	if c.late.timer == nil || c.late.timer.Stop() {
		t.Error("the timer was never set, or is still to go off")
	}
}

// The 100 (Continue) that Requests writes on a TCP connection leaves no
// deadline there either: a caller that sets none answers a body that came
// more than WriteTimeout later.
func TestAContinueOfRequestsDoesNotFailTheResponse(t *testing.T) {
	const timeout = 100 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	answered := make(chan error, 1)
	go func() {
		Requests(c, Config{WriteTimeout: timeout, BodyDelivery: BodyWhole}).Stream()(func(sluice.Batch[Request]) bool {
			_, err := c.Write([]byte("HTTP/1.1 204 No Content\r\n\r\n"))
			answered <- err
			return false
		})
	}()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := client.Write([]byte("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nExpect: 100-continue\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, make([]byte, len("HTTP/1.1 100 Continue\r\n\r\n"))); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * timeout)
	if _, err := client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := <-answered; err != nil {
		t.Errorf("the caller's response: %v", err)
	}
}

// The 100 (Continue) that Requests writes leaves no deadline on the caller's
// connection: a key update longer than WriteTimeout after it is answered, and
// the caller's response follows.
func TestKeyUpdateAfterAContinueOfRequestsIsAnswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = time.Second
		k, c := dialKeyUpdater(t)
		defer func() { _ = k.raw.Close() }()
		go func() {
			Requests(c, Config{ReadTimeout: 10 * timeout, WriteTimeout: timeout, BodyDelivery: BodyWhole}).Stream()(func(sluice.Batch[Request]) bool {
				_, _ = c.Write([]byte("HTTP/1.1 204 No Content\r\n\r\n"))
				return false
			})
		}()
		k.sending.Go(func() {
			k.data("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nExpect: 100-continue\r\n\r\n")
			time.Sleep(3 * timeout)
			k.update()
			k.data("x")
		})
		k.readUntil("204 No Content")
	})
}

// A forced stop closes a connection whose read is writing to a peer that
// does not read, in the time a close_notify is given: the Close of crypto/tls
// waits for the lock that write holds. On the real clock, a mutex stopping a
// synctest bubble's; the timeouts are far past what the test waits.
func TestForcedStopIsNotHeldByAnUnreadKeyUpdate(t *testing.T) {
	const bound = closeTimeout + 4*time.Second
	cfg := Config{ReadTimeout: time.Minute, WriteTimeout: time.Minute, IdleTimeout: time.Minute, Logger: discardLogger()}
	ends := func(t *testing.T, what string, done <-chan struct{}) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(bound):
			t.Errorf("%s still waits after %v", what, bound)
		}
	}
	// The tls.Conn as a listener may hand it over: itself, in a wrapper that
	// keeps its methods, in one that keeps those of net.Conn alone, as a
	// listener that limits its connections does.
	for wrapper, wrap := range map[string]func(net.Conn) net.Conn{
		"tls.Conn":         func(c net.Conn) net.Conn { return c },
		"embeds *tls.Conn": func(c net.Conn) net.Conn { return struct{ *tls.Conn }{c.(*tls.Conn)} },
		"embeds net.Conn":  func(c net.Conn) net.Conn { return struct{ net.Conn }{c} },
	} {
		t.Run("Server.Close/"+wrapper, func(t *testing.T) {
			t.Parallel()
			k, c := dialKeyUpdater(t)
			srv, _ := servePipe(cfg, wrap(c), func(ctx context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
				<-ctx.Done() // starts the watch
				return echoTarget(ctx, b)
			})
			k.data("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
			k.updateUnread()
			done := make(chan struct{})
			go func() { defer close(done); _ = srv.Close() }()
			ends(t, "Server.Close", done)
		})
		t.Run("Server.Close, a body to EOF/"+wrapper, func(t *testing.T) {
			t.Parallel()
			k, c := dialKeyUpdater(t)
			srv, _ := servePipe(cfg, wrap(c), func(ctx context.Context, _ sluice.Batch[Request]) sluice.Batch[Response] {
				return sluice.Batch[Response]{Items: []Response{{Stream: func(yield func(sluice.Batch[[]byte]) bool) {
					if yield(sluice.Batch[[]byte]{Items: [][]byte{[]byte("first")}}) {
						<-ctx.Done()
					}
				}}}}
			})
			k.data("GET / HTTP/1.0\r\n\r\n")
			k.readUntil("first")
			k.updateUnread()
			done := make(chan struct{})
			go func() { defer close(done); _ = srv.Close() }()
			ends(t, "Server.Close", done)
		})
	}
	t.Run("the drain of an idle connection", func(t *testing.T) {
		t.Parallel()
		k, c := dialKeyUpdater(t)
		srv, _ := servePipe(cfg, c, echoTarget)
		k.data("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		k.response(bufio.NewReader(k.tls), "the response before the rest")
		k.updateUnread()
		ctx, cancel := context.WithTimeout(t.Context(), bound)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown left the idle connection open for %v: %v", bound, err)
		}
	})
	t.Run("the grace of ServeH2Conn", func(t *testing.T) {
		t.Parallel()
		k, c := dialKeyUpdater(t)
		cfg := cfg
		cfg.ShutdownGrace = 500 * time.Millisecond
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() { defer close(done); _ = ServeH2Conn(ctx, c, cfg, echoTarget) }()
		k.sending.Go(func() { k.data(Preface + "\x00\x00\x00\x04\x00\x00\x00\x00\x00") })
		k.readUntil("\x00\x00\x00\x04\x01\x00\x00\x00\x00") // the acknowledgement of the client's SETTINGS
		k.sending.Wait()
		cancel()
		k.readUntil(drainPing) // past which the drain writes nothing more
		k.updateUnread()
		ends(t, "ServeH2Conn, past its grace,", done)
	})
}

// heldConn is a connection whose Close waits for a write another goroutine
// has under way, which only a write deadline in the past ends.
type heldConn struct {
	net.Conn
	once sync.Once
	cut  chan struct{}
}

func (c *heldConn) SetWriteDeadline(t time.Time) error {
	if t.Before(time.Now()) {
		c.once.Do(func() { close(c.cut) })
	}
	return nil
}

func (c *heldConn) Close() error {
	<-c.cut
	return nil
}

// The HTTP/2 writer closes the connection when a write fails, holding the
// lock every handler's answer takes: a key update answered between the two
// does not keep it there.
func TestAFailedHTTP2WriteIsNotHeldByTheClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &heldConn{cut: make(chan struct{})}
		w := newH2Writer(newPrefixConn(c, Config{}.mustResolve()), Config{}.mustResolve())
		done := make(chan struct{})
		go func() {
			defer close(done)
			w.mu.Lock()
			defer w.mu.Unlock()
			w.setErr(io.ErrClosedPipe)
		}()
		select {
		case <-done:
		case <-time.After(2 * closeTimeout):
			t.Errorf("the writer still waits for the close after %v", 2*closeTimeout)
			_ = c.SetWriteDeadline(time.Unix(1, 0))
		}
	})
}

// writeDeadlineConn remembers the write deadline in force.
type writeDeadlineConn struct {
	net.Conn
	writeBy time.Time
}

func (c *writeDeadlineConn) SetReadDeadline(t time.Time) error {
	if c.Conn == nil {
		return nil
	}
	return c.Conn.SetReadDeadline(t)
}
func (c *writeDeadlineConn) SetWriteDeadline(t time.Time) error { c.writeBy = t; return nil }
func (c *writeDeadlineConn) Write(p []byte) (int, error)        { return len(p), nil }

// A read armed while a write is under way leaves the write its deadline,
// nearer or further than its own, and has the write side once it ends.
func TestAReadDoesNotMoveTheDeadlineOfAWriteUnderWay(t *testing.T) {
	var sock writeDeadlineConn
	c := newPrefixConn(&sock, Config{}.mustResolve())
	write := time.Now().Add(time.Minute)
	for _, read := range []time.Time{write.Add(-time.Second), write.Add(time.Second), {}} {
		if err := c.SetWriteDeadline(write); err != nil {
			t.Fatal(err)
		}
		if err := c.SetReadDeadline(read); err != nil {
			t.Fatal(err)
		}
		if !sock.writeBy.Equal(write) {
			t.Errorf("read armed for %v: the write under way is now due at %v, want %v", read, sock.writeBy, write)
		}
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if !sock.writeBy.Equal(read) {
			t.Errorf("the write over, the read's own writes are due at %v, want %v", sock.writeBy, read)
		}
	}
}

// Where a read's deadline may be one stream's, what the read writes keeps
// WriteTimeout: cut with the read, it would end the whole connection.
func TestAStreamsDeadlineDoesNotCutWhatTheReadWrites(t *testing.T) {
	var sock writeDeadlineConn
	c := newPrefixConn(&sock, Config{WriteTimeout: time.Minute}.mustResolve())
	c.outlived = true
	now := time.Now()
	if err := c.SetReadDeadline(now); err != nil {
		t.Fatal(err)
	}
	if sock.writeBy.Before(now.Add(time.Minute)) {
		t.Errorf("a read due now gives its writes %v, want WriteTimeout, a minute", sock.writeBy.Sub(now))
	}
}

// Of two writes that overlap, the first to end leaves the other its deadline:
// the read has the write side once both are over.
func TestAReadWaitsForEveryWriteUnderWay(t *testing.T) {
	var sock writeDeadlineConn
	c := newPrefixConn(&sock, Config{}.mustResolve())
	write := time.Now().Add(time.Minute)
	read := write.Add(time.Minute)
	for range 2 {
		if err := c.SetWriteDeadline(write); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.SetReadDeadline(read); err != nil {
		t.Fatal(err)
	}
	for _, want := range []time.Time{write, read} {
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if !sock.writeBy.Equal(want) {
			t.Errorf("a write over, the write side is due at %v, want %v", sock.writeBy, want)
		}
	}
}

// refusingConn refuses a write deadline, as a closed socket does.
type refusingConn struct{ writeDeadlineConn }

func (c *refusingConn) SetWriteDeadline(time.Time) error { return net.ErrClosed }

// A write deadline the socket refuses is reported, the write it was for
// having no bound.
func TestARefusedWriteDeadlineIsReported(t *testing.T) {
	c := newPrefixConn(&refusingConn{}, Config{}.mustResolve())
	if err := c.SetWriteDeadline(time.Now().Add(time.Minute)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the socket refused the deadline with %v, the caller got %v", net.ErrClosed, err)
	}
}

// A read with no deadline gives what it writes none, on HTTP/2 as elsewhere.
func TestAReadWithNoDeadlineGivesItsWritesNone(t *testing.T) {
	sock := writeDeadlineConn{writeBy: time.Now()}
	c := newPrefixConn(&sock, Config{WriteTimeout: time.Minute}.mustResolve())
	c.outlived = true
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if !sock.writeBy.IsZero() {
		t.Errorf("a read with no deadline gives its writes %v, want none", time.Until(sock.writeBy))
	}
}
