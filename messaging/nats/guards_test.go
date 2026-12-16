package nats

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// outsideBatchServer opens with INFO, answers PING, and answers the SUB of a
// PublishAcked with one message on an index of its inbox no message of the
// batch has: "<inbox>5" for a batch of one.
func outsideBatchServer(t *testing.T) DialFunc {
	t.Helper()
	return func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = server.Close() })
		out := make(chan string, 16)
		go func() { // the writer, apart: net.Pipe has no buffer
			for s := range out {
				if _, err := server.Write([]byte(s)); err != nil {
					return
				}
			}
		}()
		go func() {
			defer close(out)
			out <- "INFO {\"headers\":true,\"max_payload\":1048576}\r\n"
			br := bufio.NewReader(server)
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				f := strings.Fields(line)
				switch {
				case len(f) > 0 && f[0] == "PING":
					out <- "PONG\r\n"
				case len(f) == 3 && f[0] == "SUB" && strings.HasSuffix(f[1], "*"):
					// SUB <inbox>* <sid>
					out <- "MSG " + strings.TrimSuffix(f[1], "*") + "5 " + f[2] + " 0\r\n\r\n"
				}
			}
		}()
		return client, nil
	}
}

// A reply to a PublishAcked on an index outside the batch is ErrProtocol and a
// broken connection, not an index out of range (the architecture's S2: no
// panic crosses a public boundary while data flows). The index comes from the
// reply's subject, which the server writes, or any client publishing on the
// inbox; no test ran PublishAcked past its refusal of an oversized message,
// and the guard could go without the suite noticing.
func TestAPublishReplyOutsideTheBatchIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second) // a guard, not a measure
	defer cancel()
	c, err := Connect(ctx, outsideBatchServer(t), Config{})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer func() { _ = c.Close() }()

	_, err = c.PublishAcked(ctx, []Outbound{{Subject: "orders.new", Data: []byte("x")}})
	if !errors.Is(err, ErrProtocol) || !errors.Is(err, ErrConnBroken) {
		t.Errorf("a reply on index 5 of a batch of one: %v, want ErrProtocol and ErrConnBroken", err)
	}
}

// silentServer opens with INFO and answers PING; it reads everything else
// and answers none of it.
func silentServer(t *testing.T) DialFunc {
	t.Helper()
	return func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = server.Close() })
		go func() {
			_, _ = server.Write([]byte("INFO {\"headers\":true,\"max_payload\":1048576}\r\n"))
			br := bufio.NewReader(server)
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if strings.HasPrefix(line, "PING") {
					_, _ = server.Write([]byte("PONG\r\n"))
				}
			}
		}()
		return client, nil
	}
}

// Request and PublishAcked against a server that stops answering end with
// their context, deadline or cancellation, and break the connection (the
// architecture's S5: the connectors are bounded by the caller's context). No
// NATS call was run against a silent server, and the bound each takes from
// its context could go without the suite noticing.
func TestACallToASilentServerEndsWithItsContext(t *testing.T) {
	calls := map[string]func(context.Context, *Conn) error{
		"Request": func(ctx context.Context, c *Conn) error {
			_, err := c.Request(ctx, "orders.get", []byte("x"))
			return err
		},
		"PublishAcked": func(ctx context.Context, c *Conn) error {
			_, err := c.PublishAcked(ctx, []Outbound{{Subject: "orders.new", Data: []byte("x")}})
			return err
		},
	}
	for name, call := range calls {
		for _, how := range []string{"deadline", "cancel"} {
			c, err := Connect(t.Context(), silentServer(t), Config{})
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			var ctx context.Context
			var cancel context.CancelFunc
			want := context.DeadlineExceeded
			if how == "deadline" {
				ctx, cancel = context.WithTimeout(t.Context(), 100*time.Millisecond)
			} else {
				ctx, cancel = context.WithCancel(t.Context())
				time.AfterFunc(100*time.Millisecond, cancel)
				want = context.Canceled
			}
			done := make(chan error, 1)
			go func() { done <- call(ctx, c) }()
			select {
			case err := <-done:
				if !errors.Is(err, want) || !errors.Is(err, ErrConnBroken) {
					t.Errorf("%s, %s: %v, want %v and ErrConnBroken", name, how, err, want)
				}
			case <-time.After(10 * time.Second): // a guard, not a measure
				t.Errorf("%s, %s: the call outlived its context by ten seconds: nothing bounds it", name, how)
				_ = c.nc.Close() // release the call
				<-done
			}
			cancel()
			_ = c.Close()
		}
	}
}

// A pull batch is bounded in bytes as well as in messages, and the
// documentation gives its memory with the defaults: 64 MiB, which holds one
// message of the default MaxPayloadBytes with the subjects the server counts
// beside it. A default that moves moves the figure, and this says so.
func TestTheDefaultPullHoldsAtMost64MiB(t *testing.T) {
	c := &Conn{r: reader{maxPayload: DefaultMaxPayloadBytes}}
	k := &Consumer{c: c}
	if got := k.pullMaxBytes(); got != 64<<20 {
		t.Errorf("a pull at the default MaxPayloadBytes asks for %d bytes, the documentation says 64 MiB", got)
	}
	if DefaultMaxPayloadBytes+maxControlLine > pullMinMaxBytes {
		t.Errorf("one default-sized message and its subjects (%d bytes) no longer fit the %d a pull asks for", DefaultMaxPayloadBytes+maxControlLine, pullMinMaxBytes)
	}
}

// Connect ends with its context against a server that accepts the connection
// and says nothing, before its INFO or after it, in the PONG's place.
func TestConnectToASilentServerEndsWithItsContext(t *testing.T) {
	for name, info := range map[string]string{
		"before INFO": "",
		"after INFO":  "INFO {\"headers\":true,\"max_payload\":1048576}\r\n",
	} {
		// Both ends: the deadline set to read the INFO stays on the socket, and
		// alone would hide a handshake that does not see a cancellation.
		for _, how := range []string{"deadline", "cancel"} {
			t.Run(name+", "+how, func(t *testing.T) {
				client, server := net.Pipe()
				defer server.Close()
				ctx, cancel := context.WithCancel(t.Context())
				if how == "deadline" {
					ctx, cancel = context.WithTimeout(t.Context(), 100*time.Millisecond)
				}
				defer cancel()
				go func() {
					_, _ = io.WriteString(server, info)
					if info != "" {
						_, _ = server.Read(make([]byte, 4096)) // CONNECT and PING
					}
					if how == "cancel" {
						cancel()
					}
					_, _ = io.Copy(io.Discard, server)
				}()
				done := make(chan error, 1)
				go func() {
					_, err := Connect(ctx, func(context.Context) (net.Conn, error) { return client, nil }, Config{})
					done <- err
				}()
				select {
				case err := <-done:
					var ne net.Error
					if !errors.As(err, &ne) || !ne.Timeout() {
						t.Errorf("Connect returned %v, want a timeout", err)
					}
				case <-time.After(5 * time.Second): // a guard, not a measure
					t.Error("Connect outlived its context by five seconds: nothing bounds the handshake")
					_ = client.Close() // release the call
					<-done
				}
			})
		}
	}
}

// Bytes that follow the INFO in clear, before the TLS handshake, are refused:
// nothing the server sends belongs there, and whoever sits between the two
// could have added them.
func TestBytesBeforeTheTLSHandshakeAreRefused(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		// One write, so that the PING is in the client's buffer with the INFO.
		_, _ = io.WriteString(server, "INFO {\"headers\":true,\"tls_available\":true}\r\nPING\r\n")
		_, _ = io.Copy(io.Discard, server)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := Connect(ctx, func(context.Context) (net.Conn, error) { return client, nil },
		Config{TLS: &tls.Config{ServerName: "x", MinVersion: tls.VersionTLS12}})
	if !errors.Is(err, ErrProtocol) {
		t.Errorf("Connect with a PING behind the INFO: %v, want ErrProtocol", err)
	}
}

// The size a MSG or an HMSG announces is compared with MaxPayloadBytes before
// anything is allocated or read for it. The body is absent here: a check made
// after the read reports the missing bytes, and one made after the
// allocation shows in the bytes allocated.
func TestAMessagePastTheBoundIsRefusedBeforeItsAllocation(t *testing.T) {
	const announced = 64 << 20
	for _, line := range []string{"MSG a 1 ", "HMSG a 1 12 "} {
		r := reader{br: bufio.NewReader(strings.NewReader(line + strconv.Itoa(announced) + "\r\n")), maxPayload: 64}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := r.read()
		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrTooLarge) {
			t.Errorf("%q of %d bytes under a bound of 64, without its body: %v, want ErrTooLarge", line, announced, err)
		}
		if n := after.TotalAlloc - before.TotalAlloc; n >= announced {
			t.Errorf("%q: %d bytes allocated for a message that is refused", line, n)
		}
	}
}

// The text of an error repeats a bounded part of what the server sent, whose
// length is the server's choice up to MaxPayloadBytes: the text goes to logs.
// The typed errors keep the whole in their fields.
func TestAnErrorsTextRepeatsABoundedPartOfTheServersBytes(t *testing.T) {
	long := strings.Repeat("9", 2<<20)
	for name, err := range map[string]error{
		"no stream":      pubAck(op{data: []byte(`{"x":"` + long + `"}`)}).Err,
		"not a sequence": pubAck(op{data: []byte(`{"seq":` + long + `}`)}).Err,
		"API error":      pubAck(op{data: []byte(`{"error":{"description":"` + long + `"}}`)}).Err,
		"status":         pubAck(op{header: []byte("NATS/1.0 503 " + long + "\r\n\r\n")}).Err,
		"-ERR":           &Error{Message: long},
	} {
		if err == nil {
			t.Errorf("%s: no error", name)
		} else if n := len(err.Error()); n > 4096 {
			t.Errorf("%s: an error text of %d bytes", name, n)
		}
	}
	for _, line := range []string{long[:60000], "MSG a 1 " + long[:60000]} {
		r := reader{br: bufio.NewReader(strings.NewReader(line + "\r\n")), maxPayload: 64}
		if _, err := r.read(); !errors.Is(err, ErrProtocol) || len(err.Error()) > 4096 {
			t.Errorf("a line of %d bytes: an error text of %d bytes, want ErrProtocol and a bounded one", len(line), len(err.Error()))
		}
	}
}

// Expires at the largest Duration, the way to write "no limit": the margin
// added to it wrapped, the pull's deadline was in the past, and the stream
// ended in an error, the connection broken.
func TestTheLargestExpiresDoesNotWrap(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var pulls atomic.Int64
	_, c := connectTo(t, pullServer(t, func(w net.Conn, _ int, sid, inbox string) {
		pulls.Add(1)
		cancel()
		hdr := "NATS/1.0 404 No Messages\r\n\r\n"
		_, _ = fmt.Fprintf(w, "HMSG %s %s %d %d\r\n%s\r\n", inbox, sid, len(hdr), len(hdr), hdr)
	}))
	k, err := c.Consume(ConsumerConfig{Stream: "S", Consumer: "C", Expires: math.MaxInt64})
	if err != nil {
		t.Fatal(err)
	}
	src := k.Messages(ctx)
	for range src.Stream() {
		t.Error("a batch from a server without messages")
	}
	if err := src.Err(); err != nil || pulls.Load() == 0 {
		t.Errorf("Err() = %v after %d pulls, want nil and at least one", err, pulls.Load())
	}
}
