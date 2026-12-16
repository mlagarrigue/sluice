package nats

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// permissionServer is a server whose user may not publish on "denied.>" nor,
// when noInbox is set, subscribe to its own inbox. What it refuses it answers
// as nats-server does: one -ERR per refused operation, in the order it reads
// them, the connection kept. It stores every other message that has a reply
// subject, and acknowledges it after the PONG of the PING that follows, as a
// stream does, whose acknowledgement waits for the storage. "mapped.>" is a
// subject the account maps to "denied.target": the refusal names that one.
type permissionServer struct {
	noInbox bool

	mu    sync.Mutex
	lines []string
}

// sent returns the control lines received so far that begin with verb.
func (s *permissionServer) sent(verb string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, l := range s.lines {
		if strings.HasPrefix(l, verb+" ") {
			out = append(out, l)
		}
	}
	return out
}

func (s *permissionServer) dial(t *testing.T) DialFunc {
	t.Helper()
	return func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = server.Close() })
		out := make(chan string, 256)
		go func() { // the writer, apart: net.Pipe has no buffer
			for m := range out {
				if _, err := server.Write([]byte(m)); err != nil {
					return
				}
			}
		}()
		go func() {
			defer close(out)
			out <- "INFO {\"headers\":true,\"max_payload\":1048576}\r\n"
			s.serve(bufio.NewReader(server), out)
		}()
		return client, nil
	}
}

func (s *permissionServer) serve(br *bufio.Reader, out chan<- string) {
	sids := map[string]string{} // inbox, without its wildcard -> sid
	var acks []string
	seq := 0
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		s.mu.Lock()
		s.lines = append(s.lines, line)
		s.mu.Unlock()
		f := strings.Fields(line)
		switch f[0] {
		case "PING":
			out <- "PONG\r\n"
			for _, a := range acks {
				out <- a
			}
			acks = nil
		case "SUB":
			if s.noInbox {
				out <- fmt.Sprintf("-ERR 'Permissions Violation for Subscription to %q'\r\n", f[1])
				continue
			}
			sids[strings.TrimSuffix(f[1], "*")] = f[2]
		case "PUB":
			n, _ := strconv.Atoi(f[len(f)-1])
			if _, err := io.CopyN(io.Discard, br, int64(n)+2); err != nil {
				return
			}
			subject := f[1]
			if strings.HasPrefix(subject, "mapped.") {
				subject = "denied.target"
			}
			if strings.HasPrefix(subject, "denied.") {
				out <- fmt.Sprintf("-ERR 'Permissions Violation for Publish to %q'\r\n", subject)
				continue
			}
			if len(f) != 4 {
				continue
			}
			for inbox, sid := range sids {
				if strings.HasPrefix(f[2], inbox) {
					seq++
					ack := fmt.Sprintf(`{"stream":"ORDERS","seq":%d}`, seq)
					acks = append(acks, fmt.Sprintf("MSG %s %s %d\r\n%s\r\n", f[2], sid, len(ack), ack))
				}
			}
		}
	}
}

func connectTo(t *testing.T, dial DialFunc) (context.Context, *Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second) // a guard, not a measure
	t.Cleanup(cancel)
	c, err := Connect(ctx, dial, Config{})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return ctx, c
}

func batchOf(subjects ...string) []Outbound {
	msgs := make([]Outbound, len(subjects))
	for i, s := range subjects {
		msgs[i] = Outbound{Subject: s, Data: []byte("x")}
	}
	return msgs
}

// wantEnded checks that the first subscription was ended by an UNSUB without
// a count: the one sent with it waits for replies that will never come. The
// UNSUB is written without an answer to wait for, so a round trip comes first.
func (s *permissionServer) wantEnded(ctx context.Context, t *testing.T, c *Conn) {
	t.Helper()
	_, _ = c.PublishAcked(ctx, batchOf("orders.after"))
	sid := strings.Fields(s.sent("SUB")[0])[2]
	if !slices.Contains(s.sent("UNSUB"), "UNSUB "+sid) {
		t.Errorf("the subscription %s of the call was left on the server: it received %q", sid, s.sent("UNSUB"))
	}
}

// A message the server refuses to publish, which it survives, is one
// message's failure: PublishAcked returned a nil slice for the whole batch,
// threw away the acknowledgements of the messages stored, and left its
// subscription on the server.
func TestARefusedMessageIsReportedInItsPlace(t *testing.T) {
	srv := &permissionServer{}
	ctx, c := connectTo(t, srv.dial(t))
	// denied.b twice, and a subject the refusal does not name.
	acks, err := c.PublishAcked(ctx, batchOf("orders.a", "denied.b", "orders.c", "mapped.d", "denied.b"))
	if len(acks) != 5 {
		t.Fatalf("PublishAcked = %+v, %v; want the outcome of each of the 5 messages", acks, err)
	}
	var refused *Error
	if !errors.As(err, &refused) || errors.Is(err, ErrConnBroken) || !strings.Contains(err.Error(), "3 of 5 messages not stored; message 1:") {
		t.Errorf("the error is %v, want an *Error on a live connection, 3 of 5 not stored, message 1 first", err)
	}
	for i, want := range []string{"", `"denied.b"`, "", `"denied.target"`, `"denied.b"`} {
		switch a := acks[i]; {
		case want == "" && (a.Err != nil || a.Stream != "ORDERS"):
			t.Errorf("message %d: %+v, want it stored", i, a)
		case want != "" && (!errors.As(a.Err, &refused) || !strings.Contains(refused.Message, want)):
			t.Errorf("message %d: %+v, want the refusal naming %s", i, a, want)
		}
	}
	if acks, err := c.PublishAcked(ctx, batchOf("orders.e")); err != nil || acks[0].Sequence != 3 {
		t.Errorf("the next call: %+v, %v; want the third message stored", acks, err)
	}
	srv.wantEnded(ctx, t, c)
}

// A refusal left by an earlier Publish, which reads nothing, is reported by
// the next call that reads, and not as the failure of what that call sent.
func TestTheRefusalOfAnEarlierPublishIsNotTheNextCalls(t *testing.T) {
	srv := &permissionServer{}
	ctx, c := connectTo(t, srv.dial(t))
	var refused *Error

	if err := c.Publish(ctx, batchOf("denied.b", "denied.c")); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	acks, err := c.PublishAcked(ctx, batchOf("denied.b", "orders.a"))
	if len(acks) != 2 || acks[0].Err == nil || acks[1].Err != nil {
		t.Fatalf("PublishAcked = %+v, %v; want message 0 refused and message 1 stored", acks, err)
	}
	if !strings.Contains(err.Error(), "1 of 2 messages not stored") || !strings.Contains(err.Error(), "an earlier call sent, 2 in all") {
		t.Errorf("the error is %q, want this batch's refusal and the two of the earlier call", err)
	}

	if err := c.Publish(ctx, batchOf("denied.d")); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	m, err := c.Request(ctx, "orders.get", nil)
	if len(m.Data) == 0 {
		t.Errorf("Request = %+v, %v; want its reply", m, err)
	}
	if !errors.As(err, &refused) || !strings.Contains(refused.Message, `"denied.d"`) {
		t.Errorf("Request's error is %v, want the refusal of the earlier denied.d", err)
	}
	if _, err := c.Request(ctx, "orders.get", nil); err != nil {
		t.Errorf("the next Request: %v, want no error left", err)
	}
}

// A call reads both its PONGs before it returns, even when the refusals it has
// already account for every message. One left unread is taken by the next call
// for the PONG that opens its own window, and a refusal left by a Publish in
// between then lands on a message that was stored.
func TestARefusedCallLeavesTheConnectionInStep(t *testing.T) {
	srv := &permissionServer{}
	ctx, c := connectTo(t, srv.dial(t))
	if _, err := c.PublishAcked(ctx, batchOf("denied.a")); err == nil {
		t.Fatal("PublishAcked on a refused subject returned no error")
	}
	if err := c.Publish(ctx, batchOf("denied.b")); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	acks, err := c.PublishAcked(ctx, batchOf("orders.a"))
	if len(acks) != 1 || acks[0].Err != nil || acks[0].Stream != "ORDERS" {
		t.Errorf("PublishAcked = %+v, %v; want orders.a stored, the refusal being denied.b's", acks, err)
	}
}

// Without its subscription a call can receive no reply: nothing is known of
// the messages, and the connection is kept.
func TestARefusedReplySubscriptionEndsTheCall(t *testing.T) {
	for name, call := range map[string]func(context.Context, *Conn) error{
		"PublishAcked": func(ctx context.Context, c *Conn) error {
			acks, err := c.PublishAcked(ctx, batchOf("orders.a", "denied.b"))
			if acks != nil {
				t.Errorf("PublishAcked = %+v, want a nil slice", acks)
			}
			return err
		},
		"Request": func(ctx context.Context, c *Conn) error {
			_, err := c.Request(ctx, "orders.get", nil)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := &permissionServer{noInbox: true}
			ctx, c := connectTo(t, srv.dial(t))
			for range 2 { // the second finds the connection in step
				var refused *Error
				err := call(ctx, c)
				if !errors.As(err, &refused) || !strings.Contains(refused.Message, "Subscription") || errors.Is(err, ErrConnBroken) {
					t.Fatalf("the call returned %v, want the *Error of its subscription on a live connection", err)
				}
			}
			srv.wantEnded(ctx, t, c)
		})
	}
}

func TestARefusedRequestEndsItsSubscription(t *testing.T) {
	srv := &permissionServer{}
	ctx, c := connectTo(t, srv.dial(t))
	var refused *Error
	if _, err := c.Request(ctx, "denied.get", nil); !errors.As(err, &refused) || errors.Is(err, ErrConnBroken) {
		t.Errorf("Request on a refused subject: %v, want an *Error on a live connection", err)
	}
	if m, err := c.Request(ctx, "orders.get", nil); err != nil || len(m.Data) == 0 {
		t.Errorf("the next Request: %+v, %v; want its reply", m, err)
	}
	srv.wantEnded(ctx, t, c)
}

// lateConn ends its caller's context as the PONG that settles a call is read:
// Read returns it once the deadline of that end is set.
type lateConn struct {
	net.Conn
	cancel context.CancelFunc // nil until armed
	pongs  int
	past   chan struct{}
}

func (c *lateConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.cancel != nil {
		if c.pongs += strings.Count(string(p[:n]), "PONG"); c.pongs == 2 {
			c.cancel()
			<-c.past
			c.cancel = nil
		}
	}
	return n, err
}

func (c *lateConn) SetDeadline(t time.Time) error {
	err := c.Conn.SetDeadline(t)
	if !t.IsZero() && t.Before(time.Now()) {
		close(c.past)
	}
	return err
}

// The context of a refused call ends once its outcome is known: the
// connection is kept, as for any refusal. The call still had its UNSUB to
// write, under a deadline already past, and that broke the connection.
func TestARefusedCallWhoseContextEndsLastKeepsTheConnection(t *testing.T) {
	srv := &permissionServer{}
	dial := srv.dial(t)
	nc := &lateConn{past: make(chan struct{})}
	outer, c := connectTo(t, func(ctx context.Context) (net.Conn, error) {
		var err error
		nc.Conn, err = dial(ctx)
		return nc, err
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	nc.cancel = cancel
	var refused *Error
	acks, err := c.PublishAcked(ctx, batchOf("denied.a"))
	if len(acks) != 1 || !errors.As(err, &refused) {
		t.Fatalf("PublishAcked = %+v, %v; want the refusal of its message", acks, err)
	}
	if ctx.Err() == nil {
		t.Fatal("setup: the context did not end within the call")
	}
	if acks, err := c.PublishAcked(outer, batchOf("orders.a")); err != nil || acks[0].Stream != "ORDERS" {
		t.Errorf("the next call: %+v, %v; want its message stored", acks, err)
	}
	srv.wantEnded(outer, t, c)
}
