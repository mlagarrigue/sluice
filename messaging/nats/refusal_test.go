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
	"sync/atomic"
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
// Nobody answers on "nobody.>": the reply is the 503 of no responders. On
// "last.>" the server sends the replies it holds and goes away; on "fatal.>"
// it goes away after an -ERR.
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
			defer func() { _ = server.Close() }()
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
			if strings.HasPrefix(subject, "fatal.") {
				out <- "-ERR 'User Authentication Expired'\r\n"
				return
			}
			if len(f) != 4 {
				continue
			}
			for inbox, sid := range sids {
				if !strings.HasPrefix(f[2], inbox) {
					continue
				}
				if strings.HasPrefix(subject, "nobody.") {
					const hdr = "NATS/1.0 503\r\n\r\n"
					acks = append(acks, fmt.Sprintf("HMSG %s %s %d %d\r\n%s\r\n", f[2], sid, len(hdr), len(hdr), hdr))
					continue
				}
				seq++
				ack := fmt.Sprintf(`{"stream":"ORDERS","seq":%d}`, seq)
				acks = append(acks, fmt.Sprintf("MSG %s %s %d\r\n%s\r\n", f[2], sid, len(ack), ack))
				if strings.HasPrefix(subject, "last.") {
					for _, a := range acks {
						out <- a
					}
					return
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

// An error that is the only one of its call is returned as it is, not joined:
// a caller may tell it by a type assertion or by comparing it, which a joined
// error defeats without a word from the compiler.
func TestAnErrorAloneIsReturnedAsItIs(t *testing.T) {
	request := func(subject string) func(context.Context, *Conn) error {
		return func(ctx context.Context, c *Conn) error {
			_, err := c.Request(ctx, subject, nil)
			return err
		}
	}
	publish := func(ctx context.Context, c *Conn) error {
		_, err := c.PublishAcked(ctx, batchOf("orders.a"))
		return err
	}
	//nolint:errorlint // the assertion a caller may write is what is tested
	isStatus := func(err error) bool { se, ok := err.(*StatusError); return ok && se.Code == 503 }
	//nolint:errorlint // likewise
	isError := func(err error) bool { _, ok := err.(*Error); return ok }
	//nolint:errorlint // likewise
	isCanceled := func(err error) bool { return err == context.Canceled }
	for name, tc := range map[string]struct {
		noInbox, ended bool
		call           func(context.Context, *Conn) error
		itself         func(error) bool
	}{
		"Request, no responders":             {call: request("nobody.home"), itself: isStatus},
		"Request, subject refused":           {call: request("denied.get"), itself: isError},
		"Request, subscription refused":      {noInbox: true, call: request("orders.get"), itself: isError},
		"Request, context ended before":      {ended: true, call: request("orders.get"), itself: isCanceled},
		"PublishAcked, subscription refused": {noInbox: true, call: publish, itself: isError},
		"PublishAcked, context ended before": {ended: true, call: publish, itself: isCanceled},
	} {
		t.Run(name, func(t *testing.T) {
			srv := &permissionServer{noInbox: tc.noInbox}
			ctx, c := connectTo(t, srv.dial(t))
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			if tc.ended {
				cancel()
			}
			if err := tc.call(ctx, c); !tc.itself(err) {
				t.Errorf("the call returned a %T (%v), want the error itself", err, err)
			}
		})
	}
}

// Two errors of one call are both there: its own, and the refusal an earlier
// Publish left.
func TestACallsOwnErrorIsKeptBesideAnEarlierRefusal(t *testing.T) {
	srv := &permissionServer{}
	ctx, c := connectTo(t, srv.dial(t))
	if err := c.Publish(ctx, batchOf("denied.b")); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	m, err := c.Request(ctx, "nobody.home", nil)
	var status *StatusError
	var refused *Error
	if !errors.As(err, &status) || status.Code != 503 || !errors.As(err, &refused) || !strings.Contains(refused.Message, `"denied.b"`) {
		t.Errorf("Request's error is %v, want its 503 and the refusal of the earlier denied.b", err)
	}
	if m.Subject != "" {
		t.Errorf("Request = %+v, want no reply", m)
	}
}

// The same for PublishAcked when its subscription is refused: both errors are
// an *Error, its own first.
func TestARefusedSubscriptionIsKeptBesideAnEarlierRefusal(t *testing.T) {
	srv := &permissionServer{noInbox: true}
	ctx, c := connectTo(t, srv.dial(t))
	if err := c.Publish(ctx, batchOf("denied.b")); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	acks, err := c.PublishAcked(ctx, batchOf("orders.a"))
	if acks != nil {
		t.Errorf("PublishAcked = %+v, want a nil slice", acks)
	}
	var first *Error
	if !errors.As(err, &first) || !strings.Contains(first.Message, "Subscription") {
		t.Errorf("the error is %v, want the refusal of the subscription first", err)
	}
	if err == nil || !strings.Contains(err.Error(), "an earlier call sent, 1 in all") || !strings.Contains(err.Error(), `"denied.b"`) {
		t.Errorf("the error is %v, want the refusal of the earlier denied.b too", err)
	}
}

// A connection lost after the subscription was refused is reported as lost,
// with the refusal beside it.
func TestARefusedSubscriptionThenALostConnectionReportsBoth(t *testing.T) {
	srv := &permissionServer{noInbox: true}
	ctx, c := connectTo(t, srv.dial(t))
	acks, err := c.PublishAcked(ctx, batchOf("fatal.a"))
	if acks != nil || !errors.Is(err, ErrConnBroken) || !strings.Contains(err.Error(), "Violation for Subscription") {
		t.Errorf("PublishAcked = %+v, %v; want a nil slice, ErrConnBroken and the refusal", acks, err)
	}
}

// The error of a batch wraps its first failure alone: the refusal of a later
// message is in that message's PubAck.
func TestABatchErrorWrapsItsFirstFailureAlone(t *testing.T) {
	srv := &permissionServer{}
	ctx, c := connectTo(t, srv.dial(t))
	acks, err := c.PublishAcked(ctx, batchOf("nobody.home", "denied.b"))
	if len(acks) != 2 {
		t.Fatalf("PublishAcked = %+v, %v; want the outcome of both messages", acks, err)
	}
	var status *StatusError
	var refused *Error
	if !errors.As(err, &status) || status.Code != 503 || errors.As(err, &refused) {
		t.Errorf("the error is %v, want it to wrap the 503 of message 0 alone", err)
	}
	if !errors.As(acks[1].Err, &refused) || !strings.Contains(refused.Message, `"denied.b"`) {
		t.Errorf("message 1: %+v, want its refusal", acks[1])
	}
}

// A reply read before the connection breaks is not lost with it.
func TestARequestKeepsItsReplyWhenTheConnectionBreaksAfterIt(t *testing.T) {
	srv := &permissionServer{}
	ctx, c := connectTo(t, srv.dial(t))
	m, err := c.Request(ctx, "last.get", nil)
	if m.Subject == "" || len(m.Data) == 0 || !errors.Is(err, ErrConnBroken) {
		t.Errorf("Request = %+v, %v; want its reply and ErrConnBroken", m, err)
	}
}

// The same for a batch: once every message has its outcome, a connection that
// breaks before the call ends does not take the slice, which would have a
// batch already stored published again. With one outcome missing there is none.
func TestABatchKeepsItsOutcomesWhenTheConnectionBreaksAfterThem(t *testing.T) {
	for name, tc := range map[string]struct {
		subjects []string
		stored   []bool // nil: no slice
	}{
		"every message stored": {[]string{"orders.a", "last.b"}, []bool{true, true}},
		"one refused":          {[]string{"denied.a", "last.b"}, []bool{false, true}},
		"one without a reply":  {[]string{"orders.a", "last.b", "orders.c"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			srv := &permissionServer{}
			ctx, c := connectTo(t, srv.dial(t))
			acks, err := c.PublishAcked(ctx, batchOf(tc.subjects...))
			if !errors.Is(err, ErrConnBroken) {
				t.Errorf("the error is %v, want ErrConnBroken", err)
			}
			if len(acks) != len(tc.stored) || (acks == nil) != (tc.stored == nil) {
				t.Fatalf("PublishAcked = %+v, %v; want %d outcomes", acks, err, len(tc.stored))
			}
			for i, stored := range tc.stored {
				if (acks[i].Err == nil) != stored {
					t.Errorf("message %d: %+v, want stored %t", i, acks[i], stored)
				}
			}
		})
	}
}

// An -ERR the server closes the connection after is an *Error too: only
// ErrConnBroken tells it from a refusal that keeps the connection.
func TestAFatalServerErrorIsAlsoABrokenConnection(t *testing.T) {
	srv := &permissionServer{}
	ctx, c := connectTo(t, srv.dial(t))
	_, err := c.Request(ctx, "fatal.get", nil)
	var se *Error
	if !errors.As(err, &se) || !errors.Is(err, ErrConnBroken) {
		t.Errorf("Request's error is %v, want an *Error and ErrConnBroken together", err)
	}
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

// The acknowledgements that leave with the stream's end are the stream's like
// the others: the server's refusal of one is the stream's error, beside the
// one that ended it if any, and not that of the next call on the connection,
// which stays in step.
func TestTheRefusalOfTheLastAcknowledgementsIsTheStreams(t *testing.T) {
	const deleted = "NATS/1.0 409 Consumer Deleted\r\n\r\n"
	for _, tc := range []struct {
		name string
		// pull is what the server does of a pull: reply is its inbox.
		pull func(k *Consumer, out chan<- string, reply, sid string)
		code int // the status the stream also ends on, 0 for none
	}{
		{"the caller stops", func(_ *Consumer, out chan<- string, _, sid string) {
			out <- "MSG S.x " + sid + " $JS.ACK.S.C.1 2\r\nhi\r\n"
			out <- "MSG S.x " + sid + " $JS.ACK.S.C.2 2\r\nhi\r\n"
		}, 0},
		{"the consumer is deleted", func(k *Consumer, out chan<- string, reply, sid string) {
			k.Ack("$JS.ACK.S.C.1") // from another goroutine than the stream's
			out <- fmt.Sprintf("HMSG %s %s %d %d\r\n%s\r\n", reply, sid, len(deleted), len(deleted), deleted)
		}, 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var consumer atomic.Pointer[Consumer]
			dial := func(context.Context) (net.Conn, error) {
				client, server := net.Pipe()
				t.Cleanup(func() { _ = server.Close() })
				out := make(chan string, 64)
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
					var sid string
					for {
						line, err := br.ReadString('\n')
						if err != nil {
							return
						}
						f := strings.Fields(line)
						switch f[0] {
						case "PING":
							out <- "PONG\r\n"
						case "SUB":
							sid = f[2]
						case "PUB":
							n, _ := strconv.Atoi(f[len(f)-1])
							if _, err := br.Discard(n + 2); err != nil {
								return
							}
							switch {
							case strings.HasPrefix(f[1], "$JS.ACK."):
								out <- fmt.Sprintf("-ERR 'Permissions Violation for Publish to %q'\r\n", f[1])
								// A message still under way: only the PONG ends the wait.
								out <- "MSG S.x " + sid + " $JS.ACK.S.C.9 2\r\nhi\r\n"
							case strings.HasPrefix(f[1], "$JS.API.CONSUMER.MSG.NEXT."):
								tc.pull(consumer.Load(), out, f[2], sid)
							default: // a request: its reply
								out <- "MSG " + f[2] + " " + sid + " 2\r\nok\r\n"
							}
						}
					}
				}()
				return client, nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second) // a guard, not a measure
			defer cancel()
			c, err := Connect(ctx, dial, Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			k, err := c.Consume(ConsumerConfig{Stream: "S", Consumer: "C", BatchMessages: 2})
			if err != nil {
				t.Fatal(err)
			}
			consumer.Store(k)
			src := k.Messages(ctx)
			for b := range src.Stream() {
				for _, m := range b.Items {
					k.Ack(m.Reply)
				}
				break
			}
			err = src.Err()
			var refused *Error
			if !errors.As(err, &refused) || errors.Is(err, ErrConnBroken) || !strings.Contains(refused.Message, "$JS.ACK.S.C.1") {
				t.Errorf("Err() = %v, want the refusal of the first acknowledgement, the connection kept", err)
			}
			var status *StatusError
			if errors.As(err, &status) != (tc.code != 0) || status != nil && status.Code != tc.code {
				t.Errorf("Err() = %v, want status %d", err, tc.code)
			}
			if m, err := c.Request(ctx, "a.b", nil); err != nil || string(m.Data) != "ok" {
				t.Errorf("the next call: %q, %v; want its own reply and nothing of the stream's", m.Data, err)
			}
		})
	}
}
