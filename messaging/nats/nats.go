// Package nats speaks the NATS client protocol over one connection and the
// standard library alone, and reads a JetStream consumer a batch at a time,
// each message acknowledged by the code that processed it.
//
// NATS is a messaging server: publishers send messages on subjects, and
// JetStream, its persistence layer, keeps them in streams that consumers read
// at their own pace. A pull consumer asks for a batch — "the next 256" —
// and the server delivers up to that many; each stays unacknowledged until
// the consumer says it is done with it, and is delivered again if it never
// does. [Conn.Consume] gives that batch as a [sluice.Source]; [Consumer.Ack]
// is the acknowledgement, sent with the next request.
//
// In plain words: a queue that remembers. A message read is not a message
// gone; it goes once your code says it was handled, and comes back if your
// program stops first.
//
//	conn, err := nats.Connect(ctx, nats.DialTCP("127.0.0.1:4222"), nats.Config{})
//	c, err := conn.Consume(nats.ConsumerConfig{Stream: "ORDERS", Consumer: "billing"})
//	src := c.Messages(ctx)
//	for b := range src.Stream() {
//		for _, m := range b.Items {
//			// m.Subject, m.Data
//			c.Ack(m.Reply)
//		}
//	}
//
// One connection, no pool, synchronous as the Redis connector is: the
// connection is read only while a call waits for the server, which answers
// its PINGs there. The stream and the durable consumer are the caller's to
// create, as the Redis group and the PostgreSQL slot are ([Conn.Request]
// sends the JetStream API's requests). TLS is [Config.TLS]: a NATS server
// sends its INFO in clear and the client upgrades the same connection after
// it, so the upgrade is Connect's, not the dial recipe's.
//
// The guide: docs/guide/nats.md.
package nats

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mlagarrigue/sluice/internal/ctxmutex"
)

// DialFunc opens the transport a [Conn] runs over.
type DialFunc func(ctx context.Context) (net.Conn, error)

// DialTCP is the recipe for a plain TCP connection to addr, "host:port".
func DialTCP(addr string) DialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
}

// DefaultMaxPayloadBytes is the bound on one received message when
// [Config.MaxPayloadBytes] is zero: 8 MiB, past the server's own default
// max_payload of 1 MiB.
const DefaultMaxPayloadBytes = 8 << 20

// Config configures a connection. The zero value connects without
// credentials, under no name, with received messages bounded at
// [DefaultMaxPayloadBytes].
type Config struct {
	// User and Password, when set, go in CONNECT.
	User     string
	Password string
	// Name is the client name the server shows in its monitoring.
	Name string
	// MaxPayloadBytes bounds one received message, headers and payload.
	// A message past it breaks the connection with [ErrTooLarge]. Zero means
	// [DefaultMaxPayloadBytes]; a negative value is refused.
	MaxPayloadBytes int
	// TLS, when set, upgrades the connection after the server's INFO, which
	// a NATS server sends in clear: the server must offer TLS
	// (tls_required or tls_available), or Connect refuses rather than
	// carry on in clear. ServerName must name the server, as the dial
	// recipe's address does not reach the handshake. Nil connects in clear,
	// and a server that requires TLS is refused before anything is sent.
	// A server set to handshake_first, which waits for the client's TLS
	// hello before its INFO, is not supported: Connect waits for the INFO
	// until ctx ends.
	TLS *tls.Config
}

// Validate reports what [Connect] would refuse in c before dialling — a
// negative MaxPayloadBytes — and nil when it would accept it. A
// configuration read at deployment is checked with it before any connection
// is opened; Connect runs the same check, so the two never disagree. What
// only the server can refuse — the credentials, TLS it does not offer or
// requires — stays for Connect.
func (c Config) Validate() error {
	if c.MaxPayloadBytes < 0 {
		return fmt.Errorf("nats: MaxPayloadBytes %d is negative; zero means %d", c.MaxPayloadBytes, DefaultMaxPayloadBytes)
	}
	return nil
}

// String prints the configuration with the password hidden: %v and %+v on
// a struct print every field, and a password that reaches a log is a
// credential anyone reading the log holds.
//
// The hiding holds where fmt calls a method and stops where it does not.
// The password stays a plain string, as in every Go driver. A Config kept
// by value in an unexported field of the caller's struct is printed field
// by field, password included, under any verb and by slog's text handler:
// fmt calls no method on what such a field holds. encoding/json and slog's
// JSON handler skip an unexported field, but write the password of an
// exported one. A Config under %w is printed field by field whether passed
// alone, by pointer or as an exported field of a struct, and under %p
// whether passed alone or as an exported field. A pointer to a Config in an unexported field prints as an
// address under %v and in slog's text handler, and as nothing in JSON, but
// %s, %q, %t and %e still print what it points to. Keep the configuration
// out of the struct that is printed, or build it where it is used.
func (c Config) String() string {
	type plain Config // no methods: printing it does not come back here
	p := plain(c)
	if p.Password != "" {
		p.Password = "<redacted>"
	}
	return fmt.Sprintf("nats.Config%+v", p)
}

// GoString prints as String does, for the code that calls it directly: fmt
// itself goes through Format.
func (c Config) GoString() string { return c.String() }

// Format prints as String does under every verb fmt gives to a method:
// String is called for v, s, x, X and q only, and %d or %t would print the
// struct field by field. fmt gives none to %p, nor to %w on a value that is
// no error: it prints the operand itself, secret included. See String.
func (c Config) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// LogValue hides it from slog: the JSON handler calls neither String nor
// GoString, and marshals the exported fields.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// Conn is one connection to a NATS server. Its methods may be called from
// several goroutines; they run one at a time. A call whose context ends while
// it waits for its turn returns the context's error, having sent nothing: the
// connection stays usable.
type Conn struct {
	mu     ctxmutex.Mutex
	nc     net.Conn
	r      reader
	wb     []byte
	broken error
	closed atomic.Bool // nc is closed: see closeNC
	inbox  string
	sid    int
	// maxPub is the server's max_payload: a message past it is refused
	// before it is sent, as the server would close the connection on it.
	maxPub int

	// ended holds the subscriptions left to end: those of the streams that
	// ended without getting the connection back, and that of a refused ask.
	// Whoever takes the connection next, under begin, sends their UNSUB and
	// empties the list. Subscribing needs the connection, so it empties the
	// list before it can add to it, once: the list holds at most one entry
	// for each stream that was open at the same time, and one for an ask.
	// endedMu guards it, as those streams do not hold mu.
	endedMu sync.Mutex
	ended   []string
}

type serverInfo struct {
	Headers      bool `json:"headers"`
	MaxPayload   int  `json:"max_payload"`
	TLSRequired  bool `json:"tls_required"`
	TLSAvailable bool `json:"tls_available"`
}

// Connect opens a connection with dial: it reads the server's INFO, sends
// CONNECT and a PING, and returns once the PONG comes back — or the
// server's -ERR, as an [*Error], for credentials it refuses.
func Connect(ctx context.Context, dial DialFunc, cfg Config) (*Conn, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.MaxPayloadBytes == 0 {
		cfg.MaxPayloadBytes = DefaultMaxPayloadBytes
	}
	nc, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	c := &Conn{nc: nc, inbox: "_INBOX." + rand.Text()}
	c.r = reader{br: bufio.NewReaderSize(nc, 32<<10), maxPayload: cfg.MaxPayloadBytes}
	err = c.handshake(ctx, cfg)
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	return c, nil
}

func (c *Conn) handshake(ctx context.Context, cfg Config) error {
	info, err := c.info(ctx)
	if err != nil {
		return err
	}
	if !info.Headers {
		return errors.New("nats: the server does not support headers, which JetStream's replies need")
	}
	c.maxPub = info.MaxPayload
	switch {
	case cfg.TLS != nil && !info.TLSRequired && !info.TLSAvailable:
		return errors.New("nats: Config.TLS is set and the server does not offer TLS")
	case cfg.TLS == nil && info.TLSRequired:
		return errors.New("nats: the server requires TLS and Config.TLS is nil")
	case cfg.TLS != nil:
		if c.r.br.Buffered() > 0 {
			return fmt.Errorf("%w: bytes after INFO, before the TLS handshake", ErrProtocol)
		}
		tc := tls.Client(c.nc, cfg.TLS)
		if err := tc.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("nats: TLS handshake: %w", err)
		}
		c.nc = tc
		c.r.br.Reset(tc)
	}
	connect, err := json.Marshal(map[string]any{
		"verbose": false, "pedantic": false, "headers": true, "no_responders": true,
		"protocol": 1, "lang": "go", "version": "sluice", "name": cfg.Name,
		"user": cfg.User, "pass": cfg.Password, "tls_required": cfg.TLS != nil,
	})
	if err != nil {
		return err
	}
	stop := c.bound(ctx)
	defer stop()
	c.wb = append(append(append(c.wb[:0], "CONNECT "...), connect...), "\r\nPING\r\n"...)
	// The CONNECT line carries the password and would stay in the write
	// buffer once sent, a field fmt prints with the rest.
	defer func() {
		clear(connect)
		clear(c.wb[:cap(c.wb)])
		c.wb = c.wb[:0]
	}()
	if _, err := c.nc.Write(c.wb); err != nil {
		return err
	}
	for {
		o, err := c.next()
		if err != nil {
			return err
		}
		if o.kind == opPong {
			return nil
		}
	}
}

// info reads the INFO a server opens with, bounded by ctx; the bound ends
// before a TLS upgrade replaces the connection it was set on.
func (c *Conn) info(ctx context.Context) (serverInfo, error) {
	stop := c.bound(ctx)
	defer stop()
	o, err := c.r.read()
	if err != nil {
		return serverInfo{}, err
	}
	if o.kind != opInfo {
		return serverInfo{}, fmt.Errorf("%w: the server did not open with INFO", ErrProtocol)
	}
	var info serverInfo
	if err := json.Unmarshal(o.arg, &info); err != nil {
		return serverInfo{}, fmt.Errorf("%w: INFO: %s", ErrProtocol, clip(err.Error()))
	}
	return info, nil
}

// next reads the next operation that is not the connection's own business:
// a PING is answered, an INFO or a +OK skipped, an -ERR returned as an
// [*Error].
func (c *Conn) next() (op, error) {
	for {
		o, err := c.r.read()
		if err != nil {
			return op{}, err
		}
		switch o.kind {
		case opPing:
			if _, err := c.nc.Write([]byte("PONG\r\n")); err != nil {
				return op{}, err
			}
		case opInfo, opOK:
		case opErr:
			return op{}, &Error{Message: string(o.arg)}
		default:
			return o, nil
		}
	}
}

// bound sets the connection's deadline to ctx's, and to now once ctx ends,
// until the returned stop, which waits for that second setting when it has
// already begun.
func (c *Conn) bound(ctx context.Context) func() {
	nc := c.nc // not the field: a TLS upgrade replaces it after a stop
	dl, _ := ctx.Deadline()
	_ = nc.SetDeadline(dl)
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = nc.SetDeadline(time.Unix(1, 0))
		close(done)
	})
	return func() {
		if !stop() {
			// Started as the call ended: its deadline in the past must land
			// before the next call sets its own, not after, where it would
			// fail that call and break the connection.
			<-done
		}
	}
}

// begin takes the connection for one call, which releases it with
// c.mu.Unlock. Its error is [ErrConnBroken], or ctx's. It starts the write
// buffer, c.wb, with the UNSUB of those in c.ended: the call appends
// what it sends and writes the whole.
func (c *Conn) begin(ctx context.Context) error {
	if err := c.mu.Lock(ctx); err != nil {
		return err
	}
	if c.broken != nil {
		c.mu.Unlock()
		return fmt.Errorf("%w (%w)", ErrConnBroken, c.broken)
	}
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return err
	}
	c.wb = c.wb[:0]
	c.endedMu.Lock()
	for _, sid := range c.ended {
		c.wb = appendUnsub(c.wb, sid)
	}
	c.ended = nil
	c.endedMu.Unlock()
	return nil
}

// endLater leaves the UNSUB of sid to the next call that takes the
// connection.
func (c *Conn) endLater(sid string) {
	c.endedMu.Lock()
	c.ended = append(c.ended, sid)
	c.endedMu.Unlock()
}

// fail breaks the connection with err, unless err is a server -ERR the
// server survives; it returns what the call reports.
func (c *Conn) fail(ctx context.Context, err error) error {
	var se *Error
	if errors.As(err, &se) && recoverable(se.Message) {
		return err
	}
	if ctx.Err() != nil {
		err = fmt.Errorf("%w: %w", ctx.Err(), err)
	} else if dl, ok := ctx.Deadline(); ok && !time.Now().Before(dl) {
		err = fmt.Errorf("%w: %w", context.DeadlineExceeded, err)
	}
	c.broken = err
	_ = c.closeNC()
	return fmt.Errorf("%w (%w)", ErrConnBroken, err)
}

// recoverable says whether the server keeps the connection after this
// -ERR: an invalid subject and the permissions violations, by the protocol's
// table; every other one it closes.
func recoverable(msg string) bool {
	m := strings.ToLower(msg)
	return strings.HasPrefix(m, "invalid subject") || strings.HasPrefix(m, "permissions violation")
}

// refusesPublish says whether the -ERR answers a PUB, rather than a SUB: the
// server writes "Permissions Violation for Publish to "<subject>"".
func refusesPublish(msg string) bool {
	return strings.HasPrefix(strings.ToLower(msg), "permissions violation for publish")
}

// Outbound is one message to publish; what is received is a [Msg].
type Outbound struct {
	Subject string
	Data    []byte
}

// Publish sends msgs in one write, core NATS: the server takes them in
// order and confirms nothing. One it refuses without closing the connection,
// on a subject the user may not publish to, is reported by the next call that
// reads from it: see [Conn.PublishAcked], [Conn.Request] and
// [Consumer.Messages]. A subject a JetStream stream listens on is
// stored, without the stream's acknowledgement — enough for a test or a
// feed whose loss the caller accepts; [Conn.PublishAcked] waits for it. A
// subject that is empty or holds white space, and a payload past the
// server's max_payload, are refused before anything is sent.
func (c *Conn) Publish(ctx context.Context, msgs []Outbound) error {
	if err := c.check(msgs); err != nil {
		return err
	}
	if err := c.begin(ctx); err != nil {
		return err
	}
	defer c.mu.Unlock()
	stop := c.bound(ctx)
	defer stop()
	for _, m := range msgs {
		c.wb = appendPub(c.wb, m.Subject, "", m.Data)
	}
	if _, err := c.nc.Write(c.wb); err != nil {
		return c.fail(ctx, err)
	}
	return nil
}

// check refuses, before anything is sent, a message the server would
// refuse by closing the connection, or whose subject would break the line.
func (c *Conn) check(msgs []Outbound) error {
	for i, m := range msgs {
		if !validSubject(m.Subject) {
			return fmt.Errorf("nats: message %d has the subject %q", i, m.Subject)
		}
		if c.maxPub > 0 && len(m.Data) > c.maxPub {
			return fmt.Errorf("%w: message %d holds %d bytes, the server's max_payload is %d", ErrTooLarge, i, len(m.Data), c.maxPub)
		}
	}
	return nil
}

// Request publishes data on subject and returns the first reply — the
// JetStream API's way of being called ($JS.API.STREAM.CREATE.<name> and
// the others). A subject no one answers on returns a [*StatusError] of
// code 503 (no responders).
//
// A reply, whose Subject is then set, stands whatever the error. Test the
// error in this order:
//   - [ErrConnBroken]: the connection is lost, with or without a reply. An
//     [*Error] beside it may be a refusal, not what ended the connection.
//   - [*StatusError]: no one answered.
//   - [*Error]: the server refused something and the connection is kept. It is
//     this request, its subject or the subscription to its reply, or else, as
//     the error's text says, what an earlier call sent, a [Conn.Publish] most
//     likely.
//
// The request leaves in the same write as the subscription to its reply: when
// the server refused that subscription, as when the connection broke, it may
// still have reached a responder.
//
// An error alone is returned as it is, several are joined.
func (c *Conn) Request(ctx context.Context, subject string, data []byte) (Msg, error) {
	var m Msg
	var failed error
	earlier, err := c.ask(ctx, []Outbound{{Subject: subject, Data: data}}, func(_ int, o op, refused error) {
		switch code, desc, ok := o.statusOnly(); {
		case refused != nil:
			failed = refused
		case ok:
			failed = &StatusError{Code: code, Description: desc}
		default:
			m = Msg{Subject: o.subject, Reply: o.reply, Header: o.header, Data: o.data}
		}
	})
	return m, joined(err, failed, earlier)
}

// joined is errors.Join, but for an error that is alone, which it returns as
// it is: errors.Join wraps even a single one, and the caller's type assertion
// or comparison would no longer find it.
func joined(errs ...error) error {
	errs = slices.DeleteFunc(errs, func(err error) bool { return err == nil })
	if len(errs) == 1 {
		return errs[0]
	}
	return errors.Join(errs...)
}

// ask publishes msgs in one write, each with a reply subject under one
// subscription of the call's own, and gives answer the outcome of each, once:
// the first reply to it, or the server's refusal to publish it.
//
// The write opens and ends with a PING. The server handles what it reads in
// order and answers a message it refuses with one -ERR and nothing else, so
// the refusals of these messages are those between the two PONGs, in msgs'
// order: once the others have their replies, the first refusal is that of the
// first message left without one. The subject a refusal names is not needed,
// and would not do: the server names the one its account's mappings made of
// the message's. A refusal before the first PONG answers an earlier call;
// earlier counts them and wraps the first.
//
// With err nil, answer was called for every message. With err, it may have been
// called for all, the connection having broken after the last outcome, and they
// stand; or for some or none: the messages were not sent, the connection broke,
// or the server refused the subscription, which keeps the connection and does
// not say whether the messages were published.
func (c *Conn) ask(ctx context.Context, msgs []Outbound, answer func(i int, o op, refused error)) (earlier, err error) {
	if err := c.check(msgs); err != nil {
		return nil, err
	}
	if err := c.begin(ctx); err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	stop := c.bound(ctx)
	defer stop()
	c.sid++
	sid := strconv.Itoa(c.sid)
	inbox := c.inbox + ".a" + sid + "."
	// The subscription ends itself once every message has its reply.
	c.wb = append(c.wb, "PING\r\nSUB "+inbox+"* "+sid+"\r\nUNSUB "+sid+" "+strconv.Itoa(len(msgs))+"\r\n"...)
	var idx []byte
	for i, m := range msgs {
		idx = strconv.AppendInt(append(idx[:0], inbox...), int64(i), 10)
		c.wb = appendPub(c.wb, m.Subject, string(idx), m.Data)
	}
	c.wb = append(c.wb, "PING\r\n"...)
	if _, err := c.nc.Write(c.wb); err != nil {
		return nil, c.fail(ctx, err)
	}

	var refusals []error // of these messages, in their order
	var unsubscribed, broken error
	others := 0
	defer func() {
		if others > 0 {
			earlier = fmt.Errorf("nats: the server refused what an earlier call sent, %d in all; the first: %w", others, earlier)
		}
		if unsubscribed != nil || len(refusals) > 0 {
			c.endLater(sid) // its count will not be reached
		}
	}()
	seen := make([]bool, len(msgs))
	pongs, got := 0, 0
	for broken == nil && (pongs < 2 || unsubscribed == nil && got+len(refusals) < len(msgs)) {
		o, err := c.next()
		var se *Error
		switch {
		case errors.As(err, &se) && recoverable(se.Message):
			switch {
			case strings.Contains(se.Message, strconv.Quote(inbox+"*")):
				unsubscribed = err
			case pongs == 1 && refusesPublish(se.Message) && got+len(refusals) < len(msgs):
				refusals = append(refusals, err)
			default:
				others++
				if others == 1 {
					earlier = err
				}
			}
			continue
		case err != nil:
			broken = c.fail(ctx, err)
			continue
		case o.kind == opPong:
			pongs++
			continue
		case o.kind != opMsg || o.sid != sid:
			continue // what a stopped consumer left on its inbox
		}
		i, err := strconv.Atoi(strings.TrimPrefix(o.subject, inbox))
		if err != nil || !strings.HasPrefix(o.subject, inbox) || i < 0 || i >= len(msgs) || seen[i] {
			broken = c.fail(ctx, fmt.Errorf("%w: a publish reply on %q", ErrProtocol, clip(o.subject)))
			continue
		}
		seen[i] = true
		got++
		answer(i, o, nil)
	}
	if unsubscribed != nil || got+len(refusals) < len(msgs) {
		return earlier, joined(broken, unsubscribed)
	}
	next := 0
	for i := range msgs {
		if !seen[i] {
			answer(i, op{}, refusals[next])
			next++
		}
	}
	return earlier, broken
}

// StatusError is a status the server sent as a message with headers and no
// payload: 503 for a request no one answers, 404 and 408 that end a pull,
// 409 for a consumer that cannot serve it.
type StatusError struct {
	Code        int
	Description string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("nats: status %d %s", e.Code, printed(e.Description))
}

// Close closes the connection. Calls after it return [ErrConnBroken]. On a
// connection that is already closed, by an earlier Close or by the call that
// broke it, Close returns nil.
func (c *Conn) Close() error {
	// Closed before the lock is taken: a call holding it, whose context has
	// neither deadline nor cancellation, waits on a read that only the
	// server or this close ends. Its read fails, it breaks the connection,
	// and the lock comes free. nc is set once Connect returns; a net.Conn's
	// Close is safe beside its Read and Write.
	err := c.closeNC()
	_ = c.mu.Lock(context.Background()) // which never ends
	defer c.mu.Unlock()
	if c.broken == nil {
		c.broken = net.ErrClosed
	}
	return err
}

// closeNC closes the transport once: the first call returns what the
// transport's Close says, a later one nil. It is safe from any goroutine.
func (c *Conn) closeNC() error {
	if c.closed.Swap(true) {
		return nil
	}
	return c.nc.Close()
}

func appendUnsub(dst []byte, sid string) []byte {
	return append(append(append(dst, "UNSUB "...), sid...), "\r\n"...)
}

func appendPub(dst []byte, subject, reply string, data []byte) []byte {
	dst = append(dst, "PUB "...)
	dst = append(dst, subject...)
	if reply != "" {
		dst = append(dst, ' ')
		dst = append(dst, reply...)
	}
	dst = append(dst, ' ')
	dst = strconv.AppendInt(dst, int64(len(data)), 10)
	dst = append(dst, '\r', '\n')
	dst = append(dst, data...)
	return append(dst, '\r', '\n')
}

// validSubject refuses what would break the control line: an empty
// subject, or one holding a space, a tab or a line end, which would let a
// value write a second operation.
func validSubject(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t\r\n")
}
