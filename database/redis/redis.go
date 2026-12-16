// Package redis speaks RESP2, the protocol of Redis and Valkey, over one
// connection and the standard library alone, and sends a batch of commands
// in one write.
//
// A batch is the unit here as everywhere in the library: [Conn.Pipeline]
// writes every command of a batch at once and reads their replies in order,
// one round trip for the batch where one command at a time pays a round trip
// each — a cache looked up for a thousand keys in the time of one lookup.
// The server answers each command on its own: an error reply is the reply of
// its command, at its place, and the batch's other replies stand.
//
// In plain words: Redis is an in-memory key–value server. Each command —
// GET, SET, INCR — normally waits for its answer before the next is sent;
// pipelining sends them all and then reads the answers, so the network's
// delay is paid once per batch instead of once per command.
//
//	conn, err := redis.Connect(ctx, redis.DialTCP("127.0.0.1:6379"), redis.Config{})
//	replies, err := conn.Pipeline(ctx, [][]string{
//		{"GET", "user:1"},
//		{"GET", "user:2"},
//	})
//	for _, r := range replies {
//		// r.Kind is KindBulk with r.Str, or KindNil for a missing key
//	}
//
// One connection, no pool — unlike the PostgreSQL connector, whose Pool
// ADR 0022 adds beside its connection: holding several is the caller's
// business here, and gateway groups calls onto one. The
// transport is the caller's: [DialTCP], [DialTLS] with the caller's
// tls.Config, or a recipe of its own. Commands are arrays of binary-safe
// strings, never a command line assembled from text.
//
// The guide: docs/guide/redis.md.
package redis

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mlagarrigue/sluice/internal/ctxmutex"
)

// DialFunc opens the transport a [Conn] runs over.
type DialFunc func(ctx context.Context) (net.Conn, error)

// DialTCP is the recipe for a plain TCP connection to addr, "host:port".
// The bytes, the password included, cross in clear: the right recipe for a
// loopback or a network the deployment already encrypts.
func DialTCP(addr string) DialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
}

// DialTLS is the recipe for a TLS connection to addr with the caller's
// configuration, which names the server to verify (ServerName) unless addr's
// host does.
func DialTLS(addr string, cfg *tls.Config) DialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		d := tls.Dialer{Config: cfg}
		return d.DialContext(ctx, "tcp", addr)
	}
}

// DefaultMaxReplyBytes is the bound on one reply when
// [Config.MaxReplyBytes] is zero: 64 MiB.
const DefaultMaxReplyBytes = 64 << 20

// Config configures a connection. The zero value connects without
// authentication to database 0, with replies bounded at
// [DefaultMaxReplyBytes].
type Config struct {
	// User and Password authenticate the connection (AUTH). With Password
	// empty, no AUTH is sent; with User empty, the server's default user is
	// meant, as AUTH with one argument does.
	User     string
	Password string
	// Database is the logical database SELECT picks. Zero means database
	// 0, the server's default, and sends nothing; a negative value is
	// refused.
	Database int
	// MaxReplyBytes bounds one reply as it stands on the wire, every nested
	// element included. A reply past it breaks the connection with
	// [ErrReplyTooLarge]: the stream is left mid-reply. Zero means
	// [DefaultMaxReplyBytes]; a negative value is refused. The server's own
	// bound on a value is 512 MB by default (proto-max-bulk-len).
	//
	// It is not the reply's memory: an array element holds a 64-byte [Reply]
	// once read, however little it costs on the wire. An array of the nils
	// an MGET returns for absent keys, five bytes each, holds about thirteen
	// times its wire size; one of one-byte values, seven bytes each, about
	// nine times; one of the shortest elements there are, empty simple
	// strings of three bytes, about twenty-one times. It is a little more
	// while the array grows. Count twenty-five times MaxReplyBytes for a
	// reply's memory.
	MaxReplyBytes int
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
	return fmt.Sprintf("redis.Config%+v", p)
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

// Validate reports what [Connect] would refuse in c before dialling — a
// negative Database or MaxReplyBytes — and nil when it would accept it. A
// configuration read at deployment is checked with it before any connection
// is opened; Connect runs the same check, so the two never disagree. What
// only the server can refuse — the password, a database past its count —
// stays for Connect.
func (c Config) Validate() error {
	_, err := c.resolve()
	return err
}

func (c Config) resolve() (Config, error) {
	var errs []error
	if c.Database < 0 {
		errs = append(errs, fmt.Errorf("redis: Database %d is negative; zero means database 0", c.Database))
	}
	if c.MaxReplyBytes < 0 {
		errs = append(errs, fmt.Errorf("redis: MaxReplyBytes %d is negative; zero means %d", c.MaxReplyBytes, DefaultMaxReplyBytes))
	}
	if c.MaxReplyBytes == 0 {
		c.MaxReplyBytes = DefaultMaxReplyBytes
	}
	return c, errors.Join(errs...)
}

// Conn is one connection to a server. Its methods may be called from several
// goroutines; they run one at a time, in the order they take the connection. A
// call whose context ends while it waits for its turn returns the context's
// error, having sent nothing: the connection stays usable.
type Conn struct {
	mu       ctxmutex.Mutex
	nc       net.Conn
	bw       []byte
	r        reader
	maxReply int
	broken   error
	closed   atomic.Bool // nc is closed: see closeNC
}

// Connect opens a connection with dial and readies it: AUTH when
// cfg.Password is set, SELECT when cfg.Database is not zero, and a PING, in
// one round trip. A server that refuses any of them — a wrong password, a
// protected server that answers -DENIED to every client — is reported here
// as its [*Error], and the connection closed.
func Connect(ctx context.Context, dial DialFunc, cfg Config) (*Conn, error) {
	cfg, err := cfg.resolve()
	if err != nil {
		return nil, err
	}
	nc, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	c := &Conn{nc: nc, maxReply: cfg.MaxReplyBytes}
	c.r.br = bufio.NewReaderSize(nc, 32<<10)
	var setup [][]string
	switch {
	case cfg.Password != "" && cfg.User != "":
		setup = append(setup, []string{"AUTH", cfg.User, cfg.Password})
	case cfg.Password != "":
		setup = append(setup, []string{"AUTH", cfg.Password})
	}
	if cfg.Database != 0 {
		setup = append(setup, []string{"SELECT", strconv.Itoa(cfg.Database)})
	}
	setup = append(setup, []string{"PING"})
	replies, err := c.Pipeline(ctx, setup)
	// The AUTH command stays in the write buffer once sent: a field fmt
	// prints with the rest, and one a later, shorter batch leaves the end
	// of in place.
	clear(c.bw[:cap(c.bw)])
	c.bw = c.bw[:0]
	if err == nil {
		for _, r := range replies {
			if err = r.Err(); err != nil {
				break
			}
		}
	}
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	return c, nil
}

// Do sends one command and returns its reply. A server error is the reply's
// ([Reply.Err]), not Do's: Do's errors are [Conn.Pipeline]'s, and only one
// that wraps [ErrConnBroken] says the connection is lost.
func (c *Conn) Do(ctx context.Context, args ...string) (Reply, error) {
	replies, err := c.Pipeline(ctx, [][]string{args})
	if err != nil {
		return Reply{}, err
	}
	return replies[0], nil
}

// Pipeline sends every command of cmds in one write and returns their
// replies, in order, one per command.
//
// A server error answers its command and no other: it is that reply's
// ([Reply.Err]), the replies after it are read as usual, and the connection
// goes on. The error Pipeline returns is one of three, and
// errors.Is(err, ErrConnBroken) tells the last from the first two:
//
//   - The batch is refused before anything is sent: a command is empty, or
//     would end the pairing of one command with one reply (SUBSCRIBE and its
//     pattern and shard forms, MONITOR, HELLO 3, CLIENT REPLY OFF or SKIP).
//     The connection goes on.
//   - ctx ended before anything was sent, for instance while another call
//     held the connection: the error is ctx's alone, and the connection goes
//     on.
//   - The connection is broken: ctx ended during the round trip, the write
//     or a read failed, a reply could not be parsed or passed
//     [Config.MaxReplyBytes]. The replies still owed are lost with their
//     place in the stream, and every later call returns [ErrConnBroken].
//
// ctx bounds the whole round trip: its deadline is the connection's, and
// its end interrupts a write or a read in progress. The replies' bytes are
// the caller's to keep.
func (c *Conn) Pipeline(ctx context.Context, cmds [][]string) ([]Reply, error) {
	if len(cmds) == 0 {
		return nil, nil
	}
	for i, cmd := range cmds {
		if len(cmd) == 0 {
			return nil, fmt.Errorf("redis: command %d of the batch is empty", i)
		}
		if why := leavesRequestResponse(cmd); why != "" {
			return nil, fmt.Errorf("redis: command %d of the batch, %s, %s: a connection of this package pairs each command with one reply", i, cmd[0], why)
		}
	}
	if err := c.begin(ctx); err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	return c.roundTrip(ctx, cmds)
}

// begin takes the connection for one call, which releases it with
// c.mu.Unlock. Its error is [ErrConnBroken], or ctx's.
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
	return nil
}

// roundTrip is Pipeline's I/O, for a caller that holds the connection.
func (c *Conn) roundTrip(ctx context.Context, cmds [][]string) ([]Reply, error) {
	dl, _ := ctx.Deadline()
	_ = c.nc.SetDeadline(dl)
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = c.nc.SetDeadline(time.Unix(1, 0))
		close(done)
	})
	defer func() {
		if !stop() {
			// Started as the call ended: its deadline in the past must land
			// before the next call sets its own, not after, where it would
			// fail that call and break the connection.
			<-done
		}
	}()

	c.bw = c.bw[:0]
	for _, cmd := range cmds {
		c.bw = appendCommand(c.bw, cmd)
	}
	if _, err := c.nc.Write(c.bw); err != nil {
		return nil, c.fail(ctx, err)
	}
	c.r.arena = nil // the replies' bytes are the caller's from here
	replies := make([]Reply, len(cmds))
	for i := range replies {
		r, err := c.r.read(c.maxReply)
		if err != nil {
			return nil, c.fail(ctx, err)
		}
		replies[i] = r
	}
	return replies, nil
}

// leavesRequestResponse says why cmd would end the pairing of one command
// with one reply, "" when it keeps it. RESP has the connection leave
// request-response in three ways: SUBSCRIBE and its pattern and shard forms
// turn it into a push stream, where the server sends a message whenever
// one is published; MONITOR does the same with every command the server
// runs; HELLO 3 switches it to RESP3, whose types this reader refuses. And
// CLIENT REPLY OFF or SKIP has the server send no reply at all. After any
// of them the next reply read is not the next command's, so they are
// refused before anything is sent. HELLO 2 and CLIENT REPLY ON keep the
// pairing and pass. Pub/Sub, with a connection of its own, is not provided.
func leavesRequestResponse(cmd []string) string {
	switch {
	case strings.EqualFold(cmd[0], "SUBSCRIBE"), strings.EqualFold(cmd[0], "PSUBSCRIBE"), strings.EqualFold(cmd[0], "SSUBSCRIBE"):
		return "which turns the connection into a stream of published messages"
	case strings.EqualFold(cmd[0], "MONITOR"):
		return "which turns the connection into a stream of the server's commands"
	case strings.EqualFold(cmd[0], "HELLO") && (len(cmd) < 2 || cmd[1] != "2"):
		return "which may switch the connection to RESP3; only HELLO 2 is sent"
	case strings.EqualFold(cmd[0], "CLIENT") && len(cmd) > 1 && strings.EqualFold(cmd[1], "REPLY") &&
		(len(cmd) < 3 || !strings.EqualFold(cmd[2], "ON")):
		return "which silences the server's replies"
	}
	return ""
}

// fail breaks the connection with err, reported as ctx's end when that is
// what interrupted the I/O.
func (c *Conn) fail(ctx context.Context, err error) error {
	// The connection's deadline is ctx's and can pass a moment before ctx
	// says it has: a timeout at or past ctx's deadline is that deadline.
	dl, has := ctx.Deadline()
	switch {
	case ctx.Err() != nil:
		err = fmt.Errorf("%w: %w", ctx.Err(), err)
	case has && !time.Now().Before(dl) && errors.Is(err, os.ErrDeadlineExceeded):
		err = fmt.Errorf("%w: %w", context.DeadlineExceeded, err)
	}
	c.broken = err
	_ = c.closeNC()
	return fmt.Errorf("%w (%w)", ErrConnBroken, err)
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
