package nats

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mlagarrigue/sluice"
)

// Msg is one message the server delivered.
type Msg struct {
	// Subject is the subject the message was published on.
	Subject string
	// Reply is where an answer goes; for a JetStream message, the subject
	// its acknowledgement goes to ($JS.ACK…), which [Consumer.Ack] takes.
	Reply string
	// Header holds the message's headers as they came, "NATS/1.0\r\n" and
	// "name: value" lines; empty for a message without.
	Header []byte
	// Data is the payload.
	Data []byte
}

// DefaultBatchMessages is how many messages a pull asks for when
// [ConsumerConfig.BatchMessages] is zero: 256, the largest batch the
// JetStream API's documentation names for a pull request.
const DefaultBatchMessages = 256

// ConsumerConfig names the stream and the durable pull consumer a
// [Consumer] reads. Both are the caller's to create, with acknowledgement
// policy explicit: a durable object of the server, whose life is the
// deployment's.
type ConsumerConfig struct {
	// Stream and Consumer are required. A JetStream name holds no space,
	// '.', '*' or '>'.
	Stream   string
	Consumer string
	// BatchMessages is how many messages one pull asks for, and so the most
	// a batch holds. Zero means [DefaultBatchMessages]; a negative value is
	// refused, and a server whose consumer caps the batch lower answers
	// with a 409 that ends the stream. The batch is bound in bytes too: each
	// pull asks the server for at most 64 MiB, or one message of the
	// connection's MaxPayloadBytes and its subjects if that is more, and a
	// batch the next message would push past it is handed over as it stands,
	// the next pull taking up from there. So a batch holds about that, 64 MiB
	// with the default MaxPayloadBytes, however many messages are asked for.
	// A consumer that itself caps the bytes of a request lower is served
	// with its cap, or with no byte bound when its cap is under one message
	// the connection accepts, and then the batch is bound in messages only.
	BatchMessages int
	// Expires is how long the server holds a pull open waiting for
	// messages, which is also how long the stream takes to notice that its
	// context ended. Zero means one second; a negative value is refused.
	Expires time.Duration
}

func (cfg ConsumerConfig) resolve() (ConsumerConfig, error) {
	var errs []error
	for _, f := range [...]struct{ name, v string }{{"Stream", cfg.Stream}, {"Consumer", cfg.Consumer}} {
		if f.v == "" || strings.ContainsAny(f.v, " \t\r\n.*>") {
			errs = append(errs, fmt.Errorf("nats: ConsumerConfig.%s %q is not a JetStream name", f.name, f.v))
		}
	}
	if cfg.BatchMessages < 0 {
		errs = append(errs, fmt.Errorf("nats: BatchMessages %d is negative; zero means %d", cfg.BatchMessages, DefaultBatchMessages))
	}
	if cfg.Expires < 0 {
		errs = append(errs, fmt.Errorf("nats: Expires %v is negative; zero means one second", cfg.Expires))
	}
	if cfg.BatchMessages == 0 {
		cfg.BatchMessages = DefaultBatchMessages
	}
	if cfg.Expires == 0 {
		cfg.Expires = time.Second
	}
	return cfg, errors.Join(errs...)
}

// Consumer reads a JetStream pull consumer in batches, and acknowledges
// what its caller says it has processed.
//
// It is ADR 0023's shape, as Redis's consumer group is: the caller
// acknowledges, never the connector as it reads. A message stays
// unacknowledged until [Consumer.Ack] names it, and the server delivers it
// again once the consumer's AckWait passes (30 s by default). Delivery is at
// least once.
type Consumer struct {
	c   *Conn
	cfg ConsumerConfig

	mu   sync.Mutex
	acks []string
}

// Consume readies a [Consumer] on c. Nothing is sent before
// [Consumer.Messages].
func (c *Conn) Consume(cfg ConsumerConfig) (*Consumer, error) {
	cfg, err := cfg.resolve()
	if err != nil {
		return nil, err
	}
	return &Consumer{c: c, cfg: cfg}, nil
}

// Ack declares the messages whose [Msg.Reply] subjects are given processed.
// The acknowledgements leave with the next pull — one write carries them and
// the request — and when the stream stops. Ack is safe to call from any
// goroutine; a subject with white space in it is dropped, as no
// acknowledgement subject holds one.
func (k *Consumer) Ack(replies ...string) {
	k.mu.Lock()
	for _, r := range replies {
		if validSubject(r) {
			k.acks = append(k.acks, r)
		}
	}
	k.mu.Unlock()
}

// owed returns how many acknowledgements wait for a write.
func (k *Consumer) owed() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.acks)
}

// Messages returns the consumer's messages as a stream of batches, at most
// [ConsumerConfig.BatchMessages] each: one pull per batch, which the server
// answers with as many messages as it has, up to the batch, within
// [ConsumerConfig.Expires].
//
// The stream runs until ctx ends, which it notices between two pulls, at
// most Expires later, and at once while it waits for its turn on the
// connection; it then sends the acknowledgements still owed, waits until the
// server has handled them, and ends, the connection left usable, and
// [sluice.Source.Err] reports nil, or the server's refusal of one. When another
// call holds the connection for Expires past ctx's end, the acknowledgements
// owed are not sent: Err says so, the connection stays usable, and they stay
// owed to the next call of Messages on this Consumer.
//
// Any other end is an error Err reports: a [*StatusError] for a consumer the
// server cannot serve (409: deleted, push-based; 503: no JetStream, or no
// such consumer); an [*Error] for a refusal the server sent meanwhile, of the
// pull, of an acknowledgement or of what an earlier [Conn.Publish] sent on
// the connection, which is kept; an error that is both [ErrTooLarge] and a
// [*StatusError] for a message past what a pull may carry (the connection
// kept, but every pull would draw it again: raise [Config.MaxPayloadBytes] or
// remove the message on the server); or the connection's, which leaves it
// broken. What becomes of the last acknowledgements is reported beside it. A
// caller that stops early ends the stream the same way.
func (k *Consumer) Messages(ctx context.Context) sluice.Source[Msg] {
	var srcErr error
	stream := func(yield func(sluice.Batch[Msg]) bool) {
		srcErr = nil // a stream read again reports this reading's error
		// What this stream learns of the consumer's limits is its own: a
		// later call starts from the full bound again.
		st := &pullState{maxBytes: k.pullMaxBytes()}
		sid, inbox, err := k.subscribe(ctx)
		// Set before err is looked at: acknowledgements may be owed from an
		// earlier stream, whether or not this one got to subscribe.
		defer func() {
			// Beside the error the stream ended on, if any: what finish read or could
			// not send is told nowhere else. A connection already broken says it all.
			if err := k.finish(ctx, sid); err != nil && !errors.Is(srcErr, ErrConnBroken) {
				srcErr = joined(srcErr, err)
			}
		}()
		if err != nil {
			if errors.Is(err, ErrConnBroken) {
				srcErr = err
			}
			return // ctx ended: the stream's ordinary end
		}
		for {
			// The turn is waited for under ctx, and the pull is not: see
			// exchange.
			if err := k.c.begin(ctx); err != nil {
				if errors.Is(err, ErrConnBroken) {
					srcErr = err
				}
				return
			}
			batch, err := k.pull(ctx, sid, inbox, st)
			if err != nil {
				srcErr = err
				return
			}
			if len(batch) > 0 && !yield(sluice.Batch[Msg]{Items: batch}) {
				return
			}
		}
	}
	return sluice.NewSource(stream, func() error { return srcErr })
}

// subscribe opens the inbox the pulls are answered on: every pull has a
// reply subject of its own under it (see pull), so that a status the server
// sends for a pull already handed over, after the last message, cannot be read
// as the answer to the next one. With an error, sid is empty.
func (k *Consumer) subscribe(ctx context.Context) (sid, inbox string, err error) {
	c := k.c
	if berr := c.begin(ctx); berr != nil {
		return "", "", berr
	}
	defer c.mu.Unlock()
	// Its own context's deadline, as every call sets it: the one an earlier
	// call left — Connect's, under a context with a deadline — would
	// otherwise fail the SUB once passed, and break the connection.
	stop := c.bound(ctx)
	defer stop()
	c.sid++
	sid = strconv.Itoa(c.sid)
	inbox = c.inbox + ".p" + sid
	c.wb = append(c.wb, "SUB "+inbox+".* "+sid+"\r\n"...)
	if _, werr := c.nc.Write(c.wb); werr != nil {
		return "", "", c.fail(ctx, werr)
	}
	return sid, inbox, nil
}

// exchange is one round of the consumer on the connection, which the caller
// has taken (begin) and exchange releases: it takes the acknowledgements
// owed, writes them into the connection's buffer, and hands over to then, told
// how many, which adds what the round sends and does the I/O. The I/O does not
// end with ctx — ending the stream is noticed between pulls, and interrupting
// a read would break the connection — but within Expires plus a margin, so a
// server that stops answering still ends it.
func (k *Consumer) exchange(ctx context.Context, then func(c *Conn, rctx context.Context, acks int) error) error {
	c := k.c
	defer c.mu.Unlock()
	k.mu.Lock()
	acks := k.acks
	k.acks = nil
	k.mu.Unlock()
	// Saturated: an Expires near the largest Duration would wrap into the past.
	const margin = 30 * time.Second
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), min(k.cfg.Expires, math.MaxInt64-margin)+margin)
	defer cancel()
	stop := c.bound(rctx)
	defer stop()
	for _, a := range acks {
		c.wb = appendPub(c.wb, a, "", []byte("+ACK"))
	}
	return then(c, rctx, len(acks))
}

// pullMinMaxBytes is the least a pull's max_bytes is: 64 MiB, so that a
// batch of small messages is bound by its count and not by its bytes.
const pullMinMaxBytes = 64 << 20

// largestMessage is the most the server counts for one message this
// connection accepts: MaxPayloadBytes, plus the subject and the reply subject,
// which maxControlLine bounds here. Saturated at the largest int, where the
// sum would wrap.
func (k *Consumer) largestMessage() int {
	if k.c.r.maxPayload > math.MaxInt-maxControlLine {
		return math.MaxInt
	}
	return k.c.r.maxPayload + maxControlLine
}

// pullMaxBytes is what a pull asks the server to send at most: the larger of
// pullMinMaxBytes and one message this connection accepts, so that a single
// message the connection would take always fits.
func (k *Consumer) pullMaxBytes() int {
	return max(pullMinMaxBytes, k.largestMessage())
}

// pullState is what one call of Messages knows of the bytes a pull may ask
// for: maxBytes, zero for none, and whether the consumer already refused it
// once.
type pullState struct {
	maxBytes int
	refused  bool
	pulls    int // pulls sent so far, the number of the reply subject of the current one
}

// refusedMaxBytes handles "Exceeded MaxRequestMaxBytes of N": a consumer
// that caps a request's bytes under what was asked, a legitimate setting the
// stream has to work with. Once per stream the pulls ask for
// N, when N holds a message this connection accepts, and for no bound
// otherwise or when N is not a number; a second refusal is not handled.
func (k *Consumer) refusedMaxBytes(st *pullState, desc string) bool {
	if st.refused || st.maxBytes == 0 {
		return false
	}
	st.refused = true
	n, err := strconv.Atoi(desc[strings.LastIndexByte(desc, ' ')+1:])
	if err == nil && n >= k.largestMessage() {
		st.maxBytes = n
	} else {
		st.maxBytes = 0
	}
	return true
}

// pull sends the acknowledgements owed and a pull request, then reads its
// answer: the messages, up to BatchMessages and up to the bytes the request
// bounds, until the server says the pull is over.
func (k *Consumer) pull(ctx context.Context, sid, inbox string, st *pullState) (batch []Msg, err error) {
	err = k.exchange(ctx, func(c *Conn, rctx context.Context, _ int) error {
		req, err := json.Marshal(struct {
			Batch    int   `json:"batch"`
			Expires  int64 `json:"expires"`
			MaxBytes int   `json:"max_bytes,omitempty"`
		}{k.cfg.BatchMessages, k.cfg.Expires.Nanoseconds(), st.maxBytes})
		if err != nil {
			return err
		}
		// This pull's own reply subject. The messages come on the stream's
		// subject, and the statuses on this one: a status for another pull is
		// ignored below.
		st.pulls++
		reply := inbox + "." + strconv.Itoa(st.pulls)
		c.wb = appendPub(c.wb, "$JS.API.CONSUMER.MSG.NEXT."+k.cfg.Stream+"."+k.cfg.Consumer, reply, req)
		if _, err := c.nc.Write(c.wb); err != nil {
			return c.fail(rctx, err)
		}
		// The bytes the server still lets this pull carry, counted as it does
		// (ADR-37): subject, reply subject, headers and payload. A pull that
		// reaches zero is over without a word: the server delivers the
		// message and drops the request.
		left := st.maxBytes
		for len(batch) < k.cfg.BatchMessages {
			o, err := c.next()
			if err != nil {
				return c.fail(rctx, err)
			}
			if o.kind != opMsg || o.sid != sid {
				continue
			}
			// Only the pulls' reply subjects carry statuses: a stored message is
			// delivered whatever its header says.
			if code, desc, ok := o.statusOnly(); ok && strings.HasPrefix(o.subject, inbox+".") {
				if o.subject != reply {
					// An end the server announced for an earlier pull, whose
					// batch the count had filled (409 Batch Completed, with
					// bytes left) or a message did not fit (409 Message Size
					// Exceeds MaxBytes): that pull was handed over already.
					continue
				}
				switch code {
				case 100: // an idle heartbeat
					continue
				case 404, 408: // no messages, or the pull expired: it is over
					return nil
				case 409:
					d := strings.ToLower(desc)
					switch {
					case strings.Contains(d, "message size exceeds maxbytes"):
						// The next message does not fit what is left of the
						// request: the pull is over. With messages in the batch
						// they go, and the next pull asks again; with none, it
						// is a message past what this client takes, which
						// every next pull would draw again.
						if len(batch) > 0 {
							return nil
						}
						return fmt.Errorf("%w: %w", ErrTooLarge, &StatusError{Code: code, Description: desc})
					case strings.Contains(d, "exceeded maxrequestmaxbytes") && k.refusedMaxBytes(st, desc):
						return nil // the next pull asks within what the consumer allows
					case strings.Contains(d, "consumer deleted"), strings.Contains(d, "push based"), strings.Contains(d, "exceed"):
						// A consumer gone or push based ends the stream, and so
						// does a pull the server refuses on its own terms —
						// "Exceeded MaxRequestBatch of N", MaxRequestExpires,
						// MaxWaiting — which every next pull would draw again at
						// once, delivering nothing.
						return &StatusError{Code: code, Description: desc}
					}
					return nil // the pull ended for a reason of its own; the next one asks again
				}
				return &StatusError{Code: code, Description: desc}
			}
			batch = append(batch, Msg{Subject: o.subject, Reply: o.reply, Header: o.header, Data: o.data})
			if st.maxBytes > 0 {
				if left -= len(o.subject) + len(o.reply) + len(o.header) + len(o.data); left <= 0 {
					return nil
				}
			}
		}
		return nil
	})
	return batch, err
}

// finish, at the stream's end, sends the acknowledgements owed, reads what the
// server refuses of them, its first refusal being the error, and closes the
// inbox, sid, empty when the stream never subscribed. It waits for its
// turn until ctx ends, and Expires more from there: ctx has ended in the
// ordinary case. Without its turn it leaves the inbox to the next call, and
// reports the acknowledgements, when some are owed.
func (k *Consumer) finish(ctx context.Context, sid string) error {
	if sid == "" && k.owed() == 0 {
		return nil
	}
	err := k.c.begin(ctx)
	if err != nil && ctx.Err() != nil {
		last, cancel := context.WithTimeout(context.WithoutCancel(ctx), k.cfg.Expires)
		defer cancel()
		err = k.c.begin(last)
	}
	if err != nil {
		if sid != "" {
			k.c.endLater(sid)
		}
		if n := k.owed(); n > 0 {
			return fmt.Errorf("nats: %d acknowledgements not sent as the stream ended: %w", n, err)
		}
		return nil
	}
	return k.exchange(ctx, func(c *Conn, rctx context.Context, acks int) error {
		if sid != "" {
			c.wb = appendUnsub(c.wb, sid)
		}
		if acks > 0 {
			c.wb = append(c.wb, "PING\r\n"...)
		}
		if _, err := c.nc.Write(c.wb); err != nil {
			return c.fail(rctx, err)
		}
		if acks == 0 {
			return nil
		}
		// The server handles what it reads in order: what it refuses of these
		// acknowledgements comes before the PONG. The PONG is read whatever came
		// before it, or the next call would take it for its own.
		var refused error
		for {
			o, err := c.next()
			var se *Error
			switch {
			case errors.As(err, &se) && recoverable(se.Message):
				if refused == nil {
					refused = err
				}
			case err != nil:
				return joined(c.fail(rctx, err), refused)
			case o.kind == opPong:
				return refused
			}
		}
	})
}
