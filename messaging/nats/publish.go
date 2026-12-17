package nats

import (
	"context"
	"encoding/json"
	"fmt"
)

// PubAck is a JetStream stream's answer to one published message: where it
// was stored, or why it was not.
type PubAck struct {
	// Stream is the stream that stored the message, and Sequence its place
	// there, from 1.
	Stream   string
	Sequence uint64
	// Err is why the message was not stored: a [*StatusError] of code 503
	// when no stream listens on its subject, an [*APIError] when the stream
	// refused it (a limit reached with discard new, a wrong expected
	// sequence), an [*Error] when the server did (a subject the user may not
	// publish to), an error wrapping [ErrProtocol] when the reply is not an
	// acknowledgement. Stream and Sequence are then empty.
	Err error
}

// APIError is an error the JetStream API reported in its reply.
type APIError struct {
	// Code is the reply's status, HTTP-like: 400, 503.
	Code int
	// ErrCode is JetStream's own code for the error, 10077 for a stream's
	// message limit reached, as the server's errors.json lists them.
	ErrCode     int
	Description string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("nats: JetStream error %d (%d): %s", e.Code, e.ErrCode, printed(e.Description))
}

// PublishAcked publishes msgs in one write, each with a reply subject, and
// returns the stream's acknowledgement of each, in msgs' order, read once
// the write is done: one round trip for the batch, not one per message.
//
// With a slice, the outcome of every message is known, whatever the error: a
// message whose [PubAck.Err] is nil was stored, the others were not. The error
// wraps the first of their failures alone.
//
// With a nil slice and an error, either nothing was sent — a message refused as
// said below, a connection already broken, ctx ended before this call's turn
// — or nothing is known of what was stored: the connection broke before the
// last outcome, as it does when ctx ends there, or the server refused the
// subscription to the replies.
//
// Test the error in this order:
//   - [ErrConnBroken]: the connection is lost, with or without a slice. An
//     [*Error] beside it may be a refusal, not what ended the connection.
//   - [*Error]: the server refused something and the connection is kept. It is
//     a message, the subscription to the replies, or else, as the error's text
//     says, what an earlier call sent, a [Conn.Publish] most likely.
//
// A subject that is empty or holds white space, and a payload past the
// server's max_payload, are refused before anything is sent. The server
// holds the acknowledgements, about a hundred bytes each, until the write
// ends: a batch of a few thousand messages is the measure, not millions.
func (c *Conn) PublishAcked(ctx context.Context, msgs []Outbound) ([]PubAck, error) {
	if len(msgs) == 0 {
		return nil, nil
	}
	acks := make([]PubAck, len(msgs))
	known := 0
	earlier, err := c.ask(ctx, msgs, func(i int, o op, refused error) {
		known++
		if refused != nil {
			acks[i] = PubAck{Err: refused}
		} else {
			acks[i] = pubAck(o)
		}
	})
	if known < len(msgs) {
		return nil, joined(err, earlier)
	}
	failed, first := 0, -1
	for i := range acks {
		if acks[i].Err == nil {
			continue
		}
		failed++
		if first < 0 {
			first = i
		}
	}
	var notStored error
	if failed > 0 {
		notStored = fmt.Errorf("nats: %d of %d messages not stored; message %d: %w", failed, len(msgs), first, acks[first].Err)
	}
	return acks, joined(notStored, err, earlier)
}

// pubAck reads one reply to a published message.
func pubAck(o op) PubAck {
	if code, desc, ok := o.statusOnly(); ok {
		return PubAck{Err: &StatusError{Code: code, Description: desc}}
	}
	var r struct {
		Stream   string `json:"stream"`
		Sequence uint64 `json:"seq"`
		Error    *struct {
			Code        int    `json:"code"`
			ErrCode     int    `json:"err_code"`
			Description string `json:"description"`
		} `json:"error"`
	}
	if err := json.Unmarshal(o.data, &r); err != nil {
		return PubAck{Err: fmt.Errorf("%w: a publish acknowledgement: %s", ErrProtocol, clip(err.Error()))}
	}
	if r.Error != nil {
		return PubAck{Err: &APIError{Code: r.Error.Code, ErrCode: r.Error.ErrCode, Description: r.Error.Description}}
	}
	if r.Stream == "" {
		return PubAck{Err: fmt.Errorf("%w: a publish acknowledgement without a stream: %q", ErrProtocol, clip(string(o.data)))}
	}
	return PubAck{Stream: r.Stream, Sequence: r.Sequence}
}
