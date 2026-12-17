// This file is the framing layer, and it has one job: turn a byte stream into
// messages and back without ever trusting what it reads. Everything above it —
// message types, the extended query protocol, COPY — is built on these two
// types, [Reader] and [Writer].

package pgwire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// MaxOutgoingMessage bounds one message this package writes, its length field
// included and its type byte not: the server closes the connection on
// anything longer (PQ_LARGE_MESSAGE_LIMIT in libpq.h, its MaxAllocSize less
// one, two bytes under 1 GiB), and past 4 GiB the length field itself would
// wrap and corrupt the stream. The bound is checked when the message is framed
// and reported by [Writer.Flush], before a byte of it is written.
const MaxOutgoingMessage = 1<<30 - 2

// ErrMessageTooLarge reports a message read whose declared length exceeds
// the reader's limit, returned before anything is allocated for that
// message, which is the whole point of the limit (guarantee S8): a length
// prefix is attacker-controlled, and a reader that allocates first and
// checks second can be made to allocate two gigabytes by four bytes of
// input. The limit is the connector's Config.MaxMessageBytes, which the
// connector's error names when it breaks the connection.
var ErrMessageTooLarge = errors.New("postgres: message longer than the limit")

// ErrOutgoingTooLarge reports a message to write past [MaxOutgoingMessage],
// reported by [Writer.Flush] before a byte of the batch goes out, or found
// before anything is buffered ([BindLen]). It is not ErrMessageTooLarge:
// nothing is wrong with the stream, no setting moves the bound, and the
// connection stays usable.
var ErrOutgoingTooLarge = errors.New("postgres: message too long to send")

// ErrMalformedMessage reports a length prefix that cannot describe a message —
// shorter than the four bytes it counts itself. There is no recovery: the
// stream position is no longer known, so the connection is finished.
var ErrMalformedMessage = errors.New("postgres: malformed message length")

// DefaultMaxMessage is the message size a [Reader] accepts when none is
// stated: large enough for the rows and COPY chunks a real workload sends,
// small enough that a hostile or corrupted length prefix cannot exhaust the
// process. Guarantee S3 asks for a restrictive default rather than none;
// raise it deliberately through [Reader.SetMaxMessage] for a workload that
// genuinely moves larger values.
const DefaultMaxMessage = 64 << 20 // 64 MiB

// LengthSize is the width of the length prefix, which counts itself.
const LengthSize = 4

// bufferRetainBytes is the buffer a [Reader] or a [Writer] keeps indefinitely,
// and bufferShrinkAfter is how many consecutive messages, or flushes, that fit
// in it make a larger buffer go. One large row, or one large batch written,
// otherwise pins its size for the rest of the connection's life — per
// connection, so a pool of a hundred that each met one 64 MiB value holds
// 6 GiB to read rows of a hundred bytes.
const (
	bufferRetainBytes = 1 << 20
	bufferShrinkAfter = 256
)

// Message is one protocol message.
//
// Body borrows the reader's buffer and is valid only until the next call to
// [Reader.Next] — the same rule as [github.com/mlagarrigue/sluice.Batch], for the same reason: a
// connection that allocates per message allocates per row, and per row is the
// cost this library exists to remove. Retaining a Body requires copying it.
type Message struct {
	// Type is the message type byte — 'D' for DataRow, 'C' for Command
	// Complete, and so on. It is zero for a startup message, which is the one
	// message with no type byte.
	Type byte

	// Body is the payload, without the type byte and without the length
	// prefix. It is valid until the next read.
	Body []byte
}

// Reader reads protocol messages from a stream.
//
// It is not safe for concurrent use: a connection is a conversation, and two
// goroutines reading one is a protocol violation before it is a data race.
type Reader struct {
	r   io.Reader
	buf []byte
	max int

	// win is the read-ahead window of a reader built by [NewReaderSize]; the
	// unread bytes are win[lo:hi]. A message that fits is sliced out of it,
	// header and body, with no copy; one larger than the window goes to buf.
	// A reader built by [NewReader] has none and reads the transport directly.
	win    []byte
	lo, hi int
	// err is a read's error that came with the bytes still in win, kept for
	// the fill that needs more than them.
	err error

	// small counts consecutive messages that would have fit in
	// [bufferRetainBytes] while the buffer is larger than that. See bodyBuffer
	// for why the buffer gives memory back.
	small int

	// hdr is read into before anything is allocated for the body, so that the
	// length can be judged before it is believed.
	hdr [1 + LengthSize]byte
}

// NewReader returns a Reader over r, accepting messages up to
// [DefaultMaxMessage].
func NewReader(r io.Reader) *Reader {
	return &Reader{r: r, max: DefaultMaxMessage}
}

// NewReaderSize returns a Reader over r that pulls up to size bytes of the
// stream in one read and serves the messages in them from there: one read
// per size bytes rather than two per message, the header and the body.
//
// It reads ahead, so nothing else may read r once it has: the bytes it took
// belong to the messages after the one returned.
func NewReaderSize(r io.Reader, size int) *Reader {
	return &Reader{r: r, max: DefaultMaxMessage, win: make([]byte, size)}
}

// MaxMessage reports the limit [Reader.SetMaxMessage] set.
func (rd *Reader) MaxMessage() int { return rd.max }

// Buffered reports whether the next message is already whole in the read
// window, so that Next returns it without reading from the connection. A
// reader without a window holds nothing between messages and reports false.
//
// It is what lets a stream close a batch on what the server has already
// delivered instead of waiting on the socket for the next message.
func (rd *Reader) Buffered() bool {
	const hdrLen = 1 + LengthSize
	if rd.win == nil || rd.hi-rd.lo < hdrLen {
		return false
	}
	length := int(int32(binary.BigEndian.Uint32(rd.win[rd.lo+1 : rd.lo+hdrLen]))) //nolint:gosec // G115: the protocol field is int32
	return length >= LengthSize && rd.hi-rd.lo >= 1+length
}

// SetMaxMessage sets the largest message the reader will accept. A value of
// zero or less restores [DefaultMaxMessage] rather than removing the limit:
// there is no legitimate way to ask this package for an unbounded read.
//
// The limit bounds the buffer too, which is reused across messages and grows
// to fit the largest one met. It does not stay there: after a run of
// messages that fit in 1 MiB, a larger buffer is released, so one oversized
// row costs its memory for a while rather than for the connection's life.
func (rd *Reader) SetMaxMessage(n int) {
	if n <= 0 {
		n = DefaultMaxMessage
	}
	rd.max = n
}

// Next reads the next message.
//
// The returned Message borrows the reader's buffer: it is valid until the
// following call. At the clean end of the stream Next returns [io.EOF]; a
// stream that ends part-way through a message returns
// [io.ErrUnexpectedEOF], because those are different facts about a connection
// and collapsing them hides a truncated response.
func (rd *Reader) Next() (Message, error) {
	if rd.win != nil {
		return rd.nextWindowed()
	}
	if _, err := io.ReadFull(rd.r, rd.hdr[:]); err != nil {
		return Message{}, err
	}
	typ := rd.hdr[0]
	// The prefix is a signed int32 in the protocol, and reading it as one is
	// what lets a negative length be reported as the malformed thing it is
	// rather than as an implausibly large message.
	length := int(int32(binary.BigEndian.Uint32(rd.hdr[1:]))) //nolint:gosec // G115: the protocol field is int32

	body, err := rd.readBody(length)
	if err != nil {
		return Message{}, err
	}
	return Message{Type: typ, Body: body}, nil
}

// NextStartup reads a startup-phase message, which carries no type byte: the
// startup packet itself, and the SSL and GSSAPI requests. Every later message
// has one, so this is called once per connection at most.
func (rd *Reader) NextStartup() (Message, error) {
	if rd.win != nil {
		return Message{}, errors.New("pgwire: a startup message is read by a reader without a window")
	}
	if _, err := io.ReadFull(rd.r, rd.hdr[:LengthSize]); err != nil {
		return Message{}, err
	}
	length := int(int32(binary.BigEndian.Uint32(rd.hdr[:LengthSize]))) //nolint:gosec // G115: the protocol field is int32

	body, err := rd.readBody(length)
	if err != nil {
		return Message{}, err
	}
	return Message{Body: body}, nil
}

// readBody validates a declared length and reads the payload it announces.
//
// The order is the guarantee: length is compared to the limit **before** the
// buffer is grown, so a four-byte prefix claiming two gigabytes costs a
// comparison and an error rather than two gigabytes.
func (rd *Reader) readBody(length int) ([]byte, error) {
	if err := rd.checkLength(length); err != nil {
		return nil, err
	}
	n := length - LengthSize
	body := rd.bodyBuffer(n)
	if n == 0 {
		return body, nil // a body-less message: Sync, Terminate, and friends
	}
	if _, err := io.ReadFull(rd.r, body); err != nil {
		if errors.Is(err, io.EOF) {
			// The header promised a body the stream did not deliver. That is a
			// truncated message, not a clean end.
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return body, nil
}

func (rd *Reader) checkLength(length int) error {
	switch {
	case length < LengthSize:
		// The prefix counts itself, so anything below four — including the
		// negative values a signed int32 can carry — describes nothing.
		return fmt.Errorf("%w: %d", ErrMalformedMessage, length)
	case length > rd.max:
		return fmt.Errorf("%w: %d bytes, limit %d", ErrMessageTooLarge, length, rd.max)
	}
	return nil
}

// nextWindowed is Next for a reader with a window. The length is judged from
// the header before the body is waited for, as in readBody, so a prefix
// claiming two gigabytes still costs a comparison.
func (rd *Reader) nextWindowed() (Message, error) {
	const hdrLen = 1 + LengthSize
	if err := rd.fill(hdrLen); err != nil {
		if rd.lo == rd.hi && errors.Is(err, io.EOF) {
			return Message{}, io.EOF // between two messages: a clean end
		}
		return Message{}, unexpected(err)
	}
	hdr := rd.win[rd.lo : rd.lo+hdrLen]
	typ := hdr[0]
	length := int(int32(binary.BigEndian.Uint32(hdr[1:]))) //nolint:gosec // G115: the protocol field is int32
	if err := rd.checkLength(length); err != nil {
		return Message{}, err
	}
	n := length - LengthSize
	if hdrLen+n > len(rd.win) {
		// Larger than the window: what of it is buffered is copied out, the
		// rest read straight into the body.
		rd.lo += hdrLen
		body := rd.bodyBuffer(n)
		k := copy(body, rd.win[rd.lo:rd.hi])
		rd.lo += k
		if k < n && rd.err != nil {
			return Message{}, unexpected(rd.err)
		}
		if _, err := io.ReadFull(rd.r, body[k:]); err != nil {
			return Message{}, unexpected(err)
		}
		return Message{Type: typ, Body: body}, nil
	}
	if err := rd.fill(hdrLen + n); err != nil {
		return Message{}, unexpected(err)
	}
	start := rd.lo + hdrLen
	rd.lo = start + n
	return Message{Type: typ, Body: rd.win[start:rd.lo:rd.lo]}, nil
}

// Pending reports whether the reader holds something not yet read as a
// message: bytes in its window, or a read's error kept for the next fill.
func (rd *Reader) Pending() bool { return rd.hi > rd.lo || rd.err != nil }

// fill reads until the window holds n unread bytes, n at most its size.
//
// The unread tail moves to the front before every read, not only when n
// would not fit behind it: a read into the last few bytes of the window is a
// system call for a few bytes, and the wide scan measured +16% when the tail
// stayed put. The tail is shorter than a message, so the copy is too.
func (rd *Reader) fill(n int) error {
	if rd.hi-rd.lo >= n {
		return nil
	}
	if rd.err != nil {
		return rd.err
	}
	if rd.lo > 0 {
		rd.hi = copy(rd.win, rd.win[rd.lo:rd.hi])
		rd.lo = 0
	}
	for rd.hi-rd.lo < n {
		k, err := rd.r.Read(rd.win[rd.hi:])
		rd.hi += k
		if err != nil {
			rd.err = err
			if rd.hi-rd.lo >= n {
				return nil // the bytes first; the error with the next fill
			}
			return err
		}
	}
	return nil
}

// unexpected turns the end of the stream inside a message into the
// truncation it is.
func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// bodyBuffer returns rd.buf sized to n, grown or given back as the messages
// it holds grow and shrink.
func (rd *Reader) bodyBuffer(n int) []byte {
	if cap(rd.buf) > bufferRetainBytes {
		// Only a reader that once met a large message pays this branch's
		// body; the steady state is one comparison. A run of messages that
		// all fit in the retained size releases the large buffer — the next
		// large one grows it again, which costs an allocation per run rather
		// than per message.
		if n <= bufferRetainBytes {
			rd.small++
			if rd.small >= bufferShrinkAfter {
				rd.buf, rd.small = make([]byte, bufferRetainBytes), 0
			}
		} else {
			rd.small = 0
		}
	}
	if cap(rd.buf) < n {
		// Grown with headroom rather than to exactly n: a stream of steadily
		// larger messages would otherwise reallocate on every new high-water
		// mark. Doubling costs log(max) allocations over the connection's
		// life; the cap keeps a single large message from reserving more than
		// the limit already allows.
		rd.buf = make([]byte, min(max(n, 2*cap(rd.buf)), rd.max-LengthSize))
	}
	rd.buf = rd.buf[:n]
	return rd.buf
}

// Writer builds protocol messages into a reused buffer and writes them out.
//
// Messages accumulate until [Writer.Flush], which is what makes the extended
// query protocol worth its name: Parse, Bind, Execute and Sync for a whole
// batch leave in one write, and the eleven round trips of the architecture's
// "Pipelining and COPY" become two. Like [Reader] it is single-conversation,
// not concurrent.
type Writer struct {
	w   io.Writer
	buf []byte
	// max is the outbound bound, MaxOutgoingMessage unless a test lowers it;
	// err holds the first message that broke it, reported by Flush.
	max int
	err error

	// small counts consecutive flushes that would have fit in
	// bufferRetainBytes while the buffer is larger than that. See release.
	small int
}

// NewWriter returns a Writer over w.
func NewWriter(w io.Writer) *Writer {
	return &Writer{w: w, max: MaxOutgoingMessage}
}

// framed checks the length of a message of n bytes (type byte excluded)
// against the outbound bound. Over it, the message is not framed: the first
// failure is kept for Flush and the buffer is cut back to from.
func (wr *Writer) framed(from, n int) bool {
	if n <= wr.max {
		return true
	}
	if wr.err == nil {
		wr.err = fmt.Errorf("%w: a %d-byte message, over the %d bytes a server accepts", ErrOutgoingTooLarge, n, wr.max)
	}
	wr.buf = wr.buf[:from]
	return false
}

// Buffered reports how many bytes are waiting for a flush. It is what a caller
// watches to decide when a batch has grown enough to send.
func (wr *Writer) Buffered() int { return len(wr.buf) }

// Message appends a complete message of the given type.
//
// The length prefix is computed here rather than by the caller, because a
// hand-written length is a class of bug this package should not be able to
// have.
func (wr *Writer) Message(typ byte, body []byte) {
	if !wr.framed(len(wr.buf), LengthSize+len(body)) {
		return
	}
	wr.buf = append(wr.buf, typ)
	wr.buf = binary.BigEndian.AppendUint32(wr.buf, uint32(LengthSize+len(body))) //nolint:gosec // G115: under MaxOutgoingMessage
	wr.buf = append(wr.buf, body...)
}

// Startup appends a message with no type byte, for the startup phase.
func (wr *Writer) Startup(body []byte) {
	if !wr.framed(len(wr.buf), LengthSize+len(body)) {
		return
	}
	wr.buf = binary.BigEndian.AppendUint32(wr.buf, uint32(LengthSize+len(body))) //nolint:gosec // G115: under MaxOutgoingMessage
	wr.buf = append(wr.buf, body...)
}

// Begin starts a message written in place, returning the offset [Writer.End]
// needs. It is for the messages whose length is not known until the fields are
// encoded — Bind with a batch of parameters, CopyData with a batch of rows —
// where building the body in a second buffer just to measure it would be a
// copy per batch.
//
//	at := w.Begin('B')
//	w.AppendString(portal)
//	w.AppendString(stmt)
//	w.End(at)
func (wr *Writer) Begin(typ byte) int {
	wr.buf = append(wr.buf, typ)
	at := len(wr.buf)
	wr.buf = append(wr.buf, 0, 0, 0, 0) // patched by End
	return at
}

// End writes the length of a message begun at the offset Begin returned. A
// message grown past the outbound bound is dropped whole, type byte
// included, and Flush reports it.
func (wr *Writer) End(at int) {
	if !wr.framed(at-1, len(wr.buf)-at) {
		return
	}
	binary.BigEndian.PutUint32(wr.buf[at:at+LengthSize], uint32(len(wr.buf)-at)) //nolint:gosec // G115: under MaxOutgoingMessage
}

// AppendBytes appends raw bytes to the message being built.
func (wr *Writer) AppendBytes(b []byte) { wr.buf = append(wr.buf, b...) }

// AppendString appends a C string — the protocol's null-terminated form.
func (wr *Writer) AppendString(s string) {
	wr.buf = append(wr.buf, s...)
	wr.buf = append(wr.buf, 0)
}

// AppendUint16 appends a 16-bit field in the protocol's byte order.
func (wr *Writer) AppendUint16(v uint16) { wr.buf = binary.BigEndian.AppendUint16(wr.buf, v) }

// AppendUint32 appends a 32-bit field in the protocol's byte order.
func (wr *Writer) AppendUint32(v uint32) { wr.buf = binary.BigEndian.AppendUint32(wr.buf, v) }

// Flush writes everything buffered and empties the buffer, keeping its
// capacity for the next batch unless a run of small ones shows it is no longer
// needed.
//
// A failed flush leaves the buffer cleared: the connection's position is no
// longer known after a partial write, so retrying the same bytes would
// corrupt the stream rather than repair it. The error is the end of that
// connection.
func (wr *Writer) Flush() error {
	if err := wr.err; err != nil {
		// Nothing of the batch goes out: the message that broke the bound
		// was part of it, and the caller's conversation is in error before
		// a byte crossed. The writer is usable again for the next one.
		wr.err = nil
		wr.release()
		return err
	}
	if len(wr.buf) == 0 {
		return nil
	}
	_, err := wr.w.Write(wr.buf)
	wr.release()
	return err
}

// release empties the buffer, and gives it back when it is larger than
// bufferRetainBytes and the last bufferShrinkAfter flushes did without: the
// rule of the Reader's bodyBuffer.
func (wr *Writer) release() {
	switch {
	case cap(wr.buf) <= bufferRetainBytes:
	case len(wr.buf) > bufferRetainBytes:
		wr.small = 0
	default:
		wr.small++
		if wr.small >= bufferShrinkAfter {
			wr.buf, wr.small = nil, 0
		}
	}
	wr.buf = wr.buf[:0]
}
