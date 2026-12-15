package quic

import (
	"fmt"
	"io"
	"log/slog"
	"net"
)

// A [Listener] and a [Conn] hold secrets in unexported fields: the
// listener's StatelessResetKey and RetryTokenKey, the packet keys, the reset
// tokens and the reset key of a connection. fmt and slog's text handler read
// such fields by reflection, so a value passed to a log line would print
// them, and whoever reads the log could end connections or mint Retry
// tokens. These types therefore print by an address alone, through
// printedAs: nothing of the struct is dumped, so no later field can leak.
//
// Each has a Format method, which fmt calls for every verb it gives to a
// method (a String method is called for v, s, x, X and q only, and %d would
// dump the struct), and a LogValue method, because slog's JSON handler calls
// neither. fmt gives none to %p, nor to %w on a value that is no error: it
// prints the operand itself, by reflection. A Listener and a Stream show no
// secret there, since what they hold is behind a pointer, an address below
// the first level; a Conn shows its fields, reset tokens and packet-
// protection secrets among them (see [Conn]).

// printedAs is the one form these types print in: its kind and the address
// that names it, "?" when it has none.
func printedAs(kind string, addr net.Addr) string {
	if addr == nil {
		return "quic." + kind + "{?}"
	}
	return fmt.Sprintf("quic.%s{%s}", kind, addr)
}

// formatAs is what every Format method does: write the one fixed form,
// whatever the verb and its flags.
func formatAs(f fmt.State, s string) { _, _ = io.WriteString(f, s) }

// String prints the listener by its local address, never its keys.
func (l *Listener) String() string {
	if l == nil || l.pc == nil {
		return "quic.Listener(nil)"
	}
	return printedAs("Listener", l.Addr())
}

// Format prints as String does under every verb fmt gives to a method; see
// the note at the top of the file for %w and %p.
func (l *Listener) Format(f fmt.State, _ rune) { formatAs(f, l.String()) }

// GoString prints as String does, for the code that calls it directly: fmt
// itself goes through Format.
func (l *Listener) GoString() string { return l.String() }

// LogValue is String for slog, whose JSON handler would otherwise marshal
// the value itself.
func (l *Listener) LogValue() slog.Value { return slog.StringValue(l.String()) }

// String prints the connection by its peer's address, never its keys. It
// reads the address without taking the connection's lock, so printing from
// inside a callback cannot deadlock.
func (c *Conn) String() string {
	if c == nil {
		return "quic.Conn(nil)"
	}
	return printedAs("Conn", c.RemoteAddr())
}

// Format prints as String does under every verb fmt gives to a method. Under
// %w, which fmt refuses on a value that is no error and then prints field by
// field, a Conn shows what it holds: never pass one to %w.
func (c *Conn) Format(f fmt.State, _ rune) { formatAs(f, c.String()) }

// GoString prints as String does, for the code that calls it directly: fmt
// itself goes through Format.
func (c *Conn) GoString() string { return c.String() }

// LogValue is String for slog.
func (c *Conn) LogValue() slog.Value { return slog.StringValue(c.String()) }

// String prints the stream by its identifier. Its conn field is a pointer to
// a [Conn], which fmt dumps field by field under %s whatever methods the
// Conn has: the stream must not be printed by reflection.
func (s *Stream) String() string {
	if s == nil {
		return "quic.Stream(nil)"
	}
	return fmt.Sprintf("quic.Stream{%d}", s.id)
}

// Format prints as String does under every verb fmt gives to a method; see
// the note at the top of the file for %w and %p.
func (s *Stream) Format(f fmt.State, _ rune) { formatAs(f, s.String()) }

// LogValue is String for slog.
func (s *Stream) LogValue() slog.Value { return slog.StringValue(s.String()) }
