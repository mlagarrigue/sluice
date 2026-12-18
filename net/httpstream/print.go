package httpstream

import (
	"fmt"
	"io"
	"log/slog"
)

// A [Server] keeps the HTTP/3 connections it serves in a map keyed by
// *quic.Conn. fmt prints a pointer found inside a struct, under %s, by
// dumping what it points to, methods ignored, so a log line given a Server
// would write out the fields of each live connection: among them the reset
// tokens the peer issued and the one this end announced, which let whoever
// reads the log end that connection. A Server prints by a short fixed form
// instead, and nothing of the struct is dumped.
//
// A [Request] holds no such secret: what its fields reach under %s is its
// body state, its TLS connection state and the sender of its interim
// responses, and a dump of those shows no key. It prints by its request line
// all the same, as a defence, so that a field added to it later does not
// start to write a connection to the log. Its Format takes the value, so a
// Request copied out of a batch prints the same way. The defence is fmt's and
// slog's text handler's alone: slog's JSON handler marshals the exported
// fields, header values and body included, an authorization header among them,
// so a program that logs a Request in JSON picks the fields it logs.

// String names the server without printing its connections.
func (s *Server) String() string { return "httpstream.Server{}" }

// GoString prints as String does, for the code that calls it directly: fmt
// itself goes through Format.
func (s *Server) GoString() string { return s.String() }

// Format prints as String does under every verb fmt hands to a Formatter,
// which a String method alone is not: fmt calls String for v, s, x, X and q
// only. It is not handed %w or %p. A *Server is not an error, so [fmt.Errorf]
// with %w prints a bad-verb dump of the struct (go vet flags it), in which
// what the server points to, its connections among it, shows as addresses;
// %p prints the pointer's address. Neither can be changed from here.
func (s *Server) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// LogValue is String for slog, whose JSON handler would marshal the value.
func (s *Server) LogValue() slog.Value { return slog.StringValue(s.String()) }

// Format prints the request line, the method and the target as
// [Request.Target] holds it, under every verb fmt hands to a Formatter. It is
// not handed %w or %p, and a Request is not an error: [fmt.Errorf] with %w,
// and %p on a Request value, print a bad-verb dump of the struct, whose
// header values and body come out as lists of byte values, an authorization
// header included. go vet flags the %w but not the %p. A nil *Request prints
// <nil> through fmt, which recovers the panic of a value method called on it;
// slog, given no LogValue, prints what it does for any other value, <nil> in
// text and null in JSON.
func (r Request) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "httpstream.Request{%s %s}", r.Method, r.Target)
}
