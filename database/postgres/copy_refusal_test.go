package postgres

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/mlagarrigue/sluice/internal/pgwire"
)

// copyInAnswer is what a backend sends to the extended-query sequence of
// ExecParams("COPY t FROM STDIN").
func copyInAnswer() []byte {
	var b []byte
	b = append(b, beSimple(pgwire.BackendParseComplete)...)
	b = append(b, beSimple(pgwire.BackendBindComplete)...)
	return append(b, frame(pgwire.BackendCopyInResponse, "\x01\x00\x01\x00\x01")...)
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// An error after the first ReadyForQuery of a refused copy-in cannot be
// placed: the Sync may have drawn it, leaving the empty Query's two answers
// to read, or the empty Query may have been cancelled, leaving it none and the
// EmptyQueryResponse never coming. Neither guess is safe — one leaves an
// answer too many, the other waits for ever — so the connection is closed
// with the server's error named.
func TestRefusedCopyClosesTheConnectionOnAnErrorAfterTheFirstReadyForQuery(t *testing.T) {
	for name, responses := range map[string][][]byte{
		"the empty query was cancelled": {
			copyInAnswer(),
			cat(beErrorResponse("42809", "copy failed"), beReadyForQuery(), // the Sync
				beErrorResponse("57014", "canceling statement"), beReadyForQuery()), // the empty Query
		},
		"the sync drew the error": {
			cat(copyInAnswer(), beErrorResponse("42809", "cannot copy to view"), beReadyForQuery()),
			cat(beErrorResponse("57014", "canceling statement"), beReadyForQuery(),
				beSimple(pgwire.BackendEmptyQuery), beReadyForQuery()),
		},
	} {
		t.Run(name, func(t *testing.T) {
			conn := NewConn(&fakeServer{responses: responses}, Config{})
			_, err := conn.ExecParams(t.Context(), "COPY t FROM STDIN", nil)
			if !errors.Is(err, ErrConnBroken) || !errors.Is(conn.Err(), ErrConnBroken) {
				t.Fatalf("err = %v, conn.Err() = %v, want a broken connection", err, conn.Err())
			}
			for _, want := range []string{"COPY", "canceling statement"} {
				if !strings.Contains(conn.Err().Error(), want) {
					t.Errorf("conn.Err() = %v, want it to name %q", conn.Err(), want)
				}
			}
		})
	}
}

// The refusal's read follows the other drains: a FATAL the server sends
// before it closes is reported as why, not as an unexpected EOF; a message
// type the protocol does not define is a lost boundary; a ParameterStatus is
// recorded, not dropped.
func TestRefusedCopyReadsAsTheOtherDrainsDo(t *testing.T) {
	t.Run("a FATAL before the close", func(t *testing.T) {
		conn := NewConn(&fakeServer{responses: [][]byte{copyInAnswer(), beFatal("57P01", "terminating connection due to administrator command")}}, Config{})
		_, err := conn.ExecParams(t.Context(), "COPY t FROM STDIN", nil)
		var closed *serverClosed
		if !errors.As(err, &closed) || !strings.Contains(err.Error(), "terminating connection") {
			t.Errorf("err = %v, want the connection closed by the server, with its reason", err)
		}
	})
	t.Run("an ERROR, then a FATAL, before the close", func(t *testing.T) {
		// The ERROR is the refusal's echo; the FATAL is the last word.
		conn := NewConn(&fakeServer{responses: [][]byte{copyInAnswer(), cat(
			beErrorResponse("57014", "COPY from stdin failed"),
			beFatal("57P01", "terminating connection due to administrator command"))}}, Config{})
		_, err := conn.ExecParams(t.Context(), "COPY t FROM STDIN", nil)
		wantClosedBy(t, err, "57P01")
	})
	t.Run("an undefined message type", func(t *testing.T) {
		conn := NewConn(&fakeServer{responses: [][]byte{copyInAnswer(), frame('q', "")}}, Config{})
		if _, err := conn.ExecParams(t.Context(), "COPY t FROM STDIN", nil); !errors.Is(err, ErrProtocol) {
			t.Errorf("err = %v, want ErrProtocol", err)
		}
	})
	t.Run("a ParameterStatus", func(t *testing.T) {
		conn := NewConn(&fakeServer{responses: [][]byte{
			copyInAnswer(),
			cat(beErrorResponse("57014", "COPY from stdin failed"), beParameterStatus("TimeZone", "UTC"), beReadyForQuery(),
				beSimple(pgwire.BackendEmptyQuery), beReadyForQuery()),
			beReadyForQuery(),
		}}, Config{})
		if _, err := conn.ExecParams(t.Context(), "COPY t FROM STDIN", nil); !errors.Is(err, errCopyFromStdin) {
			t.Fatalf("err = %v, want errCopyFromStdin", err)
		}
		if got := conn.Parameter("TimeZone"); got != "UTC" {
			t.Errorf("Parameter(TimeZone) = %q, want it recorded from the drain", got)
		}
	})
}

// COPY ... TO STDOUT through Exec: the stream that follows is discarded, the
// statement fails by name, and the connection stays usable.
func TestExecRefusesCopyToStdoutAndKeepsTheConnection(t *testing.T) {
	answer := cat(
		frame(pgwire.BackendCopyOutResponse, "\x00\x00\x00"),
		frame(pgwire.BackendCopyData, "1\n"),
		beSimple(pgwire.BackendCopyDone),
		beCommandComplete("COPY 1"),
		beReadyForQuery(),
	)
	conn := NewConn(&fakeServer{responses: [][]byte{answer}}, Config{})
	if err := conn.Exec(t.Context(), "COPY t TO STDOUT"); !errors.Is(err, errCopyToStdout) {
		t.Errorf("err = %v, want errCopyToStdout", err)
	}
	if conn.Err() != nil {
		t.Errorf("the refusal broke the connection: %v", conn.Err())
	}
}
