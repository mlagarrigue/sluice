package postgres

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/database/postgres/pgtype"
	"github.com/mlagarrigue/sluice/internal/pgwire"
)

// A pipelined write and its read overlap. When the read breaks the
// connection first, the sender fails only on the close that followed, so the
// reader's reason (ErrMessageTooLarge, ErrProtocol) is the cause the caller
// must see, not the sender's "closed" error.
//
// The server answers and never reads: on net.Pipe the sender is blocked from
// its first byte, which stands for a write larger than the socket buffers.

// oversizedRowAnswer is a parse, a bind, a row description and a DataRow
// header that announces 1 MiB.
func oversizedRowAnswer() []byte {
	var s []byte
	s = append(s, beSimple(pgwire.BackendParseComplete)...)
	s = append(s, beSimple(pgwire.BackendBindComplete)...)
	s = append(s, beRowDescription([]string{"v"}, []uint32{pgtype.OIDText})...)
	return append(s, pgwire.BackendDataRow, 0x00, 0x10, 0x00, 0x00)
}

// stalledServer writes answer, then never reads.
func stalledServer(t *testing.T, answer []byte) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	release := make(chan struct{})
	t.Cleanup(func() { close(release); _ = client.Close(); _ = server.Close() })
	go func() {
		_, _ = server.Write(answer)
		<-release
	}()
	return client
}

func TestPipelineKeepsMessageTooLargeWhenTheSenderFailsAfterIt(t *testing.T) {
	conn := NewConn(stalledServer(t, oversizedRowAnswer()), Config{MaxMessageBytes: 64 << 10})
	tx := &Tx{conn: conn}
	err := tx.Pipeline(t.Context(), []Part{{SQL: "SELECT v"}}, QueryConfig{}, func(int, sluice.Batch[Row]) bool { return true })
	if !errors.Is(err, ErrConnBroken) {
		t.Fatalf("err = %v, want a broken connection", err)
	}
	if !errors.Is(err, ErrMessageTooLarge) || !errors.Is(conn.Err(), ErrMessageTooLarge) {
		t.Errorf("err = %v\nconn.Err() = %v\nwant ErrMessageTooLarge, the reason the reader broke the connection", err, conn.Err())
	}
	if strings.Contains(err.Error(), "sending the pipeline") {
		t.Errorf("err = %v: it names the sender, which failed only on the close that followed", err)
	}
}

func TestPipelineKeepsErrProtocolWhenTheSenderFailsAfterIt(t *testing.T) {
	answer := append(beSimple(pgwire.BackendParseComplete), frame('q', "")...)
	conn := NewConn(stalledServer(t, answer), Config{})
	tx := &Tx{conn: conn}
	err := tx.Pipeline(t.Context(), []Part{{SQL: "SELECT 1"}}, QueryConfig{}, func(int, sluice.Batch[Row]) bool { return true })
	if !errors.Is(err, ErrProtocol) {
		t.Errorf("err = %v, want ErrProtocol, the reason the reader broke the connection", err)
	}
}

func TestPipelineKeepsMessageTooLargeWhenTheSenderHasReturned(t *testing.T) {
	conn := NewConn(&fakeServer{responses: [][]byte{oversizedRowAnswer()}}, Config{MaxMessageBytes: 64 << 10})
	tx := &Tx{conn: conn}
	err := tx.Pipeline(t.Context(), []Part{{SQL: "SELECT v"}}, QueryConfig{}, func(int, sluice.Batch[Row]) bool { return true })
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Errorf("err = %v, want ErrMessageTooLarge", err)
	}
}

func TestSavepointsKeepsMessageTooLargeWhenTheSenderFailsAfterIt(t *testing.T) {
	// A ParameterStatus longer than the bound, announced at its header.
	answer := []byte{pgwire.BackendParameterStatus, 0x00, 0x10, 0x00, 0x00}
	conn := NewConn(stalledServer(t, answer), Config{MaxMessageBytes: 64 << 10})
	tx := &Tx{conn: conn}
	err := tx.Savepoints(t.Context(), "a", "b")
	if !errors.Is(err, ErrConnBroken) {
		t.Fatalf("err = %v, want a broken connection", err)
	}
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Errorf("err = %v, want ErrMessageTooLarge, the reason the reader broke the connection", err)
	}
	if strings.Contains(err.Error(), "establishing") {
		t.Errorf("err = %v: it names the sender, which failed only on the close that followed", err)
	}
}

func TestSavepointsKeepsErrProtocolWhenTheSenderFailsAfterIt(t *testing.T) {
	conn := NewConn(stalledServer(t, frame('q', "")), Config{})
	tx := &Tx{conn: conn}
	err := tx.Savepoints(t.Context(), "a", "b")
	if !errors.Is(err, ErrProtocol) {
		t.Errorf("err = %v, want ErrProtocol, the reason the reader broke the connection", err)
	}
}
