package postgres_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/database/postgres"
	"github.com/mlagarrigue/sluice/internal/pgwire"
)

// The largest message the Writer frames is the largest the server takes: it
// reads the body of one announced at that length, and closes the connection on
// one byte more.
func TestIntegrationTheOutgoingBoundIsTheServers(t *testing.T) {
	addr, cfg := pgTarget(t)
	// announce opens a connection and sends the header of a message.
	announce := func(length uint32) net.Conn {
		t.Helper()
		var nc net.Conn
		conn, err := postgres.Connect(t.Context(), func(ctx context.Context) (io.ReadWriteCloser, error) {
			var d net.Dialer
			var err error
			nc, err = d.DialContext(ctx, "tcp", addr)
			return nc, err
		}, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = nc.SetDeadline(time.Now().Add(time.Minute)) // a guard, not a measure
		if _, err := nc.Write(binary.BigEndian.AppendUint32([]byte{pgwire.FrontendQuery}, length)); err != nil {
			t.Fatal(err)
		}
		return nc
	}

	// More body than the sockets between the two hold is written only if the
	// server reads it.
	taken := announce(pgwire.MaxOutgoingMessage)
	chunk := make([]byte, 1<<20)
	for i := range 64 {
		if _, err := taken.Write(chunk); err != nil {
			t.Fatalf("a length of %d: the server stopped reading within %d MiB: %v", pgwire.MaxOutgoingMessage, i+1, err)
		}
	}

	refused := announce(pgwire.MaxOutgoingMessage + 1)
	n, err := refused.Read(make([]byte, 1))
	if ne, ok := errors.AsType[net.Error](err); n != 0 || err == nil || ok && ne.Timeout() {
		t.Errorf("a length of %d: read %d bytes, %v; want the connection closed", pgwire.MaxOutgoingMessage+1, n, err)
	}
}
