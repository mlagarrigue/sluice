package postgres

import (
	"io"
	"net"
	"testing"

	"github.com/mlagarrigue/sluice/internal/pgwire"
)

// Run under -race. Tx.Savepoints writes its statements on a goroutine while it
// reads the answers; a CopyInResponse met on that read is refused with a
// CopyFail written on c.w — which the sender owned until it was joined, after
// the read returned: the race detector reported the two goroutines on
// Writer.buf. The refusal now waits for the sender. The witness plays the same
// script without the CopyInResponse: the read only reads.
func TestSavepointsReadWaitsForTheSenderBeforeWriting(t *testing.T) {
	run := func(t *testing.T, copyIn bool) error {
		t.Helper()
		client, server := net.Pipe()
		defer func() { _ = client.Close(); _ = server.Close() }()
		go func() {
			var s []byte
			if copyIn {
				// Text format, zero columns, then what the backend does next:
				// the CopyFail's error and the ready the first savepoint owes.
				s = append(s, frame(pgwire.BackendCopyInResponse, "\x00\x00\x00")...)
				s = append(s, beErrorResponse("57014", "COPY from stdin failed")...)
			} else {
				s = append(s, beCommandComplete("SAVEPOINT")...)
			}
			s = append(s, beReadyForQuery()...)
			s = append(s, beCommandComplete("SAVEPOINT")...)
			s = append(s, beReadyForQuery()...)
			_, _ = server.Write(s)
			_, _ = io.Copy(io.Discard, server)
		}()
		tx := &Tx{conn: NewConn(client, Config{})}
		return tx.Savepoints(t.Context(), "a", "b")
	}
	t.Run("witness: ordinary SQL", func(t *testing.T) {
		if err := run(t, false); err != nil {
			t.Fatalf("Savepoints = %v, want nil", err)
		}
	})
	t.Run("the read meets copy-in", func(t *testing.T) {
		if err := run(t, true); err == nil {
			t.Fatal("Savepoints accepted a CopyInResponse")
		}
	})
}
