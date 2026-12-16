package postgres

import (
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice/database/postgres/pgtype"
	"github.com/mlagarrigue/sluice/internal/pgwire"
)

// The rest of a result the consumer stopped reading is being cancelled, the
// cancellation is never confirmed, and the read of the rest meets a message
// over the bound: the connection's error keeps that reason.
func TestAnUnconfirmedRestCancellationKeepsTheReadsOwnCause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, conn := newPipeServer(t)
		conn.cancelKey = &CancelKey{PID: 9, Secret: testSecret}
		packets := make(chan []byte, 1)
		conn.cancelDial = cancelHolding(-1, packets)
		conn.cancelTimeout = 2 * time.Second
		conn.logger = slog.New(&recordHandler{})

		go func() {
			<-srv.read
			srv.write(t, beSimple(pgwire.BackendParseComplete), beSimple(pgwire.BackendBindComplete),
				beRowDescription([]string{"n"}, []uint32{pgtype.OIDInt8}))
			for i := 0; ; i++ {
				select {
				case <-packets:
					// A DataRow header announcing 2 GiB less one byte.
					_, _ = srv.conn.Write([]byte{pgwire.BackendDataRow, 0x7f, 0xff, 0xff, 0xff})
					return
				default:
				}
				srv.write(t, beDataRow(int8Val(int64(i))))
			}
		}()

		_ = firstBatchOnly(t, conn, "SELECT n FROM t")
		if !errors.Is(conn.Err(), ErrConnBroken) {
			t.Fatalf("conn.Err() = %v, want a broken connection", conn.Err())
		}
		if !errors.Is(conn.Err(), ErrMessageTooLarge) {
			t.Errorf("conn.Err() = %v, want ErrMessageTooLarge kept beside the unconfirmed cancellation", conn.Err())
		}
	})
}
