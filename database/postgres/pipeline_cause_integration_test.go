package postgres_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/database/postgres"
)

// A pipeline larger than the socket buffers whose first part answers a row
// over Config.MaxMessageBytes. The reader refuses the row while the write is
// still going; the error must still be ErrMessageTooLarge.
func TestPipelineLargerThanTheSocketBuffersKeepsMessageTooLarge(t *testing.T) {
	addr, cfg := pgTarget(t)
	cfg.MaxMessageBytes = 64 << 10
	conn := dialWith(t, addr, cfg)
	ctx := t.Context()
	tx, err := conn.Begin(ctx, postgres.TxConfig{})
	if err != nil {
		t.Fatal(err)
	}
	// One row of 200 000 bytes first, then 400 parts of a 64 KiB parameter,
	// more than the kernel buffers hold.
	pad := []byte(strings.Repeat("p", 64<<10))
	parts := []postgres.Part{{SQL: "SELECT repeat('x', 200000)"}}
	for range 400 {
		parts = append(parts, postgres.Part{SQL: "SELECT length($1::text)", Params: []postgres.Param{{Value: pad}}})
	}
	err = tx.Pipeline(ctx, parts, postgres.QueryConfig{}, func(int, sluice.Batch[postgres.Row]) bool { return true })
	if !errors.Is(err, postgres.ErrConnBroken) {
		t.Fatalf("err = %v, want a broken connection", err)
	}
	if !errors.Is(err, postgres.ErrMessageTooLarge) {
		t.Errorf("err = %v\nwant ErrMessageTooLarge: the row over Config.MaxMessageBytes is why the connection broke", err)
	}
}
