package postgres

import (
	"strings"
	"testing"
	"testing/synctest"
)

// A statement may carry a secret (ALTER ROLE ... PASSWORD '...'), and the
// error of a failed write is kept by the connection until it is closed and
// is the caller's to log: it names the operation, never the text.
func TestAFailedWriteDoesNotPutTheStatementTextInTheError(t *testing.T) {
	sql := "ALTER ROLE app PASSWORD 'SECRETLITERAL" + strings.Repeat("x", 2<<20) + "'"
	for _, op := range []struct {
		name string
		run  func(c *Conn) error
	}{
		{"Conn.Exec", func(c *Conn) error { return c.Exec(t.Context(), sql) }},
		{"Tx.Exec", func(c *Conn) error { return (&Tx{conn: c}).Exec(t.Context(), sql) }},
	} {
		t.Run(op.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := NewConn(&mutePeer{closed: make(chan struct{})}, Config{})
				err := op.run(c)
				if err == nil {
					t.Fatal("no error")
				}
				for what, got := range map[string]string{"the call's error": err.Error(), "Conn.Err()": c.Err().Error()} {
					if len(got) > 4096 || strings.Contains(got, "SECRETLITERAL") {
						t.Errorf("%s is %d bytes and carries the statement text", what, len(got))
					}
				}
				if !contains(err, "sending a statement of") {
					t.Errorf("err = %v, want the operation named", err)
				}
			})
		})
	}
}
