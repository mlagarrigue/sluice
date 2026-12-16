package postgres_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/mlagarrigue/sluice/database/postgres"
	"github.com/mlagarrigue/sluice/database/postgres/pgtype"
)

// The server refuses a value with more elements than its count can announce,
// and the connection serves the next query. A tsvector is refused for its
// count, which is past the server's limit; a numeric for the digits its count
// leaves over, the same answer a truncated count draws, so what is written
// there is held by TestACountPastItsFieldIsOneTheServerRefuses.
func TestIntegrationTheServerRefusesACountPastItsField(t *testing.T) {
	const n = 1<<16 + 1
	conn := dial(t)
	for _, tc := range []struct {
		name  string
		sql   string
		param postgres.Param
		want  string // in the server's message, in English on a test server
	}{
		{"tsvector", "SELECT $1::tsvector", postgres.Param{
			OID:   pgtype.OIDTSVector,
			Value: pgtype.AppendTSVector(nil, []pgtype.Lexeme{{Word: "a", Positions: make([]pgtype.TSPosition, n)}}),
		}, "unexpected number of tsvector positions"},
		{"numeric", "SELECT $1::numeric", postgres.Param{
			OID:   pgtype.OIDNumeric,
			Value: pgtype.AppendNumeric(nil, pgtype.Numeric{Digits: make([]int16, n)}),
		}, "incorrect binary data format"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := conn.ExecParams(t.Context(), tc.sql, []postgres.Param{tc.param})
			var refused *postgres.Error
			if !errors.As(err, &refused) {
				t.Fatalf("ExecParams: %v, want the server's refusal", err)
			}
			if !strings.Contains(refused.Message, tc.want) {
				t.Errorf("refused with %q, want %q", refused.Message, tc.want)
			}
			if _, err := conn.ExecParams(t.Context(), "SELECT 1", nil); err != nil {
				t.Errorf("the connection does not serve the next query: %v", err)
			}
		})
	}
}
