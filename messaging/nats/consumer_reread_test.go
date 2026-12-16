package nats

import (
	"errors"
	"testing"

	"github.com/mlagarrigue/sluice"
)

// The messages are a stream that can be read again, and its error is that of
// the last reading: a consumer created again since the server reported it
// deleted is read, and Err no longer reports the status.
func TestConsumerReadAgainForgetsTheLastError(t *testing.T) {
	dial, _ := scriptedJetStream(t, func(n int, _ pullRequest) []reply {
		if n == 1 {
			return []reply{statusDeleted}
		}
		return []reply{{data: []byte("x")}}
	})
	src := consumerBatching(t, dial, Config{}, 1).Messages(t.Context())
	messages := 0
	one := func(b sluice.Batch[Msg]) bool { messages += b.Len(); return false }
	var gone *StatusError
	if err := src.Consume(one); !errors.As(err, &gone) {
		t.Fatalf("first reading: %v, want the 409", err)
	}
	if err := src.Consume(one); err != nil || messages != 1 {
		t.Errorf("second reading: %d messages and %v, want 1 message and no error", messages, err)
	}
}
