package redis

import (
	"errors"
	"testing"

	"github.com/mlagarrigue/sluice"
)

// The entries are a stream that can be read again, and its error is that of
// the last reading: a group created since the server refused the first one is
// read, and Err no longer reports the refusal.
func TestGroupReadAgainForgetsTheLastError(t *testing.T) {
	reads := 0
	c, err := Connect(t.Context(), fakeServer(t, func(args []string) string {
		if args[0] != "XREADGROUP" {
			return "+OK\r\n"
		}
		reads++
		if reads == 1 {
			return "-NOGROUP No such key 's' or consumer group 'g'\r\n"
		}
		return "*1\r\n*2\r\n$1\r\ns\r\n*1\r\n*2\r\n$3\r\n1-0\r\n*2\r\n$1\r\nk\r\n$1\r\nv\r\n"
	}), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	g, err := c.ReadGroup(GroupConfig{Stream: "s", Group: "g", Consumer: "c"})
	if err != nil {
		t.Fatal(err)
	}
	src := g.Entries(t.Context())
	entries := 0
	one := func(b sluice.Batch[Entry]) bool { entries += b.Len(); return false }
	var refused *Error
	if err := src.Consume(one); !errors.As(err, &refused) {
		t.Fatalf("first reading: %v, want the server's NOGROUP", err)
	}
	if err := src.Consume(one); err != nil || entries != 1 {
		t.Errorf("second reading: %d entries and %v, want 1 entry and no error", entries, err)
	}
}
