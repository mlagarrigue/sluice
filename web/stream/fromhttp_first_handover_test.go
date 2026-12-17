package stream_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/net/httpstream"
	"github.com/mlagarrigue/sluice/web/stream"
)

// The first hand-over of an answer to the transport is the one that starts
// the stream. When the batch ended while it waited, the Flush or the Write
// that made it says so, as every later one does.
func TestTheFirstHandOverReportsItsFailure(t *testing.T) {
	cases := map[string]func(w http.ResponseWriter) error{
		"Flush": func(w http.ResponseWriter) error {
			_, _ = io.WriteString(w, "tick")
			return http.NewResponseController(w).Flush()
		},
		"Write": func(w http.ResponseWriter) error {
			_, err := io.WriteString(w, strings.Repeat("x", 128<<10))
			return err
		},
	}
	for name, act := range cases {
		t.Run(name, func(t *testing.T) {
			res := make(chan error, 1)
			h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { res <- act(w) })
			ctx, cancel := context.WithCancel(context.Background())
			out := stream.FromHTTP(h)(ctx, sluice.Batch[httpstream.Request]{Items: []httpstream.Request{get("/e")}})
			if out.Len() != 1 {
				t.Fatal("no response")
			}
			cancel() // the transport is gone: nothing will pull the first chunk
			select {
			case err := <-res:
				if err == nil {
					t.Fatalf("%s returned nil although its first hand-over failed", name)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s never returned", name)
			}
		})
	}
}
