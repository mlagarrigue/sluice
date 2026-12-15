package quic

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// printedBy prints v with a verb vet and staticcheck refuse to see on it:
// the verb is what these tests are about.
func printedBy(verb string, v any) string { return fmt.Sprintf(verb, v) }

// fmt hands %w and %p to no method: it prints the operand itself, by
// reflection, from depth zero. The live Listener and the live Stream still
// show none of the secrets of the connections and of the listener, because
// what holds them is behind a pointer, an address below the first level. A
// key or a token copied by value into the Listener's configuration or into
// the Stream would show here. The tables a Listener keeps of its connections
// are emptied by Close, which it takes before it is printed (the loops of an
// open one write atomics fmt would read): a raw token filed in one of them is
// not covered. The bytes a Stream has received and not yet read are its own
// and do show, under %w.
func TestAListenerAndAStreamUnderWAndPShowNoSecret(t *testing.T) {
	l, client, server, secrets := established(t, ListenerConfig{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cs, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const pending = "pending-bytes-of-the-peer"
	if _, err := cs.Write([]byte(pending)); err != nil {
		t.Fatal(err)
	}
	ss, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		ss.mu.Lock()
		n := len(ss.buf)
		ss.mu.Unlock()
		if n > 0 {
			break
		}
	}
	// The tokens the server holds for the client's identifiers are among the
	// secrets a Stream and a Listener must not show. They come in the client's
	// NEW_CONNECTION_ID frames, after the handshake.
	for deadline := time.Now().Add(5 * time.Second); peerTokens(server) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("precondition: the client issued no identifier with a token")
		}
	}
	server.mu.Lock()
	for i, p := range server.peerCIDs {
		if p.token != ([16]byte{}) {
			secrets["server peer token "+strconv.Itoa(i)] = append([]byte(nil), p.token[:]...)
		}
	}
	server.mu.Unlock()
	// The reflection takes the locks of what it reads.
	outs := map[string]string{}
	server.mu.Lock()
	ss.mu.Lock()
	for _, verb := range []string{"%w", "%p"} {
		outs["*Stream "+verb] = printedBy(verb, ss)
	}
	ss.mu.Unlock()
	server.mu.Unlock()
	// The listener's loops write atomics, and a connection's read loop takes
	// l.mu, whose state fmt would read: print it once the connection has
	// left its table and its read loop has returned, as the close tests wait.
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-server.fedDone:
	case <-time.After(10 * time.Second):
		t.Fatal("the fed read loop never returned")
	}
	for deadline := time.Now().Add(10 * time.Second); routed(l) != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the listener never forgot the connection")
		}
	}
	for _, verb := range []string{"%w", "%p"} {
		outs["*Listener "+verb] = printedBy(verb, l)
	}
	for name, out := range outs {
		for sname, k := range secrets {
			for _, form := range secretForms(k) {
				if strings.Contains(out, form) {
					t.Errorf("%s shows %s as %q", name, sname, form)
				}
			}
		}
	}
	var bytesAsNumbers []string
	for _, b := range []byte(pending) {
		bytesAsNumbers = append(bytesAsNumbers, strconv.Itoa(int(b)))
	}
	if out := outs["*Stream %w"]; !strings.Contains(out, strings.Join(bytesAsNumbers, " ")) {
		t.Errorf("a *Stream under %%w no longer shows the bytes waiting for Read: update the documentation of print.go: %.300s", out)
	}
	if out := outs["*Stream %p"]; strings.Contains(out, strings.Join(bytesAsNumbers, " ")) {
		t.Errorf("a *Stream under %%p shows its bytes, the documentation says an address: %.300s", out)
	}
}
