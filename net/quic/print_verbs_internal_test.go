package quic

import (
	"bytes"
	"context"
	"crypto/tls"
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

// A Conn under %w is printed field by field, and its documentation says what
// that shows: reset tokens and application data, never a packet key, each
// behind a pointer. This server's 1-RTT keys, or its listener's two keys,
// moved into the Conn by value would show here.
func TestAConnUnderWShowsNoPacketKey(t *testing.T) {
	l, client, server, secrets := established(t, ListenerConfig{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cs, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const data = "application-data-in-the-clear"
	if _, err := cs.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if _, err := server.AcceptStream(ctx); err != nil {
		t.Fatal(err)
	}
	keep := func(name string, k keys) {
		if len(k.secret) == 0 || len(k.iv) == 0 {
			t.Fatalf("precondition: %s is empty", name)
		}
		secrets[name+" secret"] = append([]byte(nil), k.secret...)
		secrets[name+" iv"] = append([]byte(nil), k.iv...)
	}
	if err := server.installEarly(tls.TLS_AES_128_GCM_SHA256, bytes.Repeat([]byte{201}, 32)); err != nil {
		t.Fatal(err)
	}
	server.mu.Lock()
	app := &server.spaces[spaceApplication]
	if app.sealer == nil || app.opener == nil || app.opener.phase == nil {
		server.mu.Unlock()
		t.Fatal("precondition: the application keys are not installed")
	}
	keep("write key", app.sealer.k)
	keep("read key", app.opener.k)
	keep("next read key", app.opener.phase.next)
	keep("0-RTT read key", server.earlyOpener.k)
	server.mu.Unlock()
	token := secrets["server local token"]
	delete(secrets, "client resetKey") // the client's: a server never holds it
	for name := range secrets {
		if strings.Contains(name, "token") {
			delete(secrets, name)
		}
	}
	// fmt takes no lock: print once the read loop is over. The timer loop
	// writes under mu alone, held while printing.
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
	server.mu.Lock()
	out := printedBy("%w", server)
	server.mu.Unlock()
	for name, k := range secrets {
		for _, form := range secretForms(k) {
			if strings.Contains(out, form) {
				t.Errorf("a *Conn under %%w shows the %s as %q", name, form)
			}
		}
	}
	for name, shown := range map[string][]byte{"a reset token": token, "application data": []byte(data)} {
		var numbers []string
		for _, b := range shown {
			numbers = append(numbers, strconv.Itoa(int(b)))
		}
		if !strings.Contains(out, strings.Join(numbers, " ")) {
			t.Errorf("a *Conn under %%w no longer shows %s: update the documentation of Conn and print.go", name)
		}
	}
}
