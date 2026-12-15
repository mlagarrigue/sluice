package quic

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"
)

// secretForms is every way a printer shows a secret: the decimal list of %v
// and of JSON, the Go syntax of %#v, hex and base64.
func secretForms(k []byte) []string {
	var dec, comma, goSyntax []string
	for _, b := range k {
		dec = append(dec, strconv.Itoa(int(b)))
		comma = append(comma, strconv.Itoa(int(b)))
		goSyntax = append(goSyntax, fmt.Sprintf("%#x", b))
	}
	return []string{
		strings.Join(dec, " "), strings.Join(comma, ","), strings.Join(goSyntax, ", "),
		hex.EncodeToString(k), base64.StdEncoding.EncodeToString(k),
		base64.RawURLEncoding.EncodeToString(k),
	}
}

// printedEveryWay prints v with each verb and each slog handler a program
// logs through, and fails on any output that holds a form of a secret.
func printedEveryWay(t *testing.T, name string, v any, secrets map[string][]byte) {
	t.Helper()
	var text, js bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("up", "v", v)
	slog.New(slog.NewJSONHandler(&js, nil)).Info("up", "v", v)
	outs := map[string]string{"slog text": text.String(), "slog json": js.String()}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%t"} {
		outs[verb] = fmt.Sprintf(verb, v) //nolint:govet // the verb is the subject
	}
	for verb, out := range outs {
		for sname, k := range secrets {
			for _, form := range secretForms(k) {
				if strings.Contains(out, form) {
					t.Errorf("%s printed by %s shows %s as %q", name, verb, sname, form)
				}
			}
		}
	}
}

// secretBytes is the key as a slice, for a test to look for its forms.
func secretBytes(k SecretKey) []byte {
	v := k.value()
	return v[:]
}

// established is a client Conn and the server Conn its Listener accepted,
// with the peer's NEW_CONNECTION_ID frames arrived on both: the secrets a
// log line must never carry, by name.
func established(t *testing.T, lcfg ListenerConfig) (l *Listener, client, server *Conn, secrets map[string][]byte) {
	t.Helper()
	cli, srv := newLoopbackPair(t)
	l, err := NewListener(srv, ServerTLSForTest(t), DefaultConfig(), lcfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	accepted := make(chan *Conn, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			accepted <- c
			<-c.Done()
		}
	}()
	client, err = Dial(context.Background(), cli, srv.LocalAddr(), ClientTLSForTest(), DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server = <-accepted

	reg, ok := client.registrar.(*ownerRegistrar)
	if !ok {
		t.Fatalf("precondition: a client Conn registrar is %T, not *ownerRegistrar", client.registrar)
	}
	secrets = map[string][]byte{
		"StatelessResetKey":  secretBytes(l.lcfg.Advanced.StatelessResetKey),
		"RetryTokenKey":      secretBytes(l.lcfg.Advanced.RetryTokenKey),
		"client resetKey":    reg.resetKey[:],
		"server local token": server.params.statelessResetToken,
	}
	deadline := time.Now().Add(5 * time.Second)
	for peerTokens(client) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	client.mu.Lock()
	for i, p := range client.peerCIDs {
		if p.token != ([16]byte{}) {
			secrets["client peer token "+strconv.Itoa(i)] = append([]byte(nil), p.token[:]...)
		}
	}
	client.mu.Unlock()
	for name, k := range secrets {
		if len(k) == 0 || bytes.Equal(k, make([]byte, len(k))) {
			t.Fatalf("precondition: %s is empty", name)
		}
	}
	if len(secrets) < 5 {
		t.Fatal("precondition: the client holds no peer reset token")
	}
	return l, client, server, secrets
}

func peerTokens(c *Conn) (n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.peerCIDs {
		if p.token != ([16]byte{}) {
			n++
		}
	}
	return n
}

// A *Listener, a *Conn and a *Stream hold secrets that a log line must never
// show: the listener's StatelessResetKey and RetryTokenKey (given, or drawn
// at random when left zero), the client's per-connection reset key, and the
// reset tokens each end holds. fmt reads their unexported fields by
// reflection, under every verb and inside any struct that points at them, so
// only a method on the type itself hides them.
func TestAListenerPrintedHidesItsKeys(t *testing.T) {
	var reset, retry [32]byte
	for i := range reset {
		reset[i] = byte(7 * (i + 3))  //nolint:gosec // a probe
		retry[i] = byte(11*(i+5) + 1) //nolint:gosec // a probe
	}
	for _, tc := range []struct {
		name string
		cfg  ListenerConfig
	}{
		{"keys given", ListenerConfig{Advanced: AdvancedListenerConfig{StatelessResetKey: NewSecretKey(reset), RetryTokenKey: NewSecretKey(retry)}}},
		{"keys drawn", ListenerConfig{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, c, sc, secrets := established(t, tc.cfg)
			printedEveryWay(t, "Listener", l, secrets)
			printedEveryWay(t, "Conn", c, secrets)
			printedEveryWay(t, "server Conn", sc, secrets)
			printedEveryWay(t, "Stream", &Stream{id: 4, conn: c}, secrets)
			printedEveryWay(t, "server Stream", &Stream{id: 4, conn: sc}, secrets)
			// A struct of the caller's that keeps a *Listener: fmt dumps what
			// the pointer points to under %s, methods ignored, by reflection
			// that takes no lock: it is given a Listener no goroutine writes
			// to, which holds the resolved configuration of the live one.
			quiet := &Listener{lcfg: l.lcfg}
			printedEveryWay(t, "a struct holding the Listener", &struct{ l *Listener }{quiet}, map[string][]byte{
				"StatelessResetKey": secrets["StatelessResetKey"], "RetryTokenKey": secrets["RetryTokenKey"],
			})
		})
	}
}

// LocalParameters hands the announced parameters to the caller by value; the
// stateless reset token the listener minted for the connection is not among
// what a caller may log.
func TestLocalParametersOmitTheResetToken(t *testing.T) {
	_, _, sc, secrets := established(t, ListenerConfig{})
	p := sc.LocalParameters()
	printedEveryWay(t, "LocalParameters", p, map[string][]byte{"server local token": secrets["server local token"]})
	printedEveryWay(t, "&LocalParameters", &p, map[string][]byte{"server local token": secrets["server local token"]})
}

// A nil pointer, and a value built without its constructor, print without a
// panic: slog reports a LogValue that panics as "LogValue panicked" in place
// of the value.
func TestAPrintedNilOrZeroValueDoesNotPanic(t *testing.T) {
	var l *Listener
	var c *Conn
	var s *Stream
	for name, v := range map[string]any{
		"nil *Listener": l, "nil *Conn": c, "nil *Stream": s,
		"zero Listener": &Listener{}, "zero Conn": &Conn{}, "zero Stream": &Stream{},
	} {
		var text, js bytes.Buffer
		slog.New(slog.NewTextHandler(&text, nil)).Info("up", "v", v)
		slog.New(slog.NewJSONHandler(&js, nil)).Info("up", "v", v)
		for way, out := range map[string]string{"text": text.String(), "json": js.String(), "%v": fmt.Sprintf("%v", v), "%d": fmt.Sprintf("%d", v)} {
			if strings.Contains(out, "panic") || strings.Contains(out, "PANIC") {
				t.Errorf("%s by %s: %s", name, way, out)
			}
		}
	}
}

// The preferred address a listener announces carries a stateless reset token
// of its own, for the identifier that address is reached by. LocalParameters
// gives the caller a value that must not lead to it: a pointer inside the
// value is dumped by fmt under %s, %q and %t whatever the type's methods.
func TestLocalParametersOmitThePreferredAddressToken(t *testing.T) {
	token := []byte{0x91, 0xe0, 0xc4, 0xab, 0xe3, 0x2b, 0x17, 0x54, 0x5b, 0xd3, 0x5f, 0x59, 0xeb, 0x46, 0x0a, 0x72}
	c := &Conn{}
	c.params.preferredAddress = &preferredAddress{cid: []byte{1, 2, 3, 4}, statelessResetToken: [16]byte(token)}
	p := c.LocalParameters()
	secrets := map[string][]byte{"preferred address token": token}
	printedEveryWay(t, "LocalParameters", p, secrets)
	printedEveryWay(t, "&LocalParameters", &p, secrets)
}
