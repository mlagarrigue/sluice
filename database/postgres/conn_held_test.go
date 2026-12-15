package postgres

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// A Conn hides its cancel secret from its own String, but fmt does not call
// String on a *Conn it finds inside another struct: under %s or %q its bad-verb
// path dumps the Conn field by field. Each exported type that keeps a *Conn
// must therefore hold the secret one pointer away, where a dump shows an
// address, whatever verb or handler prints it.
func TestAConnKeptInAnotherStructHidesItsCancelSecret(t *testing.T) {
	const secret = "TOPSECRETCANCEL"
	c := &Conn{cancelKey: &CancelKey{PID: 4242, Secret: secret}}
	p := NewPool(1, func(context.Context) (*Conn, error) { return nil, nil })
	p.idle = []*Conn{c}
	for name, v := range map[string]any{
		"*Conn": c, "*Tx": &Tx{conn: c}, "*Listener": &Listener{c: c},
		"*Replication": &Replication{c: c}, "*Copier": &Copier{conn: c}, "*Pool": p, "*pgLease": &pgLease{conn: c},
	} {
		var text, js bytes.Buffer
		slog.New(slog.NewTextHandler(&text, nil)).Info("up", "v", v)
		slog.New(slog.NewJSONHandler(&js, nil)).Info("up", "v", v)
		outs := map[string]string{"slog text": text.String(), "slog json": js.String()}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			outs[verb] = fmt.Sprintf(verb, v) //nolint:govet // the verb is the subject
		}
		for way, out := range outs {
			if strings.Contains(out, secret) {
				t.Errorf("%s printed by %s shows the cancel secret", name, way)
			}
		}
	}
}
