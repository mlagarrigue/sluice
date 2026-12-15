package quic

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// callersServer is what an integrator writes: its own server value, which
// keeps the listener configuration it was started with, by value, in a
// field of its own. fmt calls no method on what an unexported field holds
// and prints it by reflection.
type callersServer struct {
	name string
	lcfg ListenerConfig
	adv  AdvancedListenerConfig
	key  SecretKey
	deep struct {
		inner [2]struct{ cfg ListenerConfig }
	}
}

// Two keys of a configuration, given to the caller's own struct by value,
// are shown by no verb of fmt (%w and %p included, which never reach a
// method), by encoding/json or by either slog handler, in any of the forms a
// printer gives a byte string.
func TestKeysKeptByValueInTheCallersStructShowNowhere(t *testing.T) {
	var reset, retry [32]byte
	for i := range reset {
		reset[i] = byte(200 + i%50) //nolint:gosec // G115: under 250
		retry[i] = byte(100 + i%50) //nolint:gosec // G115: under 150
	}
	cfg := ListenerConfig{MaxConns: 77, Advanced: AdvancedListenerConfig{StatelessResetKey: NewSecretKey(reset), RetryTokenKey: NewSecretKey(retry)}}
	srv := callersServer{name: "edge", lcfg: cfg, adv: cfg.Advanced, key: cfg.Advanced.RetryTokenKey}
	srv.deep.inner[1].cfg = cfg
	secrets := map[string][]byte{"StatelessResetKey": reset[:], "RetryTokenKey": retry[:]}

	var text, js bytes.Buffer
	for _, v := range []any{srv, &srv, cfg, &cfg, cfg.Advanced, cfg.Advanced.RetryTokenKey} {
		text.Reset()
		js.Reset()
		slog.New(slog.NewTextHandler(&text, nil)).Info("up", "v", v)
		slog.New(slog.NewJSONHandler(&js, nil)).Info("up", "v", v)
		outs := map[string]string{"slog text": text.String(), "slog json": js.String()}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%w", "%p", "%T", "%10.3v"} {
			outs[verb] = fmt.Sprintf(verb, v) //nolint:govet // the verb is the subject
		}
		if b, err := json.Marshal(v); err == nil {
			outs["json.Marshal"] = string(b)
		} else {
			t.Fatal(err)
		}
		if b, err := json.MarshalIndent(v, "", " "); err == nil {
			outs["json.MarshalIndent"] = string(b)
		}
		outs["errors.Join of a %w"] = errors.Join(fmt.Errorf("x %w", errors.New("e")), fmt.Errorf("y %s", v)).Error()
		for verb, out := range outs {
			for sname, k := range secrets {
				for _, form := range secretForms(k) {
					if strings.Contains(out, form) {
						t.Errorf("%T under %s shows %s as %q", v, verb, sname, form)
					}
				}
			}
		}
	}
	if b, _ := json.Marshal(cfg.Advanced); !strings.Contains(string(b), `"RetryTokenKey":"\u003credacted\u003e"`) {
		t.Errorf("json.Marshal does not say a key is set: %s", b)
	}
}

// SecretKey keeps the meaning a [32]byte had: all zero is no key, the
// listener draws one; any other value is used as given.
func TestSecretKeyZeroValueAndZeroBytesAreNoKey(t *testing.T) {
	for name, k := range map[string]SecretKey{"zero value": {}, "all-zero bytes": NewSecretKey([32]byte{})} {
		if k.isSet() || k.String() != "<unset>" {
			t.Errorf("%s: set %v, prints %s", name, k.isSet(), k)
		}
		resolved, err := ListenerConfig{Advanced: AdvancedListenerConfig{StatelessResetKey: k}}.resolve()
		if err != nil || !resolved.Advanced.StatelessResetKey.isSet() {
			t.Errorf("%s: resolve drew no key (%v)", name, err)
		}
	}
	if k := NewSecretKey([32]byte{9}); !k.isSet() || k.value() != ([32]byte{9}) || k.String() != "<redacted>" {
		t.Errorf("a given key is not kept: %v %v %s", k.isSet(), k.value(), k)
	}
}
