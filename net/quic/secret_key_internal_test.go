package quic

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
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
		reset[i] = byte(200 + i%50)
		retry[i] = byte(100 + i%50)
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
			outs[verb] = fmt.Sprintf(verb, v)
		}
		if b, err := json.Marshal(v); err == nil {
			outs["json.Marshal"] = string(b)
		} else {
			t.Fatal(err)
		}
		if b, err := json.MarshalIndent(v, "", " "); err == nil {
			outs["json.MarshalIndent"] = string(b)
		}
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

// GoString is for the code that calls it directly: fmt goes through Format.
func TestGoStringHidesTheKeys(t *testing.T) {
	var raw [32]byte
	for i := range raw {
		raw[i] = byte(200 + i%50)
	}
	k := NewSecretKey(raw)
	adv := AdvancedListenerConfig{StatelessResetKey: k, RetryTokenKey: k}
	out := k.GoString() + adv.GoString() + ListenerConfig{Advanced: adv}.GoString()
	for _, form := range secretForms(raw[:]) {
		if strings.Contains(out, form) {
			t.Errorf("GoString shows the key as %q", form)
		}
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

// A configuration read back from JSON must not lose a key without a word:
// what MarshalText wrote for an unset key reads back as the zero value, and
// anything else is refused — the placeholder of a set key, an object, an
// array — with an error that names NewSecretKey and never repeats the text
// it was given.
func TestSecretKeyReadsBackOnlyWhatAnUnsetKeyWrites(t *testing.T) {
	type holder struct{ Key SecretKey }
	for _, in := range []string{`{"Key":"<unset>"}`, `{"Key":""}`, `{"Key":null}`, `{}`} {
		var h holder
		if err := json.Unmarshal([]byte(in), &h); err != nil || h.Key.isSet() {
			t.Errorf("%s: err %v, set %v; want no error and no key", in, err, h.Key.isSet())
		}
	}
	round, err := json.Marshal(holder{})
	if err != nil {
		t.Fatal(err)
	}
	var back holder
	if err := json.Unmarshal(round, &back); err != nil {
		t.Errorf("a configuration without a key does not round-trip: %s: %v", round, err)
	}
	for _, in := range []string{`{"Key":"<redacted>"}`, `{"Key":"sekret-text"}`, `{"Key":{}}`, `{"Key":{"x":1}}`, `{"Key":[1,2,3]}`, `{"Key":7}`} {
		var h holder
		err := json.Unmarshal([]byte(in), &h)
		if err == nil || h.Key.isSet() {
			t.Errorf("%s: accepted (err %v), want a refusal", in, err)
			continue
		}
		if strings.Contains(err.Error(), "sekret-text") {
			t.Errorf("%s: the error repeats the text it was given: %v", in, err)
		}
	}
	var k SecretKey
	if err := k.UnmarshalText([]byte("sekret-text")); err == nil || !strings.Contains(err.Error(), "NewSecretKey") || strings.Contains(err.Error(), "sekret-text") {
		t.Errorf("UnmarshalText of a key: %v; want an error naming NewSecretKey and not the text", err)
	}
}

// What the compiler does not report, as the migration guide says it: gob
// cannot encode a SecretKey, and reflect.DeepEqual tells two configurations
// that hold the same key apart, since the function it holds is what it sees.
func TestSecretKeyIsNeitherGobEncodedNorDeeplyEqual(t *testing.T) {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(struct{ Key SecretKey }{NewSecretKey([32]byte{1})}); err == nil {
		t.Errorf("gob encoded a SecretKey: %q", buf.Bytes())
	}
	if reflect.DeepEqual(NewSecretKey([32]byte{1}), NewSecretKey([32]byte{1})) {
		t.Error("DeepEqual says two set keys are equal: update the migration guide")
	}
	var unset SecretKey
	if !reflect.DeepEqual(SecretKey{}, unset) {
		t.Error("DeepEqual says two unset keys differ")
	}
}

// Read over a key that is set, "<unset>" and the empty text clear it, as
// they give the zero value; null and an absent field leave it alone. The
// documentation of UnmarshalText says so. A key in an unexported field that
// was never set prints as nil, not as an address.
func TestSecretKeyReadOverASetKey(t *testing.T) {
	type holder struct{ Key SecretKey }
	for in, wantSet := range map[string]bool{`{"Key":"<unset>"}`: false, `{"Key":""}`: false, `{"Key":null}`: true, `{}`: true} {
		h := holder{NewSecretKey([32]byte{5})}
		if err := json.Unmarshal([]byte(in), &h); err != nil || h.Key.isSet() != wantSet {
			t.Errorf("%s over a set key: err %v, set %v, want set %v", in, err, h.Key.isSet(), wantSet)
		}
	}
	if s := fmt.Sprintf("%v", struct{ k SecretKey }{}); !strings.Contains(s, "<nil>") {
		t.Errorf("an unset key in an unexported field prints %q, documented as nil", s)
	}
}
