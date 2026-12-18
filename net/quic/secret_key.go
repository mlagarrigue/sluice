package quic

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
)

// A SecretKey is a 32-byte secret a [ListenerConfig] holds: the key of
// [AdvancedListenerConfig].StatelessResetKey or of its RetryTokenKey. Whoever
// reads one can end connections or mint Retry tokens, so it is built to be
// printed by mistake without harm: its only field is a function that
// returns the bytes, which reflection cannot open. Printed, marshalled or
// logged, it never shows the key; what it shows depends on where it is kept:
//
//   - in an exported field, or alone, it says whether the key is set:
//     "<redacted>" or "<unset>" (fmt under every verb that reaches a method,
//     encoding/json, both slog handlers);
//   - in an unexported field of the caller's struct, fmt calls no method and
//     prints what reflection sees: the address of a function when the key is
//     set, nil when it never was (and %w and %p print the same wherever the
//     key is kept);
//   - encoding/json writes nothing at all for an unexported field.
//
// The zero value is not set: the listener then draws a random key. Read back
// from text, only "<unset>" and the empty text are accepted (as the zero
// value); a key is never read from text, see [SecretKey.UnmarshalText].
//
// Build one with [NewSecretKey]. A SecretKey is not comparable with ==, nor
// by [reflect.DeepEqual] once built by NewSecretKey, all-zero bytes
// included: two configurations holding the same key differ for it, since
// only the function is compared.
type SecretKey struct {
	// get is a closure, not a pointer: fmt prints a pointer to an array
	// with its contents (&[1 2 3 ...]) under %s, %q and %t, and a function
	// only as an address. It returns the key it holds, not a copy: the
	// callers inside the package read it, and an HMAC keyed by it costs no
	// allocation more than one keyed by a field.
	get func() []byte
}

// NewSecretKey wraps key. An all-zero key is the same as no key at all:
// the listener draws a random one.
func NewSecretKey(key [32]byte) SecretKey {
	return SecretKey{get: func() []byte { return key[:] }}
}

// value is a copy of the key, zero for the zero SecretKey.
func (k SecretKey) value() (key [32]byte) {
	copy(key[:], k.bytes())
	return key
}

// bytes is the key itself, nil for the zero SecretKey: read it, never write.
func (k SecretKey) bytes() []byte {
	if k.get == nil {
		return nil
	}
	return k.get()
}

// isSet says whether the key is anything but zero.
func (k SecretKey) isSet() bool { return k.value() != [32]byte{} }

// String says whether the key is set: "<redacted>" when it is, "<unset>"
// when the listener will draw one.
func (k SecretKey) String() string {
	if k.isSet() {
		return "<redacted>"
	}
	return "<unset>"
}

// GoString prints as String does, for the code that calls it directly: fmt
// itself goes through Format.
func (k SecretKey) GoString() string { return k.String() }

// Format prints as String does under every verb that reaches it: fmt calls
// String for v, s, x, X and q only, and %d or %t would print the struct.
// %p and %w never reach a method; see the type's documentation.
func (k SecretKey) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, k.String()) }

// MarshalText is String for encoding/json and the text of other encoders.
func (k SecretKey) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// UnmarshalText reads back what MarshalText writes for a key that is not
// set: "<unset>" and the empty text give the zero value. Anything else is
// refused, "<redacted>" included: the text of a set key holds no key, and
// accepting it would drop the key without a word. Set one with NewSecretKey.
// The error does not repeat the text it was given. What encoding/json reads
// that is no text (an object, an array, a number, a boolean) it refuses
// before this method, with an error of its own. Read over a key that is set,
// "<unset>" and the empty text clear it, as they are the zero value; null
// and an absent field leave it as it was.
func (k *SecretKey) UnmarshalText(text []byte) error {
	if s := string(text); s != "" && s != "<unset>" {
		return errors.New("quic: a SecretKey is not read from text: build it with NewSecretKey")
	}
	*k = SecretKey{}
	return nil
}

// LogValue is String for slog.
func (k SecretKey) LogValue() slog.Value { return slog.StringValue(k.String()) }
