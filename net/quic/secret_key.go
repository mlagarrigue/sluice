package quic

import (
	"fmt"
	"io"
	"log/slog"
)

// A SecretKey is a 32-byte secret a [ListenerConfig] holds: the key of
// [AdvancedListenerConfig].StatelessResetKey or of its RetryTokenKey. Whoever
// reads one can end connections or mint Retry tokens, so it is built to be
// printed by mistake without harm: its only field is a function that
// returns the bytes, which reflection cannot open. A value kept by an
// unexported field of the caller's struct, printed by fmt (any verb,
// %w and %p included), marshalled by encoding/json or logged through either
// slog handler, shows whether the key is set and never the key. The
// zero value is not set: the listener then draws a random key.
//
// Build one with [NewSecretKey]. A SecretKey is not comparable with ==.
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

// LogValue is String for slog.
func (k SecretKey) LogValue() slog.Value { return slog.StringValue(k.String()) }
