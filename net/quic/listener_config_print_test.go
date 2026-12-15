package quic_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/mlagarrigue/sluice/net/quic"
)

// ListenerConfig's two keys, under Advanced, end connections and mint tokens: printed, under
// any verb or either slog handler, they are hidden, as the connection
// configs of postgres, redis and nats hide their passwords. The rest of the
// configuration still prints, the advanced settings printed alone hide them
// too, and a zero key — a random one per listener —
// shows as zero.
func TestListenerConfigHidesItsKeys(t *testing.T) {
	var k [32]byte
	for i := range k {
		k[i] = byte(200 + i%50) //nolint:gosec // G115: under 250
	}
	cfg := quic.ListenerConfig{MaxConns: 77, Advanced: quic.AdvancedListenerConfig{RetryTokenKey: quic.NewSecretKey(k), StatelessResetKey: quic.NewSecretKey(k), MaxEarlyDataTickets: 77}}
	var js, text, ajs bytes.Buffer
	slog.New(slog.NewJSONHandler(&js, nil)).Info("start", "listener", cfg)
	slog.New(slog.NewTextHandler(&text, nil)).Info("start", "listener", cfg)
	slog.New(slog.NewJSONHandler(&ajs, nil)).Info("start", "advanced", cfg.Advanced)
	for name, out := range map[string]string{
		"%v": fmt.Sprintf("[%v]", cfg), "%+v": fmt.Sprintf("%+v", cfg), "%#v": fmt.Sprintf("%#v", cfg),
		"slog JSON": js.String(), "slog text": text.String(),
		"%d": under("[%d]", cfg), "%t": under("[%t]", cfg),
		"Advanced %d": under("[%d]", cfg.Advanced), "Advanced %t": under("[%t]", cfg.Advanced),
		"Advanced %v": fmt.Sprintf("[%v]", cfg.Advanced), "Advanced %#v": fmt.Sprintf("%#v", cfg.Advanced),
		"Advanced slog JSON": ajs.String(),
	} {
		if strings.Contains(out, "200 201 202") || strings.Contains(out, "200,201,202") {
			t.Errorf("%s printed a key: %.200s", name, out)
		}
		if !strings.Contains(out, "77") {
			t.Errorf("%s lost the rest of the configuration: %.200s", name, out)
		}
	}
	if s := fmt.Sprintf("[%v]", quic.ListenerConfig{}); !strings.Contains(s, "RetryTokenKey:<unset>") || strings.Contains(s, "redacted") {
		t.Errorf("an unset key is not shown as unset: %.200s", s)
	}
	if s := fmt.Sprintf("[%v]", cfg); !strings.Contains(s, "RetryTokenKey:<redacted>") || !strings.Contains(s, "StatelessResetKey:<redacted>") || strings.Contains(s, "0x") {
		t.Errorf("a set key is not shown as redacted, or a function address shows: %.200s", s)
	}
	if s := fmt.Sprintf("[%v]", quic.ListenerConfig{Advanced: quic.AdvancedListenerConfig{RetryTokenKey: quic.NewSecretKey([32]byte{})}}); !strings.Contains(s, "RetryTokenKey:<unset>") {
		t.Errorf("an all-zero key given to NewSecretKey is not the same as none: %.200s", s)
	}
}

// taggedSocket is a socket wrapper of the caller's with a field of its own,
// which a printer that follows the PreferredSocket interface would show.
type taggedSocket struct {
	net.PacketConn
	Token string
}

// The configuration prints by its own methods under every verb and both slog
// handlers: its PreferredSocket, an interface the caller fills with a socket
// of its own, is shown as an address, never followed into the fields of what
// it holds, and the text keeps naming the fields.
func TestListenerConfigPrintsItsPreferredSocketAsAnAddress(t *testing.T) {
	u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	cfg := quic.ListenerConfig{MaxConns: 77, Advanced: quic.AdvancedListenerConfig{PreferredSocket: &taggedSocket{u, "tok-secret"}}}
	var js, text bytes.Buffer
	slog.New(slog.NewJSONHandler(&js, nil)).Info("start", "listener", cfg)
	slog.New(slog.NewTextHandler(&text, nil)).Info("start", "listener", cfg)
	for name, out := range map[string]string{
		"slog JSON": js.String(), "slog text": text.String(),
		"%s": under("%s", cfg), "%v": under("%v", cfg), "%+v": fmt.Sprintf("%+v", cfg), "%q": under("%q", cfg),
	} {
		if strings.Contains(out, "tok-secret") || strings.Contains(out, "ERROR") {
			t.Errorf("%s follows the socket into its fields or fails: %.300s", name, out)
		}
		if !strings.Contains(out, "MaxConns") {
			t.Errorf("%s names no field: %.300s", name, out)
		}
	}
}

// The limit ListenerConfig.String documents: kept by value in an unexported
// field, or marshalled, the configuration is printed field by field and the
// socket is followed.
func TestListenerConfigInAnUnexportedFieldFollowsItsPreferredSocket(t *testing.T) {
	u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	cfg := quic.ListenerConfig{Advanced: quic.AdvancedListenerConfig{PreferredSocket: &taggedSocket{u, "tok-secret"}}}
	held := struct{ cfg quic.ListenerConfig }{cfg}
	if out := under("%s", held); !strings.Contains(out, "tok-secret") {
		t.Errorf("%%s of a configuration in an unexported field no longer follows the socket: update the documentation: %.200s", out)
	}
	if out := under("%v", held); strings.Contains(out, "tok-secret") {
		t.Errorf("%%v follows the socket: %.200s", out)
	}
	if b, err := json.Marshal(cfg); err != nil || !strings.Contains(string(b), "tok-secret") {
		t.Errorf("json.Marshal no longer writes the socket's exported fields (err %v): update the documentation", err)
	}
}

// under prints v with a verb that vet and staticcheck refuse on a struct:
// the verb is what a test of printing is about.
func under(verb string, v any) string { return fmt.Sprintf(verb, v) }
