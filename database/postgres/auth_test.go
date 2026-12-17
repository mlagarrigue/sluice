package postgres

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/internal/pgwire"
)

// What these tests are for, and what they deliberately leave to scram_test.go.
//
// The values a SCRAM exchange computes are pinned against RFC 7677 next door,
// because a scripted server built on this package's own primitives would agree
// with a wrong derivation. What is tested here is the other half: the framing
// and the ordering — which message carries which field, what the client sends
// and in what order, and which server behaviours it refuses to continue past.
// A script can check that honestly, because framing is not what the script and
// the implementation share.

// Backend startup-phase message builders.
func beAuth(code uint32, data string) []byte {
	body := binary.BigEndian.AppendUint32(nil, code)
	return frame(pgwire.BackendAuthentication, string(body)+data)
}

func beParameterStatus(name, val string) []byte {
	return frame(pgwire.BackendParameterStatus, name+"\x00"+val+"\x00")
}

// testSecret is the four-byte secret beBackendKeyData sends: 5678, big-endian.
const testSecret = "\x00\x00\x16\x2e"

func beBackendKeyData() []byte { return beBackendKeyDataSecret(testSecret) }

func beBackendKeyDataSecret(secret string) []byte {
	body := binary.BigEndian.AppendUint32(nil, 1234)
	return frame(pgwire.BackendBackendKeyData, string(body)+secret)
}

// beNegotiate is a NegotiateProtocolVersion offering 3.minor and declining the
// options named. The version goes as a whole word, as a real server sends it.
func beNegotiate(minor uint32, options ...string) []byte {
	body := binary.BigEndian.AppendUint32(nil, 3<<16|minor)
	body = binary.BigEndian.AppendUint32(body, uint32(len(options)))
	for _, o := range options {
		body = append(append(body, o...), 0)
	}
	return frame(pgwire.BackendNegotiateProtocolVersion, string(body))
}

// beReady is the tail every successful startup ends with.
func beReady() []byte {
	var b []byte
	b = append(b, beParameterStatus("server_version", "17.2")...)
	b = append(b, beParameterStatus("client_encoding", "UTF8")...)
	b = append(b, beBackendKeyData()...)
	b = append(b, beReadyForQuery()...)
	return b
}

// fixNonce pins the client nonce so a whole exchange is reproducible. The seam
// is a package variable rather than a field on scram, because a nonce is not a
// thing a caller should be able to choose.
func fixNonce(t *testing.T, seed byte) string {
	t.Helper()
	saved := randRead
	t.Cleanup(func() { randRead = saved })
	randRead = func(b []byte) (int, error) {
		for i := range b {
			b[i] = seed + byte(i)
		}
		return len(b), nil
	}
	raw := make([]byte, nonceBytes)
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// clientTraffic parses back everything the client wrote: the startup packet
// first, which is the one message with no type byte, then the rest.
func clientTraffic(t *testing.T, raw []byte) (startup, types []byte, bodies [][]byte) {
	t.Helper()
	rd := pgwire.NewReader(bytes.NewReader(raw))
	m, err := rd.NextStartup()
	if err != nil {
		t.Fatalf("reading back the startup packet: %v", err)
	}
	startup = slices.Clone(m.Body)
	for {
		m, err := rd.Next()
		if err != nil {
			return startup, types, bodies
		}
		types = append(types, m.Type)
		bodies = append(bodies, slices.Clone(m.Body))
	}
}

// A server configured for trust: the connection is up after one round trip,
// and what the server said about itself is readable.
func TestStartupTrust(t *testing.T) {
	var script []byte
	script = append(script, beAuth(authOK, "")...)
	script = append(script, beReady()...)

	srv := &fakeServer{responses: [][]byte{script}}
	conn, err := startup(srv, Config{User: "orders", Database: "shop"})
	if err != nil {
		t.Fatalf("Startup: %v", err)
	}
	if got := conn.Parameter("server_version"); got != "17.2" {
		t.Errorf("Parameter(server_version) = %q, want %q", got, "17.2")
	}
	if got := conn.Parameter("nothing_sent"); got != "" {
		t.Errorf("Parameter of an unsent name = %q, want empty", got)
	}

	startup, types, _ := clientTraffic(t, srv.sent.Bytes())
	if len(types) != 0 {
		t.Errorf("client sent %q after the startup packet, want nothing", types)
	}
	if v := ProtocolVersion(binary.BigEndian.Uint32(startup[:4])); v != Protocol32 {
		t.Errorf("protocol version = %v, want %v, the default", v, Protocol32)
	}
	want := "user\x00orders\x00database\x00shop\x00client_encoding\x00UTF8\x00\x00"
	if got := string(startup[4:]); got != want {
		t.Errorf("startup parameters = %q,\n                 want %q", got, want)
	}
}

// UTF8 is requested in the startup packet, but the server's ParameterStatus
// is what it actually uses. Another encoding, unasked for, would have every
// text decoder misread bytes without an error, so startup fails instead; a
// caller who set client_encoding themselves is taken at their word.
func TestStartupRefusesAnEncodingItDidNotAskFor(t *testing.T) {
	script := func(enc string) []byte {
		var b []byte
		b = append(b, beAuth(authOK, "")...)
		b = append(b, beParameterStatus("client_encoding", enc)...)
		return append(b, beReadyForQuery()...)
	}

	srv := &fakeServer{responses: [][]byte{script("LATIN1")}}
	if _, err := startup(srv, Config{User: "orders"}); err == nil || !strings.Contains(err.Error(), "LATIN1") {
		t.Errorf("Startup with a LATIN1 session = %v, want the encoding refused", err)
	}

	srv = &fakeServer{responses: [][]byte{script("LATIN1")}}
	if _, err := startup(srv, Config{User: "orders", Params: map[string]string{"client_encoding": "LATIN1"}}); err != nil {
		t.Errorf("Startup with client_encoding chosen by the caller = %v, want it accepted", err)
	}

	srv = &fakeServer{responses: [][]byte{script("utf8")}}
	if _, err := startup(srv, Config{User: "orders"}); err != nil {
		t.Errorf("Startup with a lower-case utf8 report = %v, want it accepted", err)
	}
}

// ReadyForQuery is the server's first word that the session is usable; one
// whose body is not a single status byte is refused rather than believed.
func TestStartupRefusesAMalformedReadyForQuery(t *testing.T) {
	for name, body := range map[string]string{
		"empty":      "",
		"two bytes":  "II",
		"four bytes": "IIII",
		"bad status": "X",
	} {
		var script []byte
		script = append(script, beAuth(authOK, "")...)
		script = append(script, frame(pgwire.BackendReadyForQuery, body)...)
		srv := &fakeServer{responses: [][]byte{script}}
		if _, err := startup(srv, Config{User: "orders", Database: "shop"}); !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: Startup = %v, want ErrProtocol", name, err)
		}
	}
}

// The whole SCRAM exchange, end to end. The proof and signature values are
// this package's own — pinned elsewhere against the RFC — so what is asserted
// here is the shape: three client messages of the right types, the mechanism
// named with its own length prefix, and the exchange refusing to end without
// the server having proved itself.
func TestStartupSCRAM(t *testing.T) {
	const password = "pencil"
	clientNonce := fixNonce(t, 0x40)

	salt, err := base64.StdEncoding.DecodeString(rfcSalt)
	if err != nil {
		t.Fatal(err)
	}
	serverNonce := clientNonce + "ServerHalf"
	serverFirst := "r=" + serverNonce + ",s=" + rfcSalt + ",i=4096"

	// What the client will have signed by the time it answers.
	authMessage := "n=,r=" + clientNonce + "," + serverFirst +
		",c=biws,r=" + serverNonce
	_, serverSig, err := scramProof(password, salt, 4096, authMessage, defaultMinSaltLen)
	if err != nil {
		t.Fatal(err)
	}

	var tail []byte
	tail = append(tail, beAuth(authSASLFinal, "v="+base64.StdEncoding.EncodeToString(serverSig))...)
	tail = append(tail, beAuth(authOK, "")...)
	tail = append(tail, beReady()...)

	srv := &fakeServer{responses: [][]byte{
		beAuth(authSASL, mechSCRAMSHA256+"\x00\x00"),
		beAuth(authSASLContinue, serverFirst),
		tail,
	}}

	conn, err := startup(srv, Config{User: "orders", Password: password})
	if err != nil {
		t.Fatalf("Startup: %v", err)
	}
	if conn.Err() != nil {
		t.Errorf("the connection is broken after a successful startup: %v", conn.Err())
	}

	_, types, bodies := clientTraffic(t, srv.sent.Bytes())
	wantTypes := []byte{pgwire.FrontendPassword, pgwire.FrontendPassword}
	if !slices.Equal(types, wantTypes) {
		t.Fatalf("client sent %q, want %q", types, wantTypes)
	}

	// SASLInitialResponse: mechanism as a C string, then the response with its
	// own int32 length. The length is separate from the message's because the
	// response is binary-safe and a C string cannot be followed by bytes whose
	// extent nothing declares.
	mech, rest, ok := cstring(bodies[0])
	if !ok {
		t.Fatal("the initial response has no mechanism name")
	}
	if mech != mechSCRAMSHA256 {
		t.Errorf("mechanism = %q, want %q", mech, mechSCRAMSHA256)
	}
	n := binary.BigEndian.Uint32(rest[:4])
	if int(n) != len(rest)-4 {
		t.Errorf("initial response declares %d bytes, %d follow", n, len(rest)-4)
	}
	if got, want := string(rest[4:]), gs2Header+"n=,r="+clientNonce; got != want {
		t.Errorf("client first message = %q, want %q", got, want)
	}

	// SASLResponse: the message bytes and nothing else.
	final := string(bodies[1])
	if !strings.HasPrefix(final, "c=biws,r="+serverNonce+",p=") {
		t.Errorf("client final message = %q, want c=biws with the server's nonce and a proof", final)
	}
}

// A server that answers with a signature it could not have computed does not
// get authenticated to. This is the check that makes the exchange mutual, and
// the one an implementation is most tempted to skip because everything works
// without it.
func TestStartupSCRAMRefusesAWrongServerSignature(t *testing.T) {
	clientNonce := fixNonce(t, 0x20)
	serverFirst := "r=" + clientNonce + "ServerHalf,s=" + rfcSalt + ",i=4096"
	bogus := base64.StdEncoding.EncodeToString(make([]byte, 32))

	srv := &fakeServer{responses: [][]byte{
		beAuth(authSASL, mechSCRAMSHA256+"\x00\x00"),
		beAuth(authSASLContinue, serverFirst),
		append(beAuth(authSASLFinal, "v="+bogus), beReady()...),
	}}

	_, err := startup(srv, Config{User: "orders", Password: "pencil"})
	if err == nil {
		t.Fatal("Startup accepted a server that does not know the password")
	}
	if !errors.Is(err, ErrAuth) {
		t.Errorf("error = %v, want it to wrap ErrAuth", err)
	}
	if !srv.closed {
		t.Error("the transport was left open after a failed startup")
	}
}

// A server that starts a SCRAM exchange and then declares the connection ready
// without finishing it has proved nothing — and this client has already sent a
// proof derived from the password. Continuing would be the downgrade.
func TestStartupRefusesAnUnfinishedSCRAMExchange(t *testing.T) {
	clientNonce := fixNonce(t, 0x60)
	serverFirst := "r=" + clientNonce + "ServerHalf,s=" + rfcSalt + ",i=4096"

	srv := &fakeServer{responses: [][]byte{
		beAuth(authSASL, mechSCRAMSHA256+"\x00\x00"),
		beAuth(authSASLContinue, serverFirst),
		append(beAuth(authOK, ""), beReady()...), // no SASLFinal
	}}

	_, err := startup(srv, Config{User: "orders", Password: "pencil"})
	if err == nil {
		t.Fatal("Startup accepted a SCRAM exchange that never completed")
	}
	if !errors.Is(err, ErrAuth) {
		t.Errorf("error = %v, want it to wrap ErrAuth", err)
	}
}

func TestStartupCleartextPassword(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{
		beAuth(authCleartextPassword, ""),
		append(beAuth(authOK, ""), beReady()...),
	}}

	if _, err := startup(srv, Config{User: "orders", Password: "pencil", AllowCleartextPassword: true}); err != nil {
		t.Fatalf("Startup: %v", err)
	}
	_, types, bodies := clientTraffic(t, srv.sent.Bytes())
	if !slices.Equal(types, []byte{pgwire.FrontendPassword}) {
		t.Fatalf("client sent %q, want one password message", types)
	}
	if got := string(bodies[0]); got != "pencil\x00" {
		t.Errorf("password message = %q, want the password as a C string", got)
	}
}

func TestStartupCleartextWithoutAPassword(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{beAuth(authCleartextPassword, "")}}
	_, err := startup(srv, Config{User: "orders", AllowCleartextPassword: true})
	if !errors.Is(err, ErrAuth) {
		t.Errorf("error = %v, want ErrAuth rather than a password sent as an empty string", err)
	}
}

// MaxMessageBytes outside what a server can ever need is a configuration error,
// refused before the first byte like startupBody's other refusals: below the
// handshake's own bound, or above the 1 GiB PostgreSQL can build. The two
// bounds themselves are accepted.
func TestStartupRefusesAMaxMessageOutOfBounds(t *testing.T) {
	for _, n := range []int{-1, 1, maxStartupMessage - 1, maxMaxMessage + 1} {
		srv := &fakeServer{}
		_, err := startup(srv, Config{User: "orders", MaxMessageBytes: n})
		if err == nil || !strings.Contains(err.Error(), "MaxMessageBytes") {
			t.Errorf("MaxMessageBytes %d: error = %v, want a refusal naming the field", n, err)
		}
		if srv.sent.Len() != 0 {
			t.Errorf("MaxMessageBytes %d: %d bytes sent before the refusal", n, srv.sent.Len())
		}
	}
	for _, n := range []int{0, maxStartupMessage, maxMaxMessage} {
		srv := &fakeServer{}
		_, err := startup(srv, Config{User: "orders", MaxMessageBytes: n})
		if err != nil && strings.Contains(err.Error(), "MaxMessageBytes") {
			t.Errorf("MaxMessageBytes %d: refused with %v, want it accepted", n, err)
		}
	}
}

// The downgrade M-9 names: against a client that answers whatever method the
// peer asks for, an active MITM on a plain socket asks for cleartext before
// SCRAM ever starts and keeps the password. The default must be a refusal
// that happens before the credential is touched.
func TestStartupRefusesCleartextByDefault(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{beAuth(authCleartextPassword, "")}}
	_, err := startup(srv, Config{User: "orders", Password: "pencil"})
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("error = %v, want ErrAuth", err)
	}
	if !strings.Contains(err.Error(), "AllowCleartextPassword") {
		t.Errorf("error = %v, want it to name the knob that opts in", err)
	}
	// The assertion that matters: the password never left the client. The
	// startup packet does not carry it, so any occurrence in the sent bytes
	// is the credential crossing the wire.
	if bytes.Contains(srv.sent.Bytes(), []byte("pencil")) {
		t.Error("the password reached the wire although cleartext was refused")
	}
}

// md5 is declined, and the error names the server-side fix. A connector that
// refuses a method without saying what to do instead produces a support ticket
// rather than a change.
func TestStartupRefusesMD5(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{beAuth(authMD5Password, "salt")}}
	_, err := startup(srv, Config{User: "orders", Password: "pencil"})
	if !errors.Is(err, ErrAuthUnsupported) {
		t.Fatalf("error = %v, want ErrAuthUnsupported", err)
	}
	for _, want := range []string{"md5", "scram-sha-256", `\password`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want it to mention %q", err, want)
		}
	}
}

// The mechanism list is judged before a proof is computed, and both refusals
// travel out through Startup rather than stopping inside the exchange.
func TestStartupRefusesAnUnusableMechanismList(t *testing.T) {
	tests := []struct {
		name string
		list string
		want string
	}{
		{
			"only channel binding, which is not silently downgraded",
			mechSCRAMSHA256Plus + "\x00\x00", "channel binding",
		},
		{"an unterminated list", mechSCRAMSHA256, "unterminated mechanism"},
		{"a list without its final zero", mechSCRAMSHA256 + "\x00", "unterminated mechanism"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := &fakeServer{responses: [][]byte{beAuth(authSASL, tc.list)}}
			_, err := startup(srv, Config{User: "orders", Password: "pencil"})
			if err == nil {
				t.Fatal("Startup accepted it")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %q", err, tc.want)
			}
			if srv.sent.Len() == 0 {
				t.Error("nothing was sent at all, so the startup packet never left")
			}
		})
	}
}

// Kerberos V5, GSSAPI and SSPI are refused by name, whichever code the server
// opens with: the error tells the operator what the server asks for.
func TestStartupRefusesGSSAPI(t *testing.T) {
	for _, code := range []uint32{authKerberosV5, authGSS, authGSSContinue, authSSPI} {
		srv := &fakeServer{responses: [][]byte{beAuth(code, "")}}
		_, err := startup(srv, Config{User: "orders"})
		want := fmt.Sprintf("GSSAPI/SSPI (request %d)", code)
		if !errors.Is(err, ErrAuthUnsupported) || !strings.Contains(err.Error(), want) {
			t.Errorf("code %d: %v, want ErrAuthUnsupported saying %q", code, err, want)
		}
	}
}

// A refusal from the server arrives as an ErrorResponse, and the SQLSTATE is
// what a caller acts on: 28P01 is a wrong password, 28000 is pg_hba refusing
// the connection outright, and they need different fixes.
func TestStartupServerRefusal(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{
		beAuth(authCleartextPassword, ""),
		beErrorResponse("28P01", "password authentication failed for user \"orders\""),
	}}

	_, err := startup(srv, Config{User: "orders", Password: "wrong", AllowCleartextPassword: true})
	if err == nil {
		t.Fatal("Startup accepted a refused connection")
	}
	var pgErr *Error
	if !errors.As(err, &pgErr) {
		t.Fatalf("error = %v, want a *postgres.Error carrying the SQLSTATE", err)
	}
	if pgErr.Code != "28P01" {
		t.Errorf("SQLSTATE = %q, want %q", pgErr.Code, "28P01")
	}
	if !errors.Is(err, ErrConnBroken) {
		t.Errorf("error = %v, want it to also report the connection as unusable", err)
	}
	// The text is the server's refusal. Read as "out of sync", a wrong
	// password sends whoever sees it looking for a protocol fault.
	if got := err.Error(); !strings.HasPrefix(got, "postgres: ERROR 28P01: password authentication failed") {
		t.Errorf("error = %q, want it to read as the server's refusal", got)
	}
}

// A server that closes the socket during startup usually refused the
// connection below the protocol — pg_hba, or TLS required on a plain socket —
// and said nothing. That must not read as a clean end of stream.
func TestStartupTruncated(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{}}
	_, err := startup(srv, Config{User: "orders"})
	if err == nil {
		t.Fatal("Startup accepted a connection the server hung up on")
	}
	if !srv.closed {
		t.Error("the transport was left open after a failed startup")
	}
}

// The startup packet is built in a fixed order, so one configuration always
// produces one packet. Ranging a map here would make it differ between runs.
func TestStartupBodyIsDeterministic(t *testing.T) {
	cfg := Config{
		User:     "orders",
		Database: "shop",
		Params: map[string]string{
			"application_name":  "sluice",
			"search_path":       "public",
			"statement_timeout": "30s",
		},
	}
	first, err := startupBody(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for range 32 {
		again, err := startupBody(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, again) {
			t.Fatalf("startupBody is not deterministic:\n %q\n %q", first, again)
		}
	}
	got := string(first[4:])
	wantOrdered := "user\x00orders\x00database\x00shop\x00client_encoding\x00UTF8\x00" +
		"application_name\x00sluice\x00search_path\x00public\x00statement_timeout\x0030s\x00\x00"
	if got != wantOrdered {
		t.Errorf("startup parameters = %q,\n                 want %q", got, wantOrdered)
	}
}

func TestStartupBodyOverridesClientEncoding(t *testing.T) {
	b, err := startupBody(Config{
		User:   "orders",
		Params: map[string]string{"client_encoding": "LATIN1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), "client_encoding\x00"); n != 1 {
		t.Errorf("client_encoding appears %d times, want 1: the caller's value replaces the default", n)
	}
	if !strings.Contains(string(b), "client_encoding\x00LATIN1\x00") {
		t.Errorf("startup parameters = %q, want the caller's encoding", b)
	}
}

func TestStartupBodyRefusals(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{"no user", Config{}, "User is empty"},
		{
			"a role smuggling extra parameters through a NUL",
			Config{User: "app\x00options\x00-c search_path=evil"},
			"NUL byte",
		},
		{
			"a parameter name smuggling another parameter",
			Config{User: "orders", Params: map[string]string{"a\x00b": "c"}},
			"NUL byte",
		},
		{
			"a parameter value smuggling another parameter",
			Config{User: "orders", Params: map[string]string{"application_name": "a\x00b"}},
			"NUL byte",
		},
		{
			"the role set twice, in two places that could disagree",
			Config{User: "orders", Params: map[string]string{"user": "someone_else"}},
			"Config.User",
		},
		{
			"a client_encoding smuggling another parameter",
			Config{User: "orders", Params: map[string]string{"client_encoding": "UTF8\x00x\x00y"}},
			"NUL byte",
		},
		{
			"the database set twice",
			Config{User: "orders", Params: map[string]string{"database": "other"}},
			"Config.Database",
		},
		{
			"a replication connection, whose COPY BOTH no drain here reads",
			Config{User: "orders", Params: map[string]string{"replication": "database"}},
			`Params["replication"]`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := startupBody(tc.cfg)
			if err == nil {
				t.Fatal("startupBody accepted it")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// An empty Database means the server's default, which is a database named
// after the role. Sending "database" with an empty value would instead ask for
// a database whose name is the empty string.
func TestStartupBodyOmitsAnEmptyDatabase(t *testing.T) {
	b, err := startupBody(Config{User: "orders"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "database\x00") {
		t.Errorf("startup parameters = %q, want no database key at all", b)
	}
}

// A Conn from NewConn never saw the startup phase, and says so by reporting
// nothing rather than by panicking on a nil map.
func TestParameterOnAConnThatSkippedStartup(t *testing.T) {
	conn := NewConn(&fakeServer{}, Config{})
	if got := conn.Parameter("server_version"); got != "" {
		t.Errorf("Parameter = %q, want empty", got)
	}
}

// A notice may arrive at any point, including in the middle of a handshake,
// and it is not an error. A startup that broke on one would fail on a server
// configured to warn about a deprecated setting.
func TestStartupIgnoresANoticeDuringTheHandshake(t *testing.T) {
	var script []byte
	script = append(script, frame(pgwire.BackendNoticeResponse, string(errBody("S", "NOTICE", "C", "01000", "M", "a warning")))...)
	script = append(script, beAuth(authOK, "")...)
	script = append(script, beReady()...)

	srv := &fakeServer{responses: [][]byte{script}}
	if _, err := startup(srv, Config{User: "orders"}); err != nil {
		t.Fatalf("Startup: %v", err)
	}
}

// Malformed startup-phase messages. Each one means the stream is being read at
// the wrong offset, so the connection is finished rather than retried — and
// each one is a fuzzing target's landing spot, reachable before any credential
// has been checked.
func TestStartupRefusesMalformedMessages(t *testing.T) {
	tests := []struct {
		name   string
		script []byte
		want   error
	}{
		{
			"an Authentication message with no room for its code",
			frame(pgwire.BackendAuthentication, "ab"),
			ErrProtocol,
		},
		{
			"an authentication method that does not exist",
			beAuth(99, ""),
			ErrAuthUnsupported,
		},
		{
			"a message type that has no business in a handshake",
			frame(pgwire.BackendDataRow, "\x00\x00"),
			ErrProtocol,
		},
		{
			"a ParameterStatus with an unterminated name",
			append(beAuth(authOK, ""), frame(pgwire.BackendParameterStatus, "server_version")...),
			ErrProtocol,
		},
		{
			"a ParameterStatus with an unterminated value",
			append(beAuth(authOK, ""), frame(pgwire.BackendParameterStatus, "server_version\x0017.2")...),
			ErrProtocol,
		},
		{
			"an ErrorResponse with no terminator",
			append(beAuth(authOK, ""), frame(pgwire.BackendErrorResponse, "SERROR\x00")...),
			ErrProtocol,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := &fakeServer{responses: [][]byte{tc.script}}
			_, err := startup(srv, Config{User: "orders"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if !errors.Is(err, ErrConnBroken) {
				t.Errorf("error = %v, want the connection reported as unusable", err)
			}
			if !srv.closed {
				t.Error("the transport was left open after a failed startup")
			}
		})
	}
}

// A socket that cannot be written to fails at the step it failed on, named.
// "authentication failed" with no step named is the least diagnosable message
// a connector can produce.
func TestStartupReportsWhichStepFailedToSend(t *testing.T) {
	t.Run("the startup packet", func(t *testing.T) {
		srv := &fakeServer{writeErr: errors.New("broken pipe")}
		_, err := startup(srv, Config{User: "orders"})
		if err == nil || !strings.Contains(err.Error(), "sending the startup packet") {
			t.Fatalf("error = %v, want it to name the startup packet", err)
		}
		if !srv.closed {
			t.Error("the transport was left open after a failed startup")
		}
	})

	t.Run("the password", func(t *testing.T) {
		// The write fails only once the handshake is under way, so the server
		// gets its chance to ask before the socket gives out.
		srv := &failOnNthWrite{fakeServer: fakeServer{
			responses: [][]byte{beAuth(authCleartextPassword, "")},
		}, after: 1}
		_, err := startup(srv, Config{User: "orders", Password: "pencil", AllowCleartextPassword: true})
		if err == nil || !strings.Contains(err.Error(), "sending the password") {
			t.Fatalf("error = %v, want it to name the password step", err)
		}
	})
}

// failOnNthWrite lets a handshake start and then takes the socket away, which
// is what a server restart looks like from this side.
type failOnNthWrite struct {
	fakeServer
	after int
	n     int
}

func (f *failOnNthWrite) Write(p []byte) (int, error) {
	f.n++
	if f.n > f.after {
		return 0, errors.New("broken pipe")
	}
	return f.fakeServer.Write(p)
}

// A server whose first message cannot be believed stops the exchange there,
// with the reason travelling out through Startup rather than being flattened.
func TestStartupSCRAMRefusesABadServerFirstMessage(t *testing.T) {
	fixNonce(t, 0x10)
	srv := &fakeServer{responses: [][]byte{
		beAuth(authSASL, mechSCRAMSHA256+"\x00\x00"),
		beAuth(authSASLContinue, "r=notthisclientsnonce,s="+rfcSalt+",i=4096"),
	}}
	_, err := startup(srv, Config{User: "orders", Password: "pencil"})
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("error = %v, want ErrAuth", err)
	}
	if !strings.Contains(err.Error(), "does not extend") {
		t.Errorf("error = %v, want it to name the nonce as the reason", err)
	}
}

// A SASLFinal this client cannot read is not a signature it may skip.
func TestStartupSCRAMRefusesAnUnreadableFinalMessage(t *testing.T) {
	for _, final := range []string{"v", "v=!!!not-base64!!!"} {
		t.Run(final, func(t *testing.T) {
			clientNonce := fixNonce(t, 0x30)
			srv := &fakeServer{responses: [][]byte{
				beAuth(authSASL, mechSCRAMSHA256+"\x00\x00"),
				beAuth(authSASLContinue, "r="+clientNonce+"ServerHalf,s="+rfcSalt+",i=4096"),
				beAuth(authSASLFinal, final),
			}}
			_, err := startup(srv, Config{User: "orders", Password: "pencil"})
			if !errors.Is(err, ErrAuth) {
				t.Errorf("error = %v, want ErrAuth", err)
			}
		})
	}
}

// A NUL anywhere in the startup packet is refused before a byte is sent, and
// the transport is closed rather than left half-opened.
func TestStartupRefusesABadConfigWithoutWriting(t *testing.T) {
	srv := &fakeServer{}
	_, err := startup(srv, Config{User: "orders", Database: "shop\x00evil"})
	if err == nil || !strings.Contains(err.Error(), "NUL byte") {
		t.Fatalf("error = %v, want the NUL refused", err)
	}
	if srv.sent.Len() != 0 {
		t.Errorf("the client wrote %d bytes for a configuration it refused", srv.sent.Len())
	}
	if !srv.closed {
		t.Error("the transport was left open after a failed startup")
	}
}

// A server that has proved nothing yet does not get to choose how much memory
// this client spends on it. The handshake runs under a bound two orders of
// magnitude below the one a real workload needs, raised only once the server
// is ready.
func TestStartupBoundsWhatAnUnprovenServerCanSend(t *testing.T) {
	// A ParameterStatus claiming more than the startup bound allows. Nothing
	// is allocated for it: the length is judged before the buffer is grown.
	oversized := frame(pgwire.BackendParameterStatus, strings.Repeat("x", maxStartupMessage))

	srv := &fakeServer{responses: [][]byte{append(beAuth(authOK, ""), oversized...)}}
	_, err := startup(srv, Config{User: "orders"})
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("error = %v, want ErrMessageTooLarge", err)
	}
	if !srv.closed {
		t.Error("the transport was left open after a failed startup")
	}
}

// And once the server is ready the ordinary bound applies, so the tighter one
// costs a real workload nothing.
func TestStartupRestoresTheOrdinaryLimit(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{append(beAuth(authOK, ""), beReady()...)}}
	conn, err := startup(srv, Config{User: "orders"})
	if err != nil {
		t.Fatal(err)
	}
	if conn.r.MaxMessage() != pgwire.DefaultMaxMessage {
		t.Errorf("message limit after startup = %d, want %d", conn.r.MaxMessage(), pgwire.DefaultMaxMessage)
	}
}

// The protocol allows a ParameterStatus at any point in a session, and every
// read loop records it. Without that, Parameter reports what was true when the
// connection opened, forever — which is worse than reporting nothing, because
// it looks like an answer.
func TestParameterTracksAMidSessionChange(t *testing.T) {
	var result []byte
	result = append(result, beSimple(pgwire.BackendParseComplete)...)
	result = append(result, beSimple(pgwire.BackendBindComplete)...)
	result = append(result, beSimple(pgwire.BackendNoData)...)
	// The announcement arrives inside the result, which is where a client
	// that only handles it during startup would break the connection.
	result = append(result, beParameterStatus("application_name", "after-the-set")...)
	result = append(result, beCommandComplete("SET")...)

	srv := &fakeServer{responses: [][]byte{
		append(beAuth(authOK, ""), beReady()...),
		result,
		append(beParameterStatus("TimeZone", "Etc/UTC"), beReadyForQuery()...),
	}}
	conn, err := startup(srv, Config{User: "orders"})
	if err != nil {
		t.Fatal(err)
	}
	if got := conn.Parameter("client_encoding"); got != "UTF8" {
		t.Fatalf("startup parameters were not recorded: client_encoding = %q", got)
	}

	src := conn.Query(t.Context(), "SET application_name = 'after-the-set'", nil, QueryConfig{})
	src.Stream()(func(sluice.Batch[Row]) bool { return true })
	if err := src.Err(); err != nil {
		t.Fatalf("Err = %v", err)
	}
	if got := conn.Parameter("application_name"); got != "after-the-set" {
		t.Errorf("application_name = %q, want the value the server announced mid-result", got)
	}
	// And the one the resync swallows on the way to ReadyForQuery.
	if got := conn.Parameter("TimeZone"); got != "Etc/UTC" {
		t.Errorf("TimeZone = %q, want the value announced during the resync", got)
	}
}

// A peer that answers the socket does not get to grow this client's map
// without end, before it has proved anything.
func TestStartupBoundsTheParameterMap(t *testing.T) {
	script := beAuth(authOK, "")
	for i := range maxServerParameters + 1 {
		script = append(script, beParameterStatus("p"+strconv.Itoa(i), "v")...)
	}
	script = append(script, beReadyForQuery()...)

	srv := &fakeServer{responses: [][]byte{script}}
	_, err := startup(srv, Config{User: "orders"})
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("error = %v, want ErrProtocol", err)
	}
	if !strings.Contains(err.Error(), "distinct runtime parameters") {
		t.Errorf("error = %v, want it to name the cause", err)
	}
}

// Capping how many parameters are remembered is not enough once the message
// ceiling is the post-auth 64 MiB: a few hundred ParameterStatus of a size
// the startup ceiling lets through could still carry hundreds of megabytes
// into the retained map. The bytes are budgeted too, all parameters together.
func TestStartupBoundsAParametersSize(t *testing.T) {
	script := beAuth(authOK, "")
	each := 60 << 10 // under the 64 KiB startup ceiling
	for i := 0; i*each <= maxServerParameterBytes; i++ {
		script = append(script, beParameterStatus(fmt.Sprintf("p%03d", i), strings.Repeat("v", each))...)
	}
	script = append(script, beReadyForQuery()...)

	srv := &fakeServer{responses: [][]byte{script}}
	_, err := startup(srv, Config{User: "orders"})
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("error = %v, want ErrProtocol", err)
	}
	if !strings.Contains(err.Error(), "budget") {
		t.Errorf("error = %v, want it to name the cause", err)
	}
}

// A NUL in the password would truncate the cleartext message and authenticate
// with a prefix, while the caller believes the whole password was sent.
func TestStartupRefusesANULInThePassword(t *testing.T) {
	srv := &fakeServer{}
	_, err := startup(srv, Config{User: "orders", Password: "pen\x00cil"})
	if err == nil || !strings.Contains(err.Error(), "NUL byte") {
		t.Fatalf("error = %v, want the NUL refused", err)
	}
	// And the password itself must not travel into the error text.
	if strings.Contains(err.Error(), "pen") {
		t.Errorf("the error quotes the password: %v", err)
	}
}

// A server configured for trust — or a peer standing in for the server —
// declares the connection authenticated without asking for anything. The zero
// value accepts that (TestStartupTrust); RequireAuth refuses it at the exit of
// the exchange, whether AuthenticationOk was sent or skipped altogether.
func TestStartupRequireAuthRefusesAnExchangeThatAskedNothing(t *testing.T) {
	trust := append(beAuth(authOK, ""), beReady()...)
	for name, script := range map[string][]byte{
		"AuthenticationOk then ready":    trust,
		"ready without AuthenticationOk": beReady(),
	} {
		srv := &fakeServer{responses: [][]byte{script}}
		_, err := startup(srv, Config{User: "orders", Password: "pencil", RequireAuth: true})
		if !errors.Is(err, ErrAuth) {
			t.Fatalf("%s: error = %v, want ErrAuth", name, err)
		}
		if !strings.Contains(err.Error(), "RequireAuth") {
			t.Errorf("%s: error = %v, want it to name the field", name, err)
		}
		if !srv.closed {
			t.Errorf("%s: connection left open after the refusal", name)
		}
	}
}

// A server older than 18 answers a 3.2 request with NegotiateProtocolVersion
// offering 3.0; the connection continues under 3.0, four-byte key and all.
func TestStartupFollowsANegotiatedDowngrade(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{
		append(beNegotiate(0), append(beAuth(0, ""), beReady()...)...),
	}}
	conn, err := startup(srv, Config{User: "u", MaxProtocol: Protocol32})
	if err != nil {
		t.Fatalf("Startup returned %v", err)
	}
	if got := conn.CancelKey().Secret; got != testSecret {
		t.Errorf("CancelKey().Secret = %x, want %x", got, testSecret)
	}
	if got := conn.Protocol(); got != Protocol30 {
		t.Errorf("Protocol() = %v, want %v", got, Protocol30)
	}
}

// Without MaxProtocol the startup packet asks for 3.2 (TestStartupTrust),
// and a server that does not negotiate leaves the connection under it.
func TestStartupKeepsProtocol32WithoutANegotiation(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{append(beAuth(0, ""), beReady()...)}}
	conn, err := startup(srv, Config{User: "u"})
	if err != nil {
		t.Fatalf("Startup returned %v", err)
	}
	if got := conn.Protocol(); got != Protocol32 {
		t.Errorf("Protocol() = %v, want %v", got, Protocol32)
	}
}

// MaxProtocol 3.0 is what the startup packet carries, for a pooler that
// refuses a newer version instead of negotiating.
func TestStartupAsksForTheMaxProtocol(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{append(beAuth(0, ""), beReady()...)}}
	conn, err := startup(srv, Config{User: "u", MaxProtocol: Protocol30})
	if err != nil {
		t.Fatalf("Startup returned %v", err)
	}
	if got := conn.Protocol(); got != Protocol30 {
		t.Errorf("Protocol() = %v, want %v", got, Protocol30)
	}
	startup, _, _ := clientTraffic(t, srv.sent.Bytes())
	if v := ProtocolVersion(binary.BigEndian.Uint32(startup[:4])); v != Protocol30 {
		t.Errorf("startup packet asks for %v, want %v", v, Protocol30)
	}
}

// A server that negotiates below MinProtocol is closed on before it
// authenticates anything, with the named error.
func TestStartupRefusesANegotiationBelowMinProtocol(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{
		append(beNegotiate(0), append(beAuth(0, ""), beReady()...)...),
	}}
	_, err := startup(srv, Config{User: "u", MinProtocol: Protocol32})
	if !errors.Is(err, ErrProtocolVersion) || !errors.Is(err, ErrConnBroken) {
		t.Fatalf("Startup returned %v, want ErrProtocolVersion and ErrConnBroken", err)
	}
	if !strings.Contains(err.Error(), "3.0") || !strings.Contains(err.Error(), "3.2") {
		t.Errorf("error %q does not name both versions", err)
	}
	if !srv.closed {
		t.Error("connection left open after the refusal")
	}
}

func TestProtocolVersionString(t *testing.T) {
	for v, want := range map[ProtocolVersion]string{Protocol30: "3.0", Protocol32: "3.2", 0: "0.0", 4<<16 | 17: "4.17"} {
		if got := v.String(); got != want {
			t.Errorf("ProtocolVersion(%#x).String() = %q, want %q", uint32(v), got, want)
		}
	}
}

// A protocol option the server does not recognise is declined, not fatal: it
// is a request the caller made knowing the server may say no.
func TestStartupToleratesADeclinedProtocolOption(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{
		append(beNegotiate(0, "_pq_.sluice_test"), append(beAuth(0, ""), beReady()...)...),
	}}
	cfg := Config{User: "u", Params: map[string]string{"_pq_.sluice_test": "on"}}
	if _, err := startup(srv, cfg); err != nil {
		t.Fatalf("Startup returned %v", err)
	}
}

// Every NegotiateProtocolVersion a server could not have meant breaks the
// connection before authentication goes any further.
func TestStartupRefusesAMalformedNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		max    ProtocolVersion
		params map[string]string
		msgs   []byte
	}{
		{"above the version asked", Protocol30, nil, beNegotiate(2)},
		{"to 3.1", Protocol32, nil, beNegotiate(1)},
		{"the minor alone, without the major", Protocol32, nil, frame(pgwire.BackendNegotiateProtocolVersion, "\x00\x00\x00\x00\x00\x00\x00\x00")},
		{"another major", Protocol32, nil, frame(pgwire.BackendNegotiateProtocolVersion, "\x00\x02\x00\x00\x00\x00\x00\x00")},
		{"declining nothing", Protocol32, nil, beNegotiate(2)},
		{"an option never sent", Protocol32, nil, beNegotiate(0, "_pq_.other")},
		{"an option without the prefix", Protocol32, map[string]string{"search_path": "x"}, beNegotiate(0, "search_path")},
		{"a count the body cannot hold", Protocol32, nil, frame(pgwire.BackendNegotiateProtocolVersion, "\x00\x03\x00\x00\xff\xff\xff\xff")},
		{"a name without its terminator", Protocol32, map[string]string{"_pq_.a": "1"}, frame(pgwire.BackendNegotiateProtocolVersion, "\x00\x03\x00\x00\x00\x00\x00\x01_pq_.a")},
		{"bytes after the last option", Protocol32, nil, frame(pgwire.BackendNegotiateProtocolVersion, "\x00\x03\x00\x00\x00\x00\x00\x00x")},
		{"a truncated body", Protocol32, nil, frame(pgwire.BackendNegotiateProtocolVersion, "\x00\x03\x00\x00")},
		{"sent twice", Protocol32, nil, append(beNegotiate(0), beNegotiate(0)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &fakeServer{responses: [][]byte{append(tc.msgs, append(beAuth(0, ""), beReady()...)...)}}
			_, err := startup(srv, Config{User: "u", MaxProtocol: tc.max, Params: tc.params})
			if !errors.Is(err, ErrProtocol) || !errors.Is(err, ErrConnBroken) {
				t.Fatalf("Startup returned %v, want ErrProtocol and ErrConnBroken", err)
			}
		})
	}
}

// A server not yet authenticated writes nothing of its own into the error
// the Conn keeps for its life: a client_encoding value (up to 64 KiB during
// startup) and the name of a declined option are quoted cut to 32 bytes,
// as SCRAM attributes are, and neither appears whole.
func TestStartupQuotesTheServerShort(t *testing.T) {
	long := strings.Repeat("x", 2000)
	for _, tc := range []struct {
		name   string
		params map[string]string
		msgs   []byte
	}{
		{"client_encoding", nil, append(beAuth(0, ""), beParameterStatus("client_encoding", "LATIN"+long)...)},
		{"a declined option", nil, beNegotiate(0, "_pq_."+long)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &fakeServer{responses: [][]byte{append(tc.msgs, append(beAuth(0, ""), beReady()...)...)}}
			_, err := startup(srv, Config{User: "u", MaxProtocol: Protocol32, Params: tc.params})
			if err == nil {
				t.Fatal("Startup accepted the message")
			}
			if strings.Contains(err.Error(), long[:100]) {
				t.Fatalf("the error quotes the server at length (%d bytes): %.120s…", len(err.Error()), err)
			}
			if !strings.Contains(err.Error(), "…") {
				t.Fatalf("the error does not show its quote was cut: %v", err)
			}
		})
	}
}

// Only the versions this package speaks may be asked for or required, a
// minimum above the maximum satisfies nothing, and each is refused before
// the server hears anything.
func TestStartupRefusesAnUnspokenProtocolVersion(t *testing.T) {
	for _, cfg := range []Config{
		{MaxProtocol: 3<<16 | 1},
		{MaxProtocol: 3<<16 | 3},
		{MaxProtocol: 2 << 16},
		{MaxProtocol: 4<<16 | 2},
		{MaxProtocol: 2},
		{MinProtocol: 3<<16 | 1},
		{MinProtocol: 3<<16 | 3},
		{MinProtocol: Protocol32, MaxProtocol: Protocol30},
	} {
		cfg.User = "u"
		srv := &fakeServer{}
		if _, err := startup(srv, cfg); err == nil {
			t.Errorf("Startup accepted MinProtocol %v, MaxProtocol %v", cfg.MinProtocol, cfg.MaxProtocol)
		}
		if srv.sent.Len() != 0 {
			t.Errorf("MinProtocol %v, MaxProtocol %v: % x went to the server", cfg.MinProtocol, cfg.MaxProtocol, srv.sent.Bytes())
		}
	}
}

// protocol-flow, Start-up: "After having received AuthenticationOk … it is
// still possible for … the server to decline support for the requested minor
// protocol version (NegotiateProtocolVersion)". PostgreSQL negotiates before
// it authenticates, but the text allows the other order, and a client that
// refused it would break on a server that follows the text.
func TestStartupAcceptsANegotiationAfterAuthenticationOk(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{append(append(beAuth(0, ""), beNegotiate(0)...), beReady()...)}}
	conn, err := startup(srv, Config{User: "u", MaxProtocol: Protocol32})
	if err != nil {
		t.Fatalf("Startup: %v", err)
	}
	if got := conn.Protocol(); got != Protocol30 {
		t.Errorf("protocol = %v after a late NegotiateProtocolVersion to 3.0, want %v", got, Protocol30)
	}
}

// PostgreSQL 18 reports search_path, and a search path naming a few hundred
// schemas is a valid configuration tens of kilobytes long: the budget is the
// remembered parameters' together, not each one's.
func TestStartupKeepsALongSearchPath(t *testing.T) {
	long := strings.Repeat("schema_name_of_some_length, ", 20<<10/28)
	msgs := append(beAuth(0, ""), beParameterStatus("search_path", long)...)
	srv := &fakeServer{responses: [][]byte{append(msgs, beReady()...)}}
	conn, err := startup(srv, Config{User: "u"})
	if err != nil {
		t.Fatalf("Startup with a %d-byte search_path: %v", len(long), err)
	}
	if got := conn.Parameter("search_path"); got != long {
		t.Errorf("search_path was not kept whole (%d bytes of %d)", len(got), len(long))
	}

	// A parameter set again replaces its old value in the budget rather than
	// adding to it: the same search_path reported a thousand times costs
	// what one costs.
	script := beAuth(0, "")
	for range maxServerParameterBytes / len(long) {
		script = append(script, beParameterStatus("search_path", long)...)
	}
	srv = &fakeServer{responses: [][]byte{append(script, beReady()...)}}
	if _, err := startup(srv, Config{User: "u"}); err != nil {
		t.Errorf("the same long parameter reported repeatedly: %v, want it counted once", err)
	}
}

// A negotiation that lands exactly on MinProtocol is accepted, and so is one
// that keeps the version asked for and declines an option.
func TestNegotiationAtItsBounds(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{
		append(beNegotiate(0), append(beAuth(0, ""), beReady()...)...),
	}}
	conn, err := startup(srv, Config{User: "u", MinProtocol: Protocol30, MaxProtocol: Protocol32})
	if err != nil || conn.Protocol() != Protocol30 {
		t.Fatalf("a negotiation to MinProtocol: %v", err)
	}

	body := binary.BigEndian.AppendUint32(nil, uint32(Protocol32))
	body = binary.BigEndian.AppendUint32(body, 1)
	body = append(body, "_pq_.x\x00"...)
	if v, err := negotiateProtocol(body, Protocol32, map[string]string{"_pq_.x": "1"}); err != nil || v != Protocol32 {
		t.Errorf("a negotiation to the version asked = %v, %v", v, err)
	}
}

// The option list of a NegotiateProtocolVersion: a count its bytes cannot
// hold is named as such, and an empty name is a declined option like any
// other.
func TestNegotiationOptionErrorsSayWhatTheyFound(t *testing.T) {
	head := func(count uint32) []byte {
		b := binary.BigEndian.AppendUint32(nil, uint32(Protocol32))
		return binary.BigEndian.AppendUint32(b, count)
	}
	for _, tc := range []struct {
		name string
		body []byte
		want string
	}{
		{"a count past the bytes", append(head(1), "abcd\x00"...), "lists 1 options in 5 bytes"},
		{"an empty name", append(head(1), "\x00_pq_."...), `declines the option ""`},
	} {
		if _, err := negotiateProtocol(tc.body, Protocol32, nil); !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want ErrProtocol saying %q", tc.name, err, tc.want)
		}
	}
}

// A NUL is refused wherever it stands, the first byte included.
func TestNULIsRefusedAtTheFirstByte(t *testing.T) {
	if err := checkNoNUL("user", "\x00app"); err == nil {
		t.Error("checkNoNUL accepted a leading NUL")
	}
	if err := checkSQLText("\x00SELECT 1"); err == nil {
		t.Error("checkSQLText accepted a leading NUL")
	}
}

// quoteShort cuts past 32 bytes, not at 32.
func TestQuoteShortKeeps32Bytes(t *testing.T) {
	s := strings.Repeat("a", 32)
	if got := quoteShort(s); got != strconv.Quote(s) {
		t.Errorf("quoteShort of 32 bytes = %s, want it whole", got)
	}
	if got := quoteShort(s + "b"); got != strconv.Quote(s)+"…" {
		t.Errorf("quoteShort of 33 bytes = %s, want it cut", got)
	}
}

// The budget of remembered parameters: a ParameterStatus that brings the
// total to the budget exactly is kept, one byte more is refused with its own
// size, and the budget counts every parameter already held.
func TestParameterBudgetAtItsBound(t *testing.T) {
	status := func(name, val string) []byte { return []byte(name + "\x00" + val + "\x00") }
	c := &Conn{params: serverParameters{bytes: maxServerParameterBytes - 11}}
	if err := c.recordParameter(status("abcdefgh", "xyz")); err != nil {
		t.Fatalf("a parameter that reaches the budget exactly: %v", err)
	}
	c = &Conn{params: serverParameters{bytes: maxServerParameterBytes - 10}}
	err := c.recordParameter(status("abcdefgh", "xyz"))
	if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "a ParameterStatus of 11 bytes") {
		t.Fatalf("a parameter one byte past the budget: %v, want ErrProtocol naming its 11 bytes", err)
	}
	// A replaced value leaves the budget before the new one enters it.
	c = &Conn{params: serverParameters{
		values: map[string]string{"abcdefgh": "x"},
		bytes:  maxServerParameterBytes - 2, // "abcdefgh" and "x" among them
	}}
	if err := c.recordParameter(status("abcdefgh", "xyz")); err != nil {
		t.Fatalf("a replacement that reaches the budget exactly: %v", err)
	}
	if err := c.recordParameter(status("abcdefgh", "wxyz")); !errors.Is(err, ErrProtocol) {
		t.Fatalf("a replacement one byte longer, at the budget: %v, want ErrProtocol", err)
	}
}

// PostgreSQL 54.2.1: a NegotiateProtocolVersion may come once, after
// AuthenticationOk included. TestStartupRefusesAMalformedNegotiation's "sent
// twice" sends both before AuthenticationOk, where the first is never put in
// question: a startup that forgot the first one at AuthenticationOk passed it.
func TestStartupRefusesASecondNegotiationAfterAuthenticationOk(t *testing.T) {
	msgs := append(beNegotiate(0), beAuth(0, "")...)
	msgs = append(msgs, beNegotiate(0, "_pq_.x")...)
	srv := &fakeServer{responses: [][]byte{append(msgs, beReady()...)}}
	_, err := startup(srv, Config{User: "u", MaxProtocol: Protocol32, Params: map[string]string{"_pq_.x": "1"}})
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("Startup returned %v, want ErrProtocol for the second NegotiateProtocolVersion", err)
	}
}
