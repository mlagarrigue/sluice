package postgres

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// The complete SCRAM-SHA-256 exchange published in RFC 7677 §3, with password
// "pencil". It is the reason this test exists at all.
//
// A round-trip test cannot catch a derivation that is consistently wrong,
// because the same mistake would compute both sides of it. These numbers come
// from the standard rather than from this package, so they disagree with a
// wrong implementation — which is the only property that makes a vector worth
// writing down. Nothing here was derived by eye: it is copied from the RFC,
// and that is where it says it came from.
const (
	rfcPassword        = "pencil"
	rfcClientFirstBare = "n=user,r=rOprNGfwEbeRWgbNEkqO"
	rfcServerFirst     = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," +
		"s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
	rfcClientFinalBare = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
	rfcSalt            = "W22ZaJ0SNY7soEsUEjb6gQ=="
	rfcIterations      = 4096
	rfcProof           = "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
	rfcServerSignature = "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
)

func TestSCRAMProofMatchesRFC7677(t *testing.T) {
	salt, err := base64.StdEncoding.DecodeString(rfcSalt)
	if err != nil {
		t.Fatal(err)
	}
	authMessage := rfcClientFirstBare + "," + rfcServerFirst + "," + rfcClientFinalBare

	proof, serverSig, err := scramProof(rfcPassword, salt, rfcIterations, authMessage, defaultMinSaltLen)
	if err != nil {
		t.Fatalf("scramProof: %v", err)
	}
	if got := base64.StdEncoding.EncodeToString(proof); got != rfcProof {
		t.Errorf("client proof = %s\n            want %s", got, rfcProof)
	}
	if got := base64.StdEncoding.EncodeToString(serverSig); got != rfcServerSignature {
		t.Errorf("server signature = %s\n                want %s", got, rfcServerSignature)
	}
}

// The gs2 header the client echoes back in c= must be the one it sent, and the
// RFC's "biws" is base64("n,,"). If these ever disagree the exchange still
// completes against a permissive server and fails against a strict one, which
// is the worst way to find out.
func TestGS2HeaderIsDeclinedChannelBinding(t *testing.T) {
	if got := base64.StdEncoding.EncodeToString([]byte(gs2Header)); got != "biws" {
		t.Errorf("base64(gs2 header) = %q, want %q", got, "biws")
	}
	if gs2Header[0] != 'n' {
		t.Errorf("gs2 header = %q, want it to start with 'n': 'y' would claim a channel-binding "+
			"capability this client does not have, in the field that detects a stripped mechanism list", gs2Header)
	}
}

// Every check in the server's first message is a downgrade this client
// refuses. They are listed together because each one, alone, looks like
// pedantry — and each one, missing, is an exchange that proves less than it
// appears to.
func TestParseServerFirstRefusals(t *testing.T) {
	const clientNonce = "abcdefgh"
	good := "r=" + clientNonce + "SERVER,s=" + rfcSalt + ",i=4096"
	huge := strings.Repeat("Z", 8<<10)

	tests := []struct {
		name string
		msg  string
		want string // a fragment of the reason
	}{
		{"the good case", good, ""},
		{
			"a nonce that replaces the client's rather than extending it",
			"r=somethingelse,s=" + rfcSalt + ",i=4096",
			"does not extend",
		},
		{
			"a nonce echoed back unchanged, which proves the server did nothing",
			"r=" + clientNonce + ",s=" + rfcSalt + ",i=4096",
			"does not extend",
		},
		{
			"an iteration count below what makes the derivation worth running",
			"r=" + clientNonce + "S,s=" + rfcSalt + ",i=1",
			"below the 4096",
		},
		{
			"an iteration count a hostile server would use to stall the client",
			"r=" + clientNonce + "S,s=" + rfcSalt + ",i=100000000",
			"above the 1048576",
		},
		{
			"a mandatory extension this client cannot honour",
			"m=unknown,r=" + clientNonce + "S,s=" + rfcSalt + ",i=4096",
			"requires an extension",
		},
		{"no salt", "r=" + clientNonce + "S,i=4096", "missing r=, s= or i="},
		{
			"a salt too short to be worth deriving against",
			"r=" + clientNonce + "S,s=" + base64.StdEncoding.EncodeToString([]byte("short")) + ",i=4096",
			"below the 16",
		},
		{"no iteration count", "r=" + clientNonce + "S,s=" + rfcSalt, "missing r=, s= or i="},
		{"a salt that is not base64", "r=" + clientNonce + "S,s=!!!,i=4096", "not base64"},
		{"an iteration count that is not a number", "r=" + clientNonce + "S,s=" + rfcSalt + ",i=many", "not a number"},
		{"an attribute with no value", "r,s=" + rfcSalt + ",i=4096", "malformed attribute"},
		// What a server not yet authenticated writes into an error is cut,
		// as quoteShort cuts m=: the error may be kept for the Conn's life
		// and logged by the caller.
		{"a malformed attribute kilobytes long", "r=" + clientNonce + "S,s=" + rfcSalt + ",i=4096," + huge, "malformed attribute"},
		{"an iteration count kilobytes long", "r=" + clientNonce + "S,s=" + rfcSalt + ",i=" + huge, "not a number"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := parseServerFirst(tc.msg, clientNonce, Config{}.scramBounds())
			if err != nil && strings.Contains(err.Error(), huge[:64]) {
				t.Errorf("the error quotes %d bytes of the server's message whole", len(huge))
			}
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("parseServerFirst = %v, want it accepted", err)
			case tc.want == "":
				return
			case err == nil:
				t.Fatalf("parseServerFirst accepted %q", tc.msg)
			case !strings.Contains(err.Error(), tc.want):
				t.Errorf("error = %v, want it to mention %q", err, tc.want)
			case !errors.Is(err, ErrAuth):
				t.Errorf("error = %v, want it to wrap ErrAuth", err)
			}
		})
	}
}

// An unknown *optional* attribute is skipped, because the RFC reserves them
// for extension and a client that refuses one turns a server upgrade into an
// outage. This is the deliberate other side of the m= refusal above.
func TestParseServerFirstSkipsUnknownOptionalAttributes(t *testing.T) {
	const clientNonce = "abcdefgh"
	msg := "r=" + clientNonce + "S,s=" + rfcSalt + ",i=4096,x=something-new"
	if _, _, _, err := parseServerFirst(msg, clientNonce, Config{}.scramBounds()); err != nil {
		t.Errorf("parseServerFirst = %v, want the unknown attribute skipped", err)
	}
}

func TestParseServerFinal(t *testing.T) {
	sig, err := parseServerFinal("v=" + rfcServerSignature)
	if err != nil {
		t.Fatalf("parseServerFinal: %v", err)
	}
	if got := base64.StdEncoding.EncodeToString(sig); got != rfcServerSignature {
		t.Errorf("signature = %s, want %s", got, rfcServerSignature)
	}

	// The server may answer with a reason instead of a signature, and saying
	// which reason is more useful than the refusal that would follow anyway.
	_, err = parseServerFinal("e=invalid-proof")
	if err == nil || !strings.Contains(err.Error(), "invalid-proof") {
		t.Errorf("parseServerFinal(e=...) = %v, want the server's reason carried through", err)
	}

	// The server is not authenticated yet: a reason outside RFC 5802 §7's
	// list is repeated as the "other-error" §7 says it means, and an
	// extension's name is cut short, so that neither puts the server's own
	// text in the caller's error.
	long := strings.Repeat("Z", 200)
	_, err = parseServerFinal("e=" + long)
	if err == nil || strings.Contains(err.Error(), "ZZZ") || !strings.Contains(err.Error(), "other-error") {
		t.Errorf("parseServerFinal(e=<200 bytes>) = %v, want other-error and none of the server's text", err)
	}
	_, errFinal := parseServerFinal("m=" + long)
	_, _, _, errFirst := parseServerFirst("m="+long, "nonce", Config{}.scramBounds())
	for _, err := range []error{errFinal, errFirst} {
		if err == nil || strings.Count(err.Error(), "Z") > 32 {
			t.Errorf("an m= of 200 bytes: %v, want at most 32 of them repeated", err)
		}
	}

	// A final message with neither is not a success with a missing field.
	if _, err := parseServerFinal("x=1"); err == nil {
		t.Error("parseServerFinal accepted a final message with no signature")
	}

	// RFC 5802 §5.1: a mandatory extension fails the exchange wherever it
	// stands — after the signature too, which used to end the parse early.
	for _, msg := range []string{"v=" + rfcServerSignature + ",m=x", "m=x,v=" + rfcServerSignature} {
		if _, err := parseServerFinal(msg); !errors.Is(err, ErrAuth) {
			t.Errorf("parseServerFinal(%q) = %v, want ErrAuth for the m attribute", msg, err)
		}
	}
}

func TestParseMechanisms(t *testing.T) {
	got, err := parseMechanisms([]byte("SCRAM-SHA-256\x00SCRAM-SHA-256-PLUS\x00\x00"))
	if err != nil {
		t.Fatalf("parseMechanisms: %v", err)
	}
	want := []string{mechSCRAMSHA256, mechSCRAMSHA256Plus}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("mechanisms = %v, want %v", got, want)
	}

	if _, err := parseMechanisms([]byte("SCRAM-SHA-256")); err == nil {
		t.Error("parseMechanisms accepted an unterminated list")
	}
}

// A tampered signature must not authenticate, and it must say what it means:
// the far end does not know this role's password.
func TestSCRAMVerifyRejectsAWrongSignature(t *testing.T) {
	s := &scram{step: scramAnswered, sig: []byte("0123456789abcdef0123456789abcdef")}

	wrong := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdeg"))
	err := s.verify([]byte("v=" + wrong))
	if err == nil {
		t.Fatal("verify accepted a signature that does not match")
	}
	if !errors.Is(err, ErrAuth) {
		t.Errorf("error = %v, want it to wrap ErrAuth", err)
	}
	if s.step == scramVerified {
		t.Error("the exchange is verified after a failed verification")
	}
}

// The steps refuse to run out of order. A SASLContinue before any exchange
// started, or a SASLFinal before the challenge was answered, means the client
// is being walked through a conversation it did not begin.
func TestSCRAMStepsRefuseOutOfOrder(t *testing.T) {
	var s scram
	if _, err := s.respond([]byte(rfcServerFirst), rfcPassword, Config{}.scramBounds()); !errors.Is(err, ErrProtocol) {
		t.Errorf("respond before begin = %v, want ErrProtocol", err)
	}
	if err := s.verify([]byte("v=" + rfcServerSignature)); !errors.Is(err, ErrProtocol) {
		t.Errorf("verify before respond = %v, want ErrProtocol", err)
	}
}

func TestSCRAMBeginRefusals(t *testing.T) {
	tests := []struct {
		name       string
		mechanisms string
		password   string
		want       string
	}{
		{
			"a server offering only channel binding, which is not silently downgraded",
			mechSCRAMSHA256Plus + "\x00\x00", rfcPassword, "channel binding",
		},
		{
			"a server offering nothing this package speaks",
			"GSSAPI\x00\x00", rfcPassword, "none of which",
		},
		{
			"no password to run the exchange with",
			mechSCRAMSHA256 + "\x00\x00", "", "Password is empty",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var s scram
			_, _, err := s.begin([]byte(tc.mechanisms), tc.password, nil, false)
			if err == nil {
				t.Fatal("begin accepted it")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// The mechanism list comes before anything has authenticated the server: a
// flood of names is counted in the error, not copied into it — the error
// lives on the connection, and its text should not be the peer's to size.
func TestSCRAMBeginCountsAFloodOfMechanisms(t *testing.T) {
	list := strings.Repeat("X-UNKNOWN-MECHANISM\x00", 2000) + "\x00"
	var s scram
	_, _, err := s.begin([]byte(list), rfcPassword, nil, false)
	if !errors.Is(err, ErrAuthUnsupported) {
		t.Fatalf("begin = %v, want ErrAuthUnsupported", err)
	}
	if len(err.Error()) > 512 || !strings.Contains(err.Error(), "2000 mechanisms") {
		t.Errorf("error is %d bytes: %.120s…; want the count, not the list", len(err.Error()), err.Error())
	}
}

// scramProof reports a derivation it should not run rather than returning a
// proof nobody should trust. The exchange judges the salt before it gets here,
// but the function is callable on its own and its contract is its own.
func TestSCRAMProofRefusesAShortSalt(t *testing.T) {
	_, _, err := scramProof(rfcPassword, []byte("salty"), 4096, "auth", defaultMinSaltLen)
	if err == nil {
		t.Fatal("scramProof accepted a five-byte salt")
	}
	if !errors.Is(err, ErrAuth) {
		t.Errorf("error = %v, want it to wrap ErrAuth", err)
	}
}

// A final message whose attributes are not attributes is not a success with a
// field missing.
func TestParseServerFinalRefusesMalformedAttributes(t *testing.T) {
	// The last one carries a signature and then what is no attribute.
	for _, msg := range []string{"v", "v=!!!", "vv=x", "v=" + base64.StdEncoding.EncodeToString([]byte("sig")) + ",xx"} {
		if _, err := parseServerFinal(msg); err == nil {
			t.Errorf("parseServerFinal(%q) accepted it", msg)
		}
	}
	// A malformed attribute kilobytes long is cut in the error, as the
	// server's first message's are.
	huge := strings.Repeat("Z", 8<<10)
	_, err := parseServerFinal(huge)
	switch {
	case err == nil:
		t.Fatal("parseServerFinal accepted a malformed attribute")
	case strings.Contains(err.Error(), huge[:64]):
		t.Errorf("the error quotes %d bytes of the server's final message whole", len(huge))
	}
}

// runSCRAM drives s through a complete exchange the way a server would,
// signing its final message with the key the password derives, and returns
// the server's three messages so a test can replay them out of order.
func runSCRAM(t *testing.T, s *scram) (mechanisms, serverFirst, serverFinal []byte) {
	t.Helper()
	mechanisms = []byte(mechSCRAMSHA256 + "\x00\x00")
	if _, _, err := s.begin(mechanisms, rfcPassword, nil, false); err != nil {
		t.Fatalf("begin: %v", err)
	}
	salt := []byte("0123456789abcdef")
	serverFirst = []byte("r=" + s.nonce + "server,s=" + base64.StdEncoding.EncodeToString(salt) + ",i=4096")
	clientFinal, err := s.respond(serverFirst, rfcPassword, Config{}.scramBounds())
	if err != nil {
		t.Fatalf("respond: %v", err)
	}
	withoutProof, _, _ := strings.Cut(string(clientFinal), ",p=")
	_, serverSig, err := scramProof(rfcPassword, salt, 4096,
		"n=,r="+s.nonce+","+string(serverFirst)+","+withoutProof, defaultMinSaltLen)
	if err != nil {
		t.Fatalf("scramProof: %v", err)
	}
	serverFinal = []byte("v=" + base64.StdEncoding.EncodeToString(serverSig))
	if err := s.verify(serverFinal); err != nil {
		t.Fatalf("verify: %v", err)
	}
	return mechanisms, serverFirst, serverFinal
}

// RFC 5802 §5 fixes the conversation at four messages, one of each, in order.
// Each server message arriving a second time, or after the step it answers,
// is refused rather than computed on: a second challenge would be answered
// with a second proof under the same password, and a second AuthenticationSASL
// would restart an exchange whose verified signature the startup still holds.
// libpq refuses the same sequences ("duplicate SASL authentication request").
func TestSCRAMRefusesAMessageOutOfSequence(t *testing.T) {
	tests := []struct {
		name string
		step func(s *scram, mechanisms, serverFirst, serverFinal []byte) error
	}{
		{"a second AuthenticationSASL", func(s *scram, mechanisms, _, _ []byte) error {
			_, _, err := s.begin(mechanisms, rfcPassword, nil, false)
			return err
		}},
		{"a second SASLContinue", func(s *scram, _, serverFirst, _ []byte) error {
			_, err := s.respond(serverFirst, rfcPassword, Config{}.scramBounds())
			return err
		}},
		{"a second SASLFinal", func(s *scram, _, _, serverFinal []byte) error {
			return s.verify(serverFinal)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var s scram
			mechanisms, serverFirst, serverFinal := runSCRAM(t, &s)
			if err := tc.step(&s, mechanisms, serverFirst, serverFinal); !errors.Is(err, ErrProtocol) {
				t.Errorf("err = %v, want ErrProtocol", err)
			}
		})
	}
}

// A second SASLContinue before the SASLFinal is the same refusal: the
// challenge has been answered once, and the signature it fixed is the one the
// server must show.
func TestSCRAMRefusesASecondChallenge(t *testing.T) {
	var s scram
	if _, _, err := s.begin([]byte(mechSCRAMSHA256+"\x00\x00"), rfcPassword, nil, false); err != nil {
		t.Fatal(err)
	}
	serverFirst := []byte("r=" + s.nonce + "server,s=" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")) + ",i=4096")
	if _, err := s.respond(serverFirst, rfcPassword, Config{}.scramBounds()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.respond(serverFirst, rfcPassword, Config{}.scramBounds()); !errors.Is(err, ErrProtocol) {
		t.Errorf("second respond = %v, want ErrProtocol", err)
	}
}

// A mechanism list of exactly 256 bytes, as printed, is still named; the
// count replaces it only past that. An attribute of a name and "=" alone
// carries an empty value.
func TestSCRAMEdgesOfTheServersText(t *testing.T) {
	name := strings.Repeat("X", 252) // `["` + name + `"]` is 256 bytes
	var s scram
	_, _, err := s.begin([]byte(name+"\x00\x00"), rfcPassword, nil, false)
	if !errors.Is(err, ErrAuthUnsupported) || !strings.Contains(err.Error(), name) {
		t.Errorf("begin = %.120v…, want ErrAuthUnsupported naming the mechanism", err)
	}
	if n, v, ok := splitAttr("r="); !ok || n != 'r' || v != "" {
		t.Errorf("splitAttr(\"r=\") = %q, %q, %v", n, v, ok)
	}
}

// RFC 5802 §5.1 r: the client nonce is "different for each authentication",
// printable ASCII without ','. TestSCRAMRefusesASecondChallenge, which the
// register cited for it, builds its server-first from s.nonce and says
// nothing of the nonce: a randRead that filled nothing passed it.
func TestSCRAMNonceIsFreshAndPrintable(t *testing.T) {
	a, b := newNonce(), newNonce()
	if a == b {
		t.Errorf("two nonces are the same: %q", a)
	}
	for _, n := range []string{a, b} {
		for i := range len(n) {
			if c := n[i]; c < 0x21 || c > 0x7e || c == ',' {
				t.Errorf("nonce %q holds byte %#x, outside printable ASCII without ','", n, c)
			}
		}
	}
}

// RFC 5802 §5.1: attribute names are case-sensitive. TestParseServerFinal,
// cited next to it, never sent an upper-case name: a splitAttr that folded
// case passed it.
func TestSCRAMServerFinalAttributeNamesAreCaseSensitive(t *testing.T) {
	if sig, err := parseServerFinal("V=" + rfcServerSignature); err == nil {
		t.Errorf("parseServerFinal took an upper-case V as the signature: %x", sig)
	}
	// M is not m, the mandatory-extension attribute: the v after it is read.
	if _, err := parseServerFinal("M=x,v=" + rfcServerSignature); err != nil {
		t.Errorf("parseServerFinal(\"M=x,v=…\") refused an attribute that is not m: %v", err)
	}
}

// The mechanism names a server offers reach the caller's error before
// anything has authenticated the server: each is quoted, so a name carrying
// a line break or a sentence of its own reads as the server's text.
func TestAnUnknownMechanismListIsQuoted(t *testing.T) {
	var s scram
	_, _, err := s.begin([]byte("X-ONE\x00X-TWO\nlevel=ERROR forged\x00\x00"), "secret", nil, false)
	if err == nil {
		t.Fatal("a list with no SCRAM-SHA-256 was accepted")
	}
	if msg := err.Error(); strings.Contains(msg, "\n") || !strings.Contains(msg, `["X-ONE" "X-TWO\nlevel=ERROR forged"]`) {
		t.Errorf("the offered names are not quoted: %q", msg)
	}
}
