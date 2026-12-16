package web

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/mlagarrigue/sluice/diagnostics"
)

// # Authentication is a boundary here, not an identity provider
//
// This package verifies a token that already exists. It does not issue one, it
// does not talk to a directory, and it does not know what a login is. Those
// belong to whatever already owns identity in a system, and a framework that
// grew its own would be competing with it badly.
//
// What it does own is the **boundary**: the point where an untrusted string
// becomes a [Principal] that later code is entitled to believe. That point is
// worth writing carefully, because every known JWT vulnerability lives in it
// rather than in the cryptography underneath — `alg: none`, algorithm
// confusion, an expiry nobody checked. Those are policy failures, and policy
// written out where it can be read is safer than policy delegated to a
// dependency nobody opens.
//
// The cryptography itself is the standard library's — [crypto/hmac],
// [crypto/rsa], [crypto/ecdsa], [crypto/ed25519] and the SHA-2 hashes. Nothing here reimplements a primitive, which is the
// project's standing rule and the one place it is not negotiable.
//
// # Two verifiers, and what neither does
//
// [HMACVerifier] verifies HS256, for two services that share a secret.
// [PublicKeyVerifier] verifies RS, PS, ES and EdDSA (Ed25519) tokens — what
// identity providers issue — against public keys the configuration holds,
// each bound to the one algorithm it signs with. Neither
// fetches a provider's key set over the network: that is a component with
// a lifecycle — a cache, a refresh, a failure mode — and the keys are copied
// into [PublicKeyConfig.Keys] instead, a rotation being a configuration
// change. A system that needs the fetch implements [Verifier] around one of
// these, or on its own.

// Token errors. They are distinct because they need distinct responses: an
// expired token means refresh and retry, a bad signature means something is
// wrong that retrying will not fix.
var (
	// ErrTokenMalformed reports a token that is not a well-formed JWT. It is
	// answered 401 with the challenge [BearerChallenge] builds, as
	// web/stream's Authenticate does; the client has to obtain a new token.
	ErrTokenMalformed = errors.New("web: the bearer token is not a well-formed token")

	// ErrTokenAlgorithm reports a token whose algorithm this verifier will not
	// accept: `none`, and any that none of its keys signs with. That leaves
	// HS256 alone for an [HMACVerifier], and for a [PublicKeyVerifier] every
	// algorithm among its keys. An algorithm of that set on a token whose own
	// key signs with another is [ErrTokenSignature].
	ErrTokenAlgorithm = errors.New("web: the token's algorithm is not accepted")

	// ErrTokenSignature reports a token whose signature does not verify. It is
	// deliberately indistinguishable from a token signed with the wrong key:
	// telling those apart tells an attacker which half to keep guessing.
	ErrTokenSignature = errors.New("web: the token's signature does not verify")

	// ErrTokenExpired reports a token past its `exp`, or not yet valid by its
	// `nbf`. It is answered 401 with the challenge [BearerChallenge] builds; a
	// client that holds a way to renew its token renews it and asks again.
	ErrTokenExpired = errors.New("web: the token is outside its validity window")

	// ErrTokenClaims reports a token whose claims are missing or do not match
	// what the verifier requires — a wrong audience, a wrong issuer, no expiry.
	ErrTokenClaims = errors.New("web: the token's claims are not acceptable")

	// ErrCredentialsMissing is what [Authenticate] returns when the request
	// carries no bearer token it could hand to a verifier: no Authorization
	// field, two of them, another scheme, or a malformed value. The verifier
	// was never called. A caller that admits anonymous requests checks for
	// it with errors.Is; every other caller refuses on err != nil as usual.
	ErrCredentialsMissing = errors.New("web: the request carries no usable bearer credentials")
)

// Principal is who a request is from, once a token has been believed.
//
// It carries only what an authorisation decision needs. In particular it
// carries no token, no signature and no secret: a Principal is meant to travel
// through a pipeline and into logs, and anything in it will eventually be
// somewhere it was not meant to be.
type Principal struct {
	// Subject is the `sub` claim: who the token is about.
	Subject string

	// Tenant is the claim naming the security principal for row-level
	// security, when the verifier was told which claim that is. It is the
	// value that becomes part of the batching key, so getting it from a *verified* token rather than from a header is the
	// whole point of this type existing.
	Tenant string

	// Scopes are the space-separated `scope` claim, split.
	Scopes []string

	// ExpiresAt is when the token stops being valid. Kept so a caller can
	// decide how long a downstream decision may be cached — a cached
	// authorisation must not outlive the token it was based on.
	ExpiresAt time.Time

	// Claims is everything else the token carried. Read it when a rule needs a
	// claim this type does not model; do not put a secret in it.
	Claims map[string]any
}

// HasScope reports whether the principal carries a scope.
func (p Principal) HasScope(s string) bool {
	return slices.Contains(p.Scopes, s)
}

// Verifier turns a bearer token into a principal, or refuses it.
//
// It is an interface because the library's own implementation covers one
// case and a real system usually has another. Implement it against your
// provider; the rest of this package does not care how a token was checked,
// only that something took responsibility for saying it was.
type Verifier interface {
	Verify(token string) (Principal, error)
}

// HMACConfig states what a token must satisfy. Everything in it is a refusal
// the verifier will make, which is why there are no clever defaults.
//
// Three readings of the texts hold for every configuration. A header that
// names a parameter twice keeps its last value, the choice RFC 7515 §4
// leaves a parser; the header is signed, so only the issuer could write it.
// `alg: none` is refused: RFC 7519 §8 has implementations implement it,
// RFC 8725 §3.2 has a verifier that cannot see the transport refuse it, and
// implementing it here could only mean accepting it. Telling apart kinds
// of JWT from one issuer is the application's rule (RFC 8725 §3.12): a typ
// other than JWT is refused, and Audience, Issuer and TenantClaim are the
// levers.
//
// A token bound to its holder is verified as a bearer token. The verifier
// sees the token alone, and RFC 7800 §3.1 has a recipient ignore the
// confirmation members it does not understand, so a `cnf` claim — the
// client certificate's thumbprint of RFC 8705 §3 — is not checked here. A
// server that requires the binding asks for client certificates during the
// handshake and compares the request's certificate with Principal.Claims
// after the token verifies.
type HMACConfig struct {
	// Secret is the shared HMAC key. It must be at least 32 bytes, the size
	// of the hash output RFC 7518 §3.2 sets as the floor for HS256: shorter,
	// and the security of the whole thing rests on guessing difficulty this
	// package cannot restore. Only the length is checked: draw it from
	// crypto/rand, never from a password, however long (RFC 8725 §3.5).
	// [NewHMACVerifier] copies it, so the caller may zero its own slice
	// afterwards.
	Secret []byte

	// Previous are retired secrets still accepted while a rotation is under
	// way: tokens signed before the issuer switched to Secret keep verifying
	// until they expire, so a rotation needs no flag day. They are tried
	// after Secret, in order, and each obeys Secret's 32-byte floor and is
	// copied the same way. Remove one once the longest-lived token it could
	// have signed has expired; until then it is as good as the current key.
	Previous [][]byte

	// Audience, when set, is the `aud` claim a token must carry. Left empty,
	// the verifier is in no audience: a token without `aud` is accepted, and
	// one that carries `aud` is refused (RFC 7519 §4.1.3), since it was
	// minted for a service this verifier cannot claim to be.
	Audience string

	// Issuer, when set, is the `iss` claim a token must carry.
	Issuer string

	// TenantClaim names the claim holding the security principal — often
	// "tenant" or "org". Empty means [Principal.Tenant] stays empty, and any
	// row-level-security decision downstream has nothing to key on.
	TenantClaim string

	// Leeway absorbs clock skew between whoever signed the token and this
	// machine. Zero means none, which is correct and occasionally brutal: two
	// machines a second apart will reject each other's freshly minted tokens.
	// A minute is the usual answer; more than a few minutes means an expiry is
	// no longer an expiry. A negative value is an error.
	Leeway time.Duration

	// MaxTokenBytes bounds what will be parsed at all. Zero means 8 KiB; a
	// negative value is an error. A token is presented by whoever dialled the
	// socket, so its size is theirs to choose until something says otherwise.
	MaxTokenBytes int

	// Now is the clock, for tests. Nil means [time.Now].
	Now func() time.Time
}

// HMACVerifier verifies HS256 tokens against a shared secret.
//
// It is safe for concurrent use.
type HMACVerifier struct {
	cfg HMACConfig

	// macs recycles keyed HMAC states across verifications, one pool per
	// accepted key: macs[0] is Secret, the rest are Previous in order. Reset
	// restores the keyed initial state without re-deriving it from the key,
	// where hmac.New re-hashes the key pads and builds two fresh digest
	// states on every call. The keys are fixed for the life of the verifier,
	// which is what makes pooling the keyed state sound. Each New is set at
	// construction so there is exactly one place a mac is built.
	macs []*sync.Pool
}

// String prints the configuration with its keys hidden: %v and %+v on a
// struct print every field, and a secret that reaches a log is a key anyone
// reading the log can sign with. The lengths stay, which is what a
// misconfiguration report needs.
//
// The keys stay plain byte slices, as in every Go HMAC API, so the hiding
// holds where fmt calls a method and stops where it does not: a config kept
// by value in an unexported field of the caller's struct is printed field by
// field, the keys among them; a config under %w is printed field by field
// whether passed alone, by pointer or as an exported field of a struct, and
// under %p whether passed alone or as an exported field; an [HMACVerifier],
// which holds its config in such a field, is printed so wherever a config is
// (a *HMACVerifier under %p prints its address). A pointer to a config in an unexported field
// prints as an address under %v, but %s, %q, %t and %e still print what it
// points to. Keep the config out of the struct that is printed, or build it
// where it is used.
func (c HMACConfig) String() string {
	return fmt.Sprintf("web.HMACConfig{Secret: <redacted, %d bytes>, Previous: <redacted, %d keys>, Audience: %q, Issuer: %q, TenantClaim: %q, Leeway: %v, MaxTokenBytes: %d}",
		len(c.Secret), len(c.Previous), c.Audience, c.Issuer, c.TenantClaim, c.Leeway, c.MaxTokenBytes)
}

// GoString prints as String does, for the code that calls it directly: fmt
// itself goes through Format.
func (c HMACConfig) GoString() string { return c.String() }

// Format prints as String does under every verb fmt gives to a method:
// String is called for v, s, x, X and q only, and %d or %t would print the
// struct field by field. fmt gives none to %p, nor to %w on a value that is
// no error: it prints the operand itself, secret included. See String.
func (c HMACConfig) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// LogValue gives slog the printed form, keys hidden. Without it the JSON
// handler marshals the exported fields, and fails on the Now function among
// them: it writes an error where the configuration should be.
func (c HMACConfig) LogValue() slog.Value { return slog.StringValue(c.String()) }

// String prints the verifier's configuration, keys hidden (see
// [HMACConfig.String]). It takes the value, as GoString and Format do, so
// that a verifier copied out of its pointer, or held by value in a struct's
// exported field, hides its keys too.
func (v HMACVerifier) String() string { return "web.HMACVerifier{" + v.cfg.String() + "}" }

// GoString prints as String does, for the code that calls it directly: fmt
// itself goes through Format.
func (v HMACVerifier) GoString() string { return v.String() }

// Format prints as String does under every verb fmt gives to a method:
// String is called for v, s, x, X and q only, and %d or %t would print the
// struct field by field. fmt gives none to %w on a value that is no error:
// it prints the operand itself, keys included. See HMACConfig.String.
func (v HMACVerifier) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, v.String()) }

// NewHMACVerifier builds a verifier, refusing a configuration that cannot be
// safe rather than accepting it and being unsafe quietly.
func NewHMACVerifier(cfg HMACConfig) (*HMACVerifier, error) {
	if len(cfg.Secret) < 32 {
		return nil, fmt.Errorf("web: the HMAC secret is %d bytes; HS256 needs at least 32, and a shorter one is guessable in a way no amount of care here can fix", len(cfg.Secret))
	}
	for i, old := range cfg.Previous {
		if len(old) < 32 {
			return nil, fmt.Errorf("web: previous HMAC secret %d is %d bytes; HS256 needs at least 32 for a retired key as much as for the current one", i, len(old))
		}
	}
	if cfg.MaxTokenBytes < 0 {
		return nil, fmt.Errorf("web: HMACConfig.MaxTokenBytes %d is negative — zero means 8 KiB", cfg.MaxTokenBytes)
	}
	if cfg.Leeway < 0 {
		return nil, fmt.Errorf("web: HMACConfig.Leeway %v is negative — zero means none", cfg.Leeway)
	}
	if cfg.MaxTokenBytes == 0 {
		cfg.MaxTokenBytes = 8 << 10
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	// Copied, not referenced: a pool's New re-reads its key whenever a GC
	// has emptied the pool, so a caller that zeroes or reuses its slice after
	// construction would otherwise change the key under live verifications.
	cfg.Secret = bytes.Clone(cfg.Secret)
	prev := make([][]byte, len(cfg.Previous))
	for i, old := range cfg.Previous {
		prev[i] = bytes.Clone(old)
	}
	cfg.Previous = prev
	v := &HMACVerifier{cfg: cfg, macs: make([]*sync.Pool, 0, 1+len(prev))}
	for _, key := range append([][]byte{cfg.Secret}, prev...) {
		v.macs = append(v.macs, &sync.Pool{New: func() any { return hmac.New(sha256.New, key) }})
	}
	return v, nil
}

// headerString reads the header parameter name as a JSON string, "" when it
// is absent. The header is decoded into a map, not a struct: encoding/json
// matches struct fields without regard to case, so a struct read "ALG" as
// `alg`, where RFC 7515 §4 makes "ALG" an unknown parameter to ignore and
// RFC 7519 §7.3 compares member names exactly. A duplicate name keeps its
// last value, the choice RFC 7515 §4 allows a parser.
func headerString(hdr map[string]json.RawMessage, name string) (string, bool) {
	raw, present := hdr[name]
	if !present {
		return "", true
	}
	var s string
	return s, json.Unmarshal(raw, &s) == nil
}

// Verify checks a token and returns who it is from.
//
// The order of the checks is part of the design: the signature is verified
// **before** any claim is read. A verifier that reads `exp` first has parsed
// attacker-controlled JSON and made a decision on it before establishing that
// the attacker could not have written it.
func (v *HMACVerifier) Verify(token string) (Principal, error) {
	t, err := parseJWT(token, v.cfg.MaxTokenBytes, func(alg string) error {
		// The algorithm is checked against a constant, never used to
		// *choose* anything. `alg: none` is refused by the same comparison
		// that refuses RS256, which is what makes both impossible rather
		// than one of them remembered.
		if alg != "HS256" {
			return fmt.Errorf("%w: %q, and this verifier accepts only HS256", ErrTokenAlgorithm, alg)
		}
		return nil
	})
	if err != nil {
		return Principal{}, err
	}
	if !v.signedByAnyKey(t.signed, t.sig) {
		return Principal{}, ErrTokenSignature
	}
	// Only now is the payload worth reading.
	claims, err := readClaims(t.payload)
	if err != nil {
		return Principal{}, err
	}
	return v.rules().principalFrom(claims)
}

// rules are the claim checks of the configuration.
func (v *HMACVerifier) rules() claimRules {
	return claimRules{audience: v.cfg.Audience, issuer: v.cfg.Issuer, tenantClaim: v.cfg.TenantClaim, leeway: v.cfg.Leeway, now: v.cfg.Now}
}

// jwt is a token split, its header read and its signature decoded, before
// anything is verified.
type jwt struct {
	signed  string // the header and payload segments, what the signature covers
	payload string // the payload segment, still encoded
	sig     []byte
	alg     string
	kid     string // "" when the header names none
}

// parseJWT splits a compact JWS and reads its header. accept is asked about
// the header's alg as soon as it is read, before the rest of the header is
// judged, so a verifier refuses an algorithm it does not expect first.
func parseJWT(token string, maxBytes int, accept func(alg string) error) (jwt, error) {
	if len(token) > maxBytes {
		return jwt{}, fmt.Errorf("%w: %d bytes, over the %d-byte limit", ErrTokenMalformed, len(token), maxBytes)
	}
	// One spelling per token. The decoder skips CR and LF and, unless
	// strict, ignores non-zero padding bits, so without this a single valid
	// token has many string forms that all verify — and a revocation list,
	// a replay cache or a rate limit keyed on the string is bypassed by
	// re-spelling it. Every byte must be base64url or a separator, and the
	// decodes below are Strict.
	for i := range len(token) {
		if !isTokenByte(token[i]) {
			return jwt{}, fmt.Errorf("%w: byte %d is outside the base64url alphabet", ErrTokenMalformed, i)
		}
	}

	// Exactly three segments. Two is an unsigned token; four is something else
	// entirely — a JWE, or a forgery hoping a splitter takes the first three.
	first := strings.IndexByte(token, '.')
	last := strings.LastIndexByte(token, '.')
	if first <= 0 || last <= first || last == len(token)-1 {
		return jwt{}, fmt.Errorf("%w: expected three segments", ErrTokenMalformed)
	}
	if strings.IndexByte(token[first+1:last], '.') >= 0 {
		return jwt{}, fmt.Errorf("%w: expected three segments", ErrTokenMalformed)
	}
	t := jwt{signed: token[:last], payload: token[first+1 : last]}

	headerJSON, err := jwtEncoding.DecodeString(token[:first])
	if err != nil {
		return jwt{}, fmt.Errorf("%w: the header is not base64url", ErrTokenMalformed)
	}
	// RFC 8725 §3.7: the JSON of a token is UTF-8 and nothing else, where
	// encoding/json would quietly turn an invalid sequence into U+FFFD.
	if !utf8.Valid(headerJSON) {
		return jwt{}, fmt.Errorf("%w: the header is not UTF-8", ErrTokenMalformed)
	}
	// The parameters read are alg, typ, crit and kid. kid only ever picks
	// among the keys the caller configured (see [PublicKeyConfig.Keys]):
	// a verifier that let it name a file, a URL or a query would be talked
	// into using the attacker's key (RFC 8725 §3.10).
	var hdr map[string]json.RawMessage
	if err := json.Unmarshal(headerJSON, &hdr); err != nil {
		return jwt{}, fmt.Errorf("%w: the header is not a JSON object", ErrTokenMalformed)
	}
	alg, okAlg := headerString(hdr, "alg")
	typ, okTyp := headerString(hdr, "typ")
	kid, okKid := headerString(hdr, "kid")
	if !okAlg || !okTyp || !okKid {
		return jwt{}, fmt.Errorf("%w: alg, typ or kid is not a string", ErrTokenMalformed)
	}
	if err := accept(alg); err != nil {
		return jwt{}, err
	}
	t.alg, t.kid = alg, kid
	// Case-insensitive on purpose: typ is a media type, and RFC 7515 §4.1.9
	// makes its comparison case-insensitive and reads a value without a '/'
	// as if "application/" preceded it, so "JWT", "jwt" and
	// "application/jwt" are one type; RFC 7519 §5.1 only RECOMMENDS the
	// uppercase short spelling.
	if typ != "" && !strings.EqualFold(typ, "JWT") && !strings.EqualFold(typ, "application/jwt") {
		return jwt{}, fmt.Errorf("%w: type %q", ErrTokenMalformed, typ)
	}
	// crit is read only to be refused. RFC 7515 §4.1.11: a verifier MUST
	// reject a token whose crit lists an extension it does not implement —
	// and this verifier implements none, so any crit at all, null and the
	// empty list included, means the token demands semantics that will not
	// be enforced here.
	if _, present := hdr["crit"]; present {
		return jwt{}, fmt.Errorf("%w: the header carries crit, and this verifier implements no extension it could name (RFC 7515 §4.1.11)", ErrTokenMalformed)
	}

	t.sig, err = jwtEncoding.DecodeString(token[last+1:])
	if err != nil {
		return jwt{}, fmt.Errorf("%w: the signature is not base64url", ErrTokenMalformed)
	}
	return t, nil
}

// readClaims decodes a payload segment whose signature has verified.
func readClaims(payload string) (map[string]any, error) {
	payloadJSON, err := jwtEncoding.DecodeString(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: the payload is not base64url", ErrTokenMalformed)
	}
	if !utf8.Valid(payloadJSON) {
		return nil, fmt.Errorf("%w: the payload is not UTF-8", ErrTokenMalformed)
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return nil, fmt.Errorf("%w: the payload is not JSON", ErrTokenMalformed)
	}
	return claims, nil
}

// jwtEncoding is base64url without padding, strict about the trailing bits:
// the lenient decoder maps several spellings of the last character to the
// same bytes.
var jwtEncoding = base64.RawURLEncoding.Strict()

func isTokenByte(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' ||
		c == '-' || c == '_' || c == '.'
}

// signedByAnyKey reports whether sig is the HS256 of signed under the current
// secret or one of the previous ones. The current key is tried first, so a
// verifier with no rotation in progress does the one HMAC it always did.
func (v *HMACVerifier) signedByAnyKey(signed string, sig []byte) bool {
	var buf [sha256.Size]byte
	for _, pool := range v.macs {
		mac := pool.Get().(hash.Hash)
		mac.Reset() // a no-op on a fresh mac, and what makes a recycled one fresh
		mac.Write([]byte(signed))
		digest := mac.Sum(buf[:0])
		pool.Put(mac)
		// hmac.Equal, not bytes.Equal: a comparison that returns early tells
		// an attacker how many bytes were right, one request at a time.
		if hmac.Equal(sig, digest) {
			return true
		}
	}
	return false
}

// claimRules are the claim checks every verifier of this package applies
// once a signature has verified: the fields of the same names in
// [HMACConfig] and [PublicKeyConfig].
type claimRules struct {
	audience, issuer, tenantClaim string
	leeway                        time.Duration
	now                           func() time.Time
}

func (r claimRules) principalFrom(claims map[string]any) (Principal, error) {
	now := r.now()

	// An expiry is required. A signed token with no `exp` is a credential that
	// never stops working, and accepting one because the standard calls the
	// claim optional is how a leaked token stays useful for years.
	exp, ok := numericDate(claims["exp"])
	if !ok {
		return Principal{}, fmt.Errorf("%w: no usable exp claim, and a token that never expires is not one this package will believe", ErrTokenClaims)
	}
	// RFC 7519 §4.1.4: exp is the time "on or after which" the token is
	// refused — the instant itself is already too late.
	if !now.Before(exp.Add(r.leeway)) {
		return Principal{}, fmt.Errorf("%w: expired at %s", ErrTokenExpired, exp.UTC().Format(time.RFC3339))
	}
	// nbf and iat are optional, but one that is present and unreadable is
	// refused rather than skipped: skipping it accepted a token its issuer
	// meant to be not yet valid.
	nbf, ok := numericDate(claims["nbf"])
	if _, present := claims["nbf"]; present && !ok {
		return Principal{}, fmt.Errorf("%w: unusable nbf claim", ErrTokenClaims)
	}
	if ok && now.Add(r.leeway).Before(nbf) {
		return Principal{}, fmt.Errorf("%w: not valid before %s", ErrTokenExpired, nbf.UTC().Format(time.RFC3339))
	}
	// An `iat` in the future is a clock problem or a forgery; either way it is
	// not a token to act on.
	iat, ok := numericDate(claims["iat"])
	if _, present := claims["iat"]; present && !ok {
		return Principal{}, fmt.Errorf("%w: unusable iat claim", ErrTokenClaims)
	}
	if ok && now.Add(r.leeway).Before(iat) {
		return Principal{}, fmt.Errorf("%w: issued in the future, at %s", ErrTokenClaims, iat.UTC().Format(time.RFC3339))
	}

	if r.issuer != "" {
		if iss, _ := claims["iss"].(string); iss != r.issuer {
			return Principal{}, fmt.Errorf("%w: issuer %q", ErrTokenClaims, iss)
		}
	}
	// RFC 7519 §4.1.3: a token that names its audience MUST be refused by a
	// recipient that is not in it — and a verifier with no Audience is in
	// no audience at all. Accepting it was accepting a token minted for
	// some other service that shares the secret.
	if r.audience == "" {
		if _, present := claims["aud"]; present {
			return Principal{}, fmt.Errorf("%w: the token names an audience, and this verifier was given none to be part of", ErrTokenClaims)
		}
	} else if !audienceContains(claims["aud"], r.audience) {
		return Principal{}, fmt.Errorf("%w: audience does not include %q", ErrTokenClaims, r.audience)
	}

	p := Principal{ExpiresAt: exp, Claims: claims}
	// sub is optional, a StringOrURI when present (RFC 7519 §4.1.2): another
	// type is refused as nbf's is, not read as a token with no subject.
	if v, present := claims["sub"]; present {
		sub, ok := v.(string)
		if !ok {
			return Principal{}, fmt.Errorf("%w: unusable sub claim", ErrTokenClaims)
		}
		p.Subject = sub
	}
	if s, ok := claims["scope"].(string); ok && s != "" {
		p.Scopes = strings.Fields(s)
	}
	if r.tenantClaim != "" {
		p.Tenant, _ = claims[r.tenantClaim].(string)
		if p.Tenant == "" {
			return Principal{}, fmt.Errorf("%w: no %q claim, and this verifier was told that claim carries the security principal", ErrTokenClaims, r.tenantClaim)
		}
	}
	return p, nil
}

// minNumericDate and maxNumericDate bound what numericDate accepts.
const (
	minNumericDate = -(1 << 53)
	maxNumericDate = 1 << 53
)

// numericDate reads a JWT NumericDate. JSON gives it as a float64, and seconds
// since the Unix epoch is what the specification says it is — not
// milliseconds, which is the mistake that makes every token look valid until
// the year 56000.
func numericDate(v any) (time.Time, bool) {
	f, ok := v.(float64)
	// Bounded to ±2^53, where every float64 is an exact integer and the int64
	// conversion is defined on every platform; past it the result depends on
	// the CPU, and NaN fails every bound.
	if !ok || !(f >= minNumericDate && f <= maxNumericDate) {
		return time.Time{}, false
	}
	sec, frac := int64(f), f-float64(int64(f))
	return time.Unix(sec, int64(frac*float64(time.Second))), true
}

// audienceContains handles `aud` being either a string or an array of them,
// which the specification allows and which a verifier that assumes one shape
// gets wrong in the direction of accepting too much.
func audienceContains(v any, want string) bool {
	switch aud := v.(type) {
	case string:
		return aud == want
	case []any:
		for _, item := range aud {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

// CodeUnauthenticated is the diagnostic code for a request whose credentials
// were absent or rejected.
const CodeUnauthenticated = "Transport.Request.Unauthenticated"

// Bearer extracts the token from an Authorization header.
//
// The scheme is matched case-insensitively, as RFC 9110 §11.1 says, and
// spaces separate it from the token — one or more, the 1*SP of RFC 9110
// §11.4 and RFC 6750 §2.1, and nothing else: a tab, or a blank inside the
// token, is refused. The grammar is followed to the letter rather than
// creatively, because at an authentication boundary that is how two
// components agree about what the credential was.
func Bearer(r *http.Request) (string, diagnostics.Diagnostic, bool) {
	// Two Authorization fields is two credentials for one request: Get would
	// quietly authenticate on the first while another hop may pick the
	// other. Refused rather than resolved, the same stance the httpstream
	// transport takes on a Host/:authority disagreement.
	if len(r.Header.Values("Authorization")) > 1 {
		return "", unauthenticated("CredentialsDuplicated", nil), false
	}
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", unauthenticated("CredentialsMissing", nil), false
	}
	const prefix = "bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", unauthenticated("CredentialsNotBearer", nil), false
	}
	token := strings.TrimLeft(h[len(prefix):], " ")
	if token == "" || strings.ContainsAny(token, " \t") {
		return "", unauthenticated("CredentialsMalformed", nil), false
	}
	return token, diagnostics.Diagnostic{}, true
}

// Authenticate is [Bearer] followed by verification: the whole boundary in one
// call, returning a principal or the diagnostic that says why not.
//
// The diagnostic never carries the reason in a form a client can learn from.
// "Expired" and "wrong signature" are different errors internally — the caller
// gets them from err and can log them — but what goes back to the requester is
// one code, because telling an attacker which half of a forgery was right is
// telling them how to fix it.
//
// err is non-nil whenever no principal was established, so the usual
// `if err != nil` refuses. When the request carried no usable bearer token —
// absent, duplicated, another scheme, malformed — err is
// [ErrCredentialsMissing] and the verifier was not called; a route that
// admits anonymous callers tells that case apart with errors.Is. Any other
// error came from the verifier.
//
// The 401 the caller then writes must carry a challenge (RFC 9110 §11.6.1),
// and the diagnostic knows which one:
//
//	w.Header().Set("WWW-Authenticate", web.BearerChallenge("orders", d))
func Authenticate(r *http.Request, v Verifier) (Principal, diagnostics.Diagnostic, error) {
	token, d, ok := Bearer(r)
	if !ok {
		return Principal{}, d, ErrCredentialsMissing
	}
	p, err := v.Verify(token)
	if err != nil {
		return Principal{}, unauthenticated("CredentialsRejected", nil), err
	}
	return p, diagnostics.Diagnostic{}, nil
}

// BearerChallenge is the WWW-Authenticate value a 401 refusing d must carry,
// naming realm as the protection space the credentials are for.
//
// RFC 9110 §11.6.1 says a 401 without a challenge is not a 401 a client can
// act on: it has to learn the scheme somewhere. The challenge is the Bearer
// one of RFC 6750 §3, which requires at least one auth-param after the
// scheme; realm is that one, always present, so even a request that brought
// no token gets a complete challenge. In a token system the protection space
// is the audience the verifier checks — [HMACConfig.Audience] — and that is
// what realm should name.
//
// The error code follows the diagnostic's message: none when the request
// brought no token at all — absent, or under another scheme — because §3
// says a client that did not know it had to authenticate should get the
// scheme and nothing else; "invalid_request" when a token was there but
// unusable (malformed, or two of them); "invalid_token" when the verifier
// rejected it.
//
// The code says no more than the client can see for itself. Malformed is
// visible in its own request, rejected is the one word [Authenticate] already
// says; which half of a rejected token was wrong stays out, as everywhere
// else at this boundary. RFC 6750 §3.1 would rather see a 400 behind
// "invalid_request"; the status stays 401 because the request did lack
// valid credentials (RFC 9110 §15.5.2), and one status for every refusal of
// this stage is what the batch-shaped version relies on.
//
// A diagnostic that is not one of [Authenticate]'s gets the challenge without
// an error code: it is always a correct one.
//
// realm goes out as a quoted-string (RFC 9110 §5.6.4), a quote or a backslash
// escaped. BearerChallenge panics on an empty realm, which names no
// protection space, and on one holding a control character other than tab,
// which no quoted-string can carry: both are mistakes in the program, not in
// the request.
func BearerChallenge(realm string, d diagnostics.Diagnostic) string {
	if !ValidRealm(realm) {
		panic(fmt.Sprintf("web: BearerChallenge realm %q is empty or holds a control character", realm))
	}
	c := `Bearer realm="` + escapeQuoted(realm) + `"`
	switch d.MessageID {
	case "CredentialsDuplicated", "CredentialsMalformed":
		return c + `, error="invalid_request"`
	case "CredentialsRejected":
		return c + `, error="invalid_token"`
	}
	return c
}

// ValidRealm reports whether realm is one [BearerChallenge] accepts: not
// empty, and free of the control characters a quoted-string cannot carry
// (everything below space but tab, and DEL). A stage that builds challenges
// only when it refuses checks its realm with it up front, so a wrong one
// fails on the first call rather than on the first refusal.
func ValidRealm(realm string) bool {
	if realm == "" {
		return false
	}
	for i := range len(realm) {
		if c := realm[i]; (c < ' ' && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// escapeQuoted puts a backslash before each quote and backslash of s, the
// two characters a quoted-string must escape (RFC 9110 §5.6.4).
func escapeQuoted(s string) string {
	if !strings.ContainsAny(s, `"\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 2)
	for i := range len(s) {
		if s[i] == '"' || s[i] == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func unauthenticated(messageID string, args map[string]any) diagnostics.Diagnostic {
	return diagnostics.NewDiagnostic(diagnostics.SeverityError, CodeUnauthenticated, diagnostics.Path{}).
		WithMessage(messageID, args).
		WithOrigin(diagnostics.OriginProtocol)
}
