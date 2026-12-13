package audit

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

// now is the instant the tests judge the chains at.
var now = time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)

// issue makes a certificate for cn valid until now + days, signed by
// parent's key (itself when parent is nil), and returns it as PEM with its
// key.
func issue(t *testing.T, cn string, days int, key crypto.Signer, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, string) {
	t.Helper()
	return issueAs(t, cn, days, parent == nil, key, parent, parentKey)
}

// issueAs is issue with the CA bit chosen: an intermediate is one.
func issueAs(t *testing.T, cn string, days int, isCA bool, key crypto.Signer, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, string) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func p256(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// tlsFindings audits the chain text, saved to a file, at now.
func tlsFindings(t *testing.T, chain string) map[string][]Finding {
	t.Helper()
	target, err := Open(Spec{TLSChain: seedFile(t, "chain.pem", chain), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Run(Selection{Components: {"app"}, Sources: {"config"}}, nil, target)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]Finding{}
	for i := range findings {
		f := &findings[i]
		if strings.HasPrefix(f.Rule, "tls/") {
			out[f.Rule] = append(out[f.Rule], *f)
		}
	}
	return out
}

// TestTheServedCertificateExpiry: seeded leaves at 10 days, at 90 days and
// expired; only the first and the last are reported, each with its date.
func TestTheServedCertificateExpiry(t *testing.T) {
	for _, tc := range []struct {
		days int
		want string
	}{{10, "in 10 day(s)"}, {90, ""}, {-2, "expired on"}} {
		_, leaf := issue(t, "study", tc.days, p256(t), nil, nil)
		got := tlsFindings(t, leaf)["tls/cert-expiry"]
		switch {
		case tc.want == "" && len(got) != 0:
			t.Errorf("%d days: %v, want nothing", tc.days, got)
		case tc.want != "" && (len(got) != 1 || !strings.Contains(got[0].Current, tc.want)):
			t.Errorf("%d days: %v, want one finding saying %q", tc.days, got, tc.want)
		}
	}
}

// TestTheServedCertificateKey: an RSA 1024 key is weak, RSA 2048 and
// ECDSA P-256 are not.
func TestTheServedCertificateKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  func() crypto.Signer
		weak bool
	}{
		{"RSA 1024", func() crypto.Signer { k, _ := rsa.GenerateKey(rand.Reader, 1024); return k }, true}, //nolint:gosec // G403: the weak key is the seed
		{"RSA 2048", func() crypto.Signer { k, _ := rsa.GenerateKey(rand.Reader, 2048); return k }, false},
		{"ECDSA P-256", func() crypto.Signer { return p256(t) }, false},
	} {
		key := tc.key()
		if key == nil {
			t.Fatalf("%s: no key", tc.name)
		}
		_, leaf := issue(t, "study", 90, key, nil, nil)
		if got := tlsFindings(t, leaf)["tls/cert-key"]; (len(got) == 1) != tc.weak {
			t.Errorf("%s: %v, weak %v", tc.name, got, tc.weak)
		}
	}
}

// TestTheServedChain: what openssl s_client -showcerts prints — text
// around the blocks — reads as the PEM it holds; a leaf followed by its
// issuer holds together, a leaf followed by another CA does not.
func TestTheServedChain(t *testing.T) {
	caKey, otherKey, leafKey := p256(t), p256(t), p256(t)
	ca, caPEM := issue(t, "study CA", 365, caKey, nil, nil)
	_, otherPEM := issue(t, "other CA", 365, otherKey, nil, nil)
	_, leafPEM := issue(t, "study", 90, leafKey, ca, caKey)
	transcript := "CONNECTED(00000003)\n---\nCertificate chain\n 0 s:CN = study\n   i:CN = study CA\n" +
		leafPEM + " 1 s:CN = study CA\n   i:CN = study CA\n" + caPEM + "---\nServer certificate\nsubject=CN = study\n"
	if got := tlsFindings(t, transcript); len(got) != 0 {
		t.Errorf("a leaf and its issuer, in a transcript: %v, want nothing", got)
	}
	got := tlsFindings(t, leafPEM+otherPEM)["tls/cert-chain"]
	if len(got) != 1 || !strings.Contains(got[0].Current, `certificate 1 ("study") is not signed by certificate 2 ("other CA")`) {
		t.Errorf("a leaf and a CA that did not sign it: %v", got)
	}
	if _, err := Open(Spec{TLSChain: seedFile(t, "empty.pem", "no block here\n")}); err == nil {
		t.Error("a file with no certificate opened")
	}
	names := []string{}
	for _, r := range rules {
		if strings.HasPrefix(r.Name, "tls/") {
			names = append(names, r.Name)
		}
	}
	if !slices.Equal(names, []string{
		"tls/cert-expiry", "tls/cert-key", "tls/cert-chain",
		"tls/legacy-version", "tls/version-in-comparison", "tls/weak-cipher", "tls/resumption-off", "tls/resumption-in-comparison",
	}) {
		t.Errorf("tls rules registered %v", names)
	}
}

// TestAnIntermediateIsJudgedLikeTheLeaf: a client builds its path through
// every certificate served, so an intermediate that is expired, about to
// expire or weakly keyed breaks the service as the leaf would; the root a
// server may send along is the client's own to trust, and is not judged.
func TestAnIntermediateIsJudgedLikeTheLeaf(t *testing.T) {
	rootKey, midKey, leafKey := p256(t), p256(t), p256(t)
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: the weak key is the seed
	if err != nil {
		t.Fatal(err)
	}
	root, rootPEM := issue(t, "study root", -2, rootKey, nil, nil)
	for _, tc := range []struct {
		name, rule, want string
		days             int
		key              crypto.Signer
	}{
		{"expired", "tls/cert-expiry", `the intermediate certificate "study CA" of`, -2, midKey},
		{"about to expire", "tls/cert-expiry", "in 10 day(s)", 10, midKey},
		{"weak key", "tls/cert-key", `the intermediate certificate "study CA" of`, 90, weakKey},
	} {
		mid, midPEM := issueAs(t, "study CA", tc.days, true, tc.key, root, rootKey)
		_, leafPEM := issue(t, "study", 90, leafKey, mid, tc.key)
		got := tlsFindings(t, leafPEM+midPEM)[tc.rule]
		if len(got) != 1 || !strings.Contains(got[0].Current, tc.want) {
			t.Errorf("%s: %v, want one finding saying %q", tc.name, got, tc.want)
		}
	}
	// The expired self-signed root sent along with a sound chain is not judged.
	mid, midPEM := issueAs(t, "study CA", 90, true, midKey, root, rootKey)
	_, leafPEM := issue(t, "study", 90, leafKey, mid, midKey)
	if got := tlsFindings(t, leafPEM+midPEM+rootPEM); len(got) != 0 {
		t.Errorf("a sound chain and its expired root: %v", got)
	}
}

// certOf issues a certificate for cn from template options: from and to in
// days around now, signed by parent's key, itself when parent is nil.
func certOf(t *testing.T, cn string, from, to int, isCA bool, alg x509.SignatureAlgorithm, key crypto.Signer, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, string) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.AddDate(0, 0, from),
		NotAfter:              now.AddDate(0, 0, to),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		SignatureAlgorithm:    alg,
		DNSNames:              []string{"study.test"},
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestAnExpiredIntermediateIsJudgedByThePathsLeft: a new root cross-signed
// by an old one is sent last for the clients that trust only the old; once
// the cross-certificate expires, a client that trusts the new root still
// verifies the leaf. The audit says what expired and for whom, and leaves
// undetermined what it cannot see: the client's trust store. An expired
// intermediate that alone signs the leaf, in the middle of the chain, has
// no such way round.
func TestAnExpiredIntermediateIsJudgedByThePathsLeft(t *testing.T) {
	oldKey, rootKey, midKey, leafKey := p256(t), p256(t), p256(t), p256(t)
	old, _ := certOf(t, "old root", -900, -30, true, 0, oldKey, nil, nil)
	root, _ := certOf(t, "new root", -900, 3000, true, 0, rootKey, nil, nil)
	cross, crossPEM := certOf(t, "new root", -900, -45, true, 0, rootKey, old, oldKey)
	mid, midPEM := certOf(t, "mid", -90, 900, true, 0, midKey, root, rootKey)
	_, gonePEM := certOf(t, "mid", -90, -5, true, 0, midKey, root, rootKey)
	leaf, leafPEM := certOf(t, "leaf", -9, 80, false, 0, leafKey, mid, midKey)
	_, strayPEM := certOf(t, "stray", -90, -5, true, 0, p256(t), old, oldKey)
	_, oldPEM := certOf(t, "old root", -900, -30, true, 0, oldKey, nil, nil)
	_, goneTooPEM := certOf(t, "mid", -90, -9, true, 0, midKey, root, rootKey)
	_, futurePEM := certOf(t, "mid", 5, 900, true, 0, midKey, root, rootKey)

	roots, sent := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	sent.AddCert(mid)
	sent.AddCert(cross)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: sent, CurrentTime: now}); err != nil {
		t.Fatalf("a client that trusts the new root refuses the chain: %v", err)
	}

	for _, c := range []struct {
		name, chain, cn, verdict string
	}{
		{"a cross-certificate sent last", leafPEM + midPEM + crossPEM, "new root", VerdictUndetermined},
		{"a certificate that signs no other", leafPEM + strayPEM + midPEM, "stray", VerdictUndetermined},
		{"the only intermediate, sent last", leafPEM + gonePEM, "mid", VerdictUndetermined},
		{"a renewed copy beside it", leafPEM + gonePEM + midPEM, "mid", VerdictUndetermined},
		{"a cross-certificate and its root sent", leafPEM + midPEM + crossPEM + oldPEM, "new root", VerdictUndetermined},
		{"the one way to the leaf", leafPEM + gonePEM + crossPEM, "mid", ""},
		{"an expired copy beside it", leafPEM + gonePEM + goneTooPEM + crossPEM, "mid", ""},
		{"a copy not valid yet beside it", leafPEM + gonePEM + futurePEM + crossPEM, "mid", ""},
	} {
		got := tlsFindings(t, c.chain)["tls/cert-expiry"]
		i := slices.IndexFunc(got, func(f Finding) bool {
			return strings.Contains(f.Current, `the intermediate certificate "`+c.cn+`" of`)
		})
		if i < 0 {
			t.Errorf("%s: %+v, want the expired intermediate named", c.name, got)
			continue
		}
		if got[i].Verdict != c.verdict {
			t.Errorf("%s: verdict %q, want %q", c.name, got[i].Verdict, c.verdict)
		}
		for _, f := range got {
			if strings.Contains(f.Why, "the service is down") {
				t.Errorf("%s: an intermediate said to take the service down: %s", c.name, f.Why)
			}
		}
	}
}

// TestARootIsKnownByItsNamesNotItsSignature: an old root signed with SHA-1
// is a root all the same: sent along and expired, it is not judged, though
// Go refuses to check its signature. A certificate of the same two names
// whose authority key is another's is a key rollover, and is judged.
func TestARootIsKnownByItsNamesNotItsSignature(t *testing.T) {
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	newKey, midKey, leafKey := p256(t), p256(t), p256(t)
	root, rootPEM := certOf(t, "study root", -900, -10, true, x509.SHA1WithRSA, rootKey, nil, nil)
	if root.CheckSignatureFrom(root) == nil {
		t.Fatal("the seeded root's signature is accepted, so it shows nothing")
	}
	mid, midPEM := certOf(t, "mid", -90, 900, true, x509.SHA256WithRSA, midKey, root, rootKey)
	_, leafPEM := certOf(t, "leaf", -9, 80, false, 0, leafKey, mid, midKey)
	if got := tlsFindings(t, leafPEM+midPEM+rootPEM); len(got) != 0 {
		t.Errorf("a sound chain and its expired SHA-1 root: %+v", got)
	}

	// The new key of the same name, certified by the old.
	rolled := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: root.Subject, NotBefore: now.AddDate(0, 0, -90), NotAfter: now.AddDate(0, 0, -5),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, AuthorityKeyId: root.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, rolled, root, newKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rolledPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if got := tlsFindings(t, leafPEM+midPEM+rolledPEM)["tls/cert-expiry"]; len(got) != 1 {
		t.Errorf("an expired rollover certificate: %+v, want it judged", got)
	}
}

// TestASignatureTheAuditCannotCheckIsNotDenied: Go verifies no SHA-1
// signature, so the audit cannot say the next certificate did not make it.
func TestASignatureTheAuditCannotCheckIsNotDenied(t *testing.T) {
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	midKey, leafKey := p256(t), p256(t)
	root, rootPEM := certOf(t, "study root", -900, 900, true, x509.SHA256WithRSA, rootKey, nil, nil)
	mid, midPEM := certOf(t, "mid", -90, 900, true, x509.SHA1WithRSA, midKey, root, rootKey)
	_, leafPEM := certOf(t, "leaf", -9, 80, false, 0, leafKey, mid, midKey)
	got := tlsFindings(t, leafPEM+midPEM+rootPEM)["tls/cert-chain"]
	if len(got) != 1 || got[0].Verdict != VerdictUndetermined || strings.Contains(got[0].Current, "not signed by") ||
		!strings.Contains(got[0].Current, "SHA1-RSA") {
		t.Errorf("a SHA-1 intermediate followed by its issuer: %+v", got)
	}
	// The names alone say that another CA did not sign it.
	_, otherPEM := certOf(t, "other root", -900, 900, true, 0, p256(t), nil, nil)
	got = tlsFindings(t, leafPEM+midPEM+otherPEM)["tls/cert-chain"]
	if len(got) != 1 || got[0].Verdict != "" || !strings.Contains(got[0].Current, "not signed by") {
		t.Errorf("a SHA-1 intermediate followed by another CA: %+v", got)
	}
}
