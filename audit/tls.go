package audit

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The certificate a contender serves: the chain it sends in its TLS
// handshake, read from a file the caller saved — what `openssl s_client
// -showcerts` printed, the text around the blocks included, or the PEM file
// the server is configured with. The audit never dials the server: like
// every other source, the reading is a file that can be seeded. The
// versions, suites and resumption it negotiates are read from the
// handshakes s_client printed, in tls_handshake.go.

// TLSChain is the chain as served, the leaf first.
type TLSChain struct {
	Path  string
	Certs []*x509.Certificate
}

// parseChain reads every CERTIFICATE block of b, in order, and skips the
// text between them. A file with none is an error: a chain that read as
// empty would pass every rule.
func parseChain(path string, b []byte) (*TLSChain, error) {
	c := &TLSChain{Path: path}
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue // a key, parameters: not the chain
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: certificate %d: %w", path, len(c.Certs)+1, err)
		}
		c.Certs = append(c.Certs, cert)
	}
	if len(c.Certs) == 0 {
		return nil, errors.New(path + ": no CERTIFICATE block")
	}
	return c, nil
}

// issued says whether child names parent as its issuer: the issuer's name,
// and its key when child says which. The signature is not asked: Go refuses
// to check a SHA-1 one, which an old root still carries.
func issued(parent, child *x509.Certificate) bool {
	return bytes.Equal(child.RawIssuer, parent.RawSubject) &&
		(len(child.AuthorityKeyId) == 0 || bytes.Equal(child.AuthorityKeyId, parent.SubjectKeyId))
}

// served are the certificates a client's path may go through: the leaf, and
// every intermediate after it. A certificate past the leaf that is its own
// issuer is a root sent along, which the client replaces with the one in its
// own store, so it is not judged.
func (c *TLSChain) served() []*x509.Certificate {
	out := c.Certs[:1:1]
	for _, cert := range c.Certs[1:] {
		if !issued(cert, cert) {
			out = append(out, cert)
		}
	}
	return out
}

// needed says whether every path through the chain as served takes the
// intermediate cert: it signs another certificate that no other valid one
// served signs. The last one served never is, a root sent after it aside:
// what stands above it is in the client's trust store, which may hold the
// same CA as a root — the case of a cross-certificate.
func (c *TLSChain) needed(cert *x509.Certificate, now time.Time) bool {
	if served := c.served(); cert == served[len(served)-1] {
		return false
	}
	return slices.ContainsFunc(c.Certs, func(child *x509.Certificate) bool {
		return child != cert && issued(cert, child) &&
			!slices.ContainsFunc(c.Certs, func(o *x509.Certificate) bool {
				return o != cert && o != child && issued(o, child) && !now.Before(o.NotBefore) && now.Before(o.NotAfter)
			})
	})
}

// describe names a served certificate: the leaf, or an intermediate.
func describe(i int, cert *x509.Certificate) string {
	if i == 0 {
		return fmt.Sprintf("the certificate %q", cert.Subject.CommonName)
	}
	return fmt.Sprintf("the intermediate certificate %q", cert.Subject.CommonName)
}

// certNames are the names of a certificate in a finding: the subject's, or the
// hosts it is for when its subject has none.
func certNames(cert *x509.Certificate) []string {
	if cert.Subject.CommonName != "" {
		return []string{cert.Subject.CommonName}
	}
	return distinct(cert.DNSNames)
}

// expiryMargin is how long before its end a certificate is reported: a
// renewal that fails gets a month to be noticed and done by hand.
const expiryMargin = 30 * 24 * time.Hour

// validity is the finding on a certificate named what, judged as a leaf,
// when it is not valid yet, has expired or is about to; false when it is
// neither.
func validity(what string, cert *x509.Certificate, now time.Time) (Finding, bool) {
	switch {
	case now.Before(cert.NotBefore):
		return Finding{
			Case:     "not valid yet",
			Names:    certNames(cert),
			Current:  fmt.Sprintf("%s is valid from %s only", what, cert.NotBefore.UTC().Format(time.DateOnly)),
			Proposed: "a certificate valid now: the host's clock, or the one it was issued with",
			Why:      "a client refuses a certificate before its validity starts, as it refuses one after it ends",
		}, true
	case !now.Before(cert.NotAfter):
		return Finding{
			Case:     "expired",
			Names:    certNames(cert),
			Current:  fmt.Sprintf("%s expired on %s", what, cert.NotAfter.UTC().Format(time.DateOnly)),
			Proposed: "a new certificate, and its renewal automated",
			Why:      "every client that checks it refuses the handshake: the service is down for them",
		}, true
	case cert.NotAfter.Sub(now) < expiryMargin:
		days := int(cert.NotAfter.Sub(now).Hours() / 24)
		return Finding{
			Case:     "about to expire",
			Names:    certNames(cert),
			Current:  fmt.Sprintf("%s expires on %s, in %d day(s)", what, cert.NotAfter.UTC().Format(time.DateOnly), days),
			Proposed: "renewed now, and its renewal automated with a margin of a month or more",
			Why:      "past that date every client that checks it refuses the handshake; a month is the time a failed renewal needs to be noticed and done by hand",
		}, true
	}
	return Finding{}, false
}

// init registers the rules on the served chain, in this order: when the
// leaf stops being valid, how strong its key is, whether the chain holds
// together. Each is one call, read on its own.
func init() {
	register := func(name, doc string, check func(*TLSChain, time.Time) []Finding) {
		Register(Rule{
			Name:  "tls/" + name,
			Needs: Selection{Components: {"app"}, Goals: {"security"}, Sources: {"config"}},
			Doc:   doc,
			Check: func(t *Target, _ Answers) []Finding {
				if t.TLSChain == nil {
					return nil
				}
				return check(t.TLSChain, t.Now)
			},
		})
	}

	register("cert-expiry", "https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5",
		func(c *TLSChain, now time.Time) []Finding {
			var out []Finding
			for i, cert := range c.served() {
				f, found := validity(describe(i, cert)+" of "+c.Path, cert, now)
				if !found {
					continue
				}
				if i > 0 {
					f.Why = "a client whose path goes through this intermediate refuses the handshake outside its validity"
					f.Proposed = "the intermediate the CA hands out today, or the chain without this one when no client needs it"
					if !c.needed(cert, now) {
						f.Verdict = VerdictUndetermined
						f.Why += "; one that trusts its CA as a root, or has another path to the leaf, never uses it, " +
							"and the audit does not see the clients' trust stores"
					}
				}
				out = append(out, f)
			}
			return out
		})

	register("cert-key", "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final",
		func(c *TLSChain, _ time.Time) []Finding {
			var out []Finding
			for i, cert := range c.served() {
				var weak string
				switch k := cert.PublicKey.(type) {
				case *rsa.PublicKey:
					if n := k.N.BitLen(); n < 2048 {
						weak = fmt.Sprintf("RSA %d", n)
					}
				case *ecdsa.PublicKey:
					if n := k.Curve.Params().BitSize; n < 256 {
						weak = "ECDSA " + k.Curve.Params().Name
					}
				}
				if weak == "" {
					continue
				}
				out = append(out, Finding{
					Case:     "a weak key",
					Names:    certNames(cert),
					Current:  fmt.Sprintf("%s of %s has a %s key", describe(i, cert), c.Path, weak),
					Proposed: "ECDSA P-256, or RSA 2048 at least",
					Why:      "below 112 bits of security a key is no longer approved (NIST SP 800-57), and clients and CAs refuse it",
				})
			}
			return out
		})

	register("cert-chain", "https://www.rfc-editor.org/rfc/rfc9846#section-4.5.1",
		func(c *TLSChain, _ time.Time) []Finding {
			var unchecked []Finding
			for i := 0; i+1 < len(c.Certs); i++ {
				cert, next := c.Certs[i], c.Certs[i+1]
				err := cert.CheckSignatureFrom(next)
				if _, insecure := errors.AsType[x509.InsecureAlgorithmError](err); insecure && issued(next, cert) {
					unchecked = append(unchecked, Finding{
						Case:  "a signature not checked",
						Names: slices.Concat(certNames(cert), certNames(next)),
						Current: fmt.Sprintf("in %s, certificate %d (%q) names certificate %d (%q) as its issuer, by a %s signature the audit does not check",
							c.Path, i+1, cert.Subject.CommonName, i+2, next.Subject.CommonName, cert.SignatureAlgorithm),
						Proposed: "a certificate signed with SHA-256 or better",
						Verdict:  VerdictUndetermined,
						Why: "SHA-1 and MD5 signatures can be forged, and a client that has to check one refuses the handshake; " +
							"one that trusts the certificate itself as a root never checks it",
					})
					continue
				}
				if err != nil {
					return []Finding{{
						Case:  "a broken chain",
						Names: slices.Concat(certNames(cert), certNames(next)),
						Current: fmt.Sprintf("in %s, certificate %d (%q) is not signed by certificate %d (%q): %v",
							c.Path, i+1, cert.Subject.CommonName, i+2, next.Subject.CommonName, err),
						Proposed: "the chain served in order, each certificate followed by its issuer's",
						Why:      "TLS 1.3 wants each certificate to certify the one before it; a client that cannot build the path refuses the handshake, or fetches what is missing and pays a round trip",
					}}
				}
			}
			return unchecked
		})
}
