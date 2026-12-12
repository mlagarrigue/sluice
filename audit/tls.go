package audit

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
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

// served are the certificates a client's path goes through: the leaf, and
// every intermediate after it. A self-signed certificate past the leaf is
// a root sent along, which the client replaces with the one in its own
// store, so it is not judged.
func (c *TLSChain) served() []*x509.Certificate {
	out := c.Certs[:1:1]
	for _, cert := range c.Certs[1:] {
		if bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.CheckSignatureFrom(cert) == nil {
			continue
		}
		out = append(out, cert)
	}
	return out
}

// describe names a served certificate: the leaf, or an intermediate.
func describe(i int, cert *x509.Certificate) string {
	if i == 0 {
		return fmt.Sprintf("the certificate %q", cert.Subject.CommonName)
	}
	return fmt.Sprintf("the intermediate certificate %q", cert.Subject.CommonName)
}

// expiryMargin is how long before its end a certificate is reported: a
// renewal that fails gets a month to be noticed and done by hand.
const expiryMargin = 30 * 24 * time.Hour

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
				what := describe(i, cert)
				switch {
				case now.Before(cert.NotBefore):
					out = append(out, Finding{
						Current:  fmt.Sprintf("%s of %s is valid from %s only", what, c.Path, cert.NotBefore.UTC().Format(time.DateOnly)),
						Proposed: "a certificate valid now: the host's clock, or the one it was issued with",
						Why:      "a client refuses a certificate before its validity starts, as it refuses one after it ends",
					})
				case !now.Before(cert.NotAfter):
					out = append(out, Finding{
						Current:  fmt.Sprintf("%s of %s expired on %s", what, c.Path, cert.NotAfter.UTC().Format(time.DateOnly)),
						Proposed: "a new certificate, and its renewal automated",
						Why:      "every client that checks it refuses the handshake: the service is down for them",
					})
				case cert.NotAfter.Sub(now) < expiryMargin:
					days := int(cert.NotAfter.Sub(now).Hours() / 24)
					out = append(out, Finding{
						Current:  fmt.Sprintf("%s of %s expires on %s, in %d day(s)", what, c.Path, cert.NotAfter.UTC().Format(time.DateOnly), days),
						Proposed: "renewed now, and its renewal automated with a margin of a month or more",
						Why:      "past that date every client that checks it refuses the handshake; a month is the time a failed renewal needs to be noticed and done by hand",
					})
				}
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
					Current:  fmt.Sprintf("%s of %s has a %s key", describe(i, cert), c.Path, weak),
					Proposed: "ECDSA P-256, or RSA 2048 at least",
					Why:      "below 112 bits of security a key is no longer approved (NIST SP 800-57), and clients and CAs refuse it",
				})
			}
			return out
		})

	register("cert-chain", "https://www.rfc-editor.org/rfc/rfc9846#section-4.5.1",
		func(c *TLSChain, _ time.Time) []Finding {
			for i := 0; i+1 < len(c.Certs); i++ {
				if err := c.Certs[i].CheckSignatureFrom(c.Certs[i+1]); err != nil {
					return []Finding{{
						Current: fmt.Sprintf("in %s, certificate %d (%q) is not signed by certificate %d (%q): %v",
							c.Path, i+1, c.Certs[i].Subject.CommonName, i+2, c.Certs[i+1].Subject.CommonName, err),
						Proposed: "the chain served in order, each certificate followed by its issuer's",
						Why:      "TLS 1.3 wants each certificate to certify the one before it; a client that cannot build the path refuses the handshake, or fetches what is missing and pays a round trip",
					}}
				}
			}
			return nil
		})
}
