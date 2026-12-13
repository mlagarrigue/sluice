package audit

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// What an attestation stored beside an image says is named by its predicate
// type: a SLSA provenance, an SBOM, a vulnerability scan. It is written on
// the attestation's descriptor by BuildKit and cosign, on the referrer by
// the Sigstore bundle's clients, always optional, and in the in-toto
// statement itself, which is what decides:
// https://github.com/moby/buildkit/blob/master/docs/attestations/attestation-storage.md,
// https://github.com/sigstore/cosign/blob/main/specs/BUNDLE_SPEC.md,
// https://github.com/in-toto/attestation/blob/main/spec/v1/envelope.md.

const (
	slsaProvenance = "https://slsa.dev/provenance/"

	// cosignSignature is the predicate of a signature that cosign writes as
	// a Sigstore bundle: a statement that says nothing but "signed".
	cosignSignature = "https://sigstore.dev/cosign/sign/v1"

	// maxAttestations bounds the attestations looked at beside one image,
	// and the manifests that list them, each of which takes a request at
	// most: an index holds one such manifest per platform, each a few
	// attestations, and a registry is not trusted to stop.
	maxAttestations = 64
)

// Attestation is a statement stored beside an image.
type Attestation struct {
	Found     string // how it was found
	Predicate string // its predicate type, empty when it was not read
	Unread    string // why its predicate type was not read
	bundle    bool   // a Sigstore bundle, which may be a mere signature
}

// provenance says whether the attestation is a SLSA provenance.
func (a *Attestation) provenance() bool { return strings.HasPrefix(a.Predicate, slsaProvenance) }

// layers is what the audit reads of an attestation manifest.
type layers struct {
	Annotations map[string]string `json:"annotations"`
	Layers      []descriptor      `json:"layers"`
}

// readLayers reads an attestation manifest, false when it lists none.
func readLayers(body []byte) (m layers, ok bool) {
	err := json.Unmarshal(body, &m)
	return m, err == nil && len(m.Layers) > 0
}

// attestationReader reads the attestations beside one image.
type attestationReader struct {
	reg    *registry
	repo   string
	chain  *ImageChain
	proven bool // a provenance is known
	seen   int  // what counts towards maxAttestations
	rest   int  // where chain.Attestations says what the bound left out, from 1
}

// add records an attestation, as a signature when it is one.
func (r *attestationReader) add(a *Attestation) {
	if a.Predicate == cosignSignature {
		r.chain.Signatures = append(r.chain.Signatures, a.Found+" ("+a.Predicate+")")
		return
	}
	r.proven = r.proven || a.provenance()
	r.chain.Attestations = append(r.chain.Attestations, *a)
}

// ends says whether one more attestation, or manifest of some, is left
// alone: it would change nothing, a provenance being known and no signature
// looked for, or it is past the bound, which is then said once.
func (r *attestationReader) ends(bundle bool) bool {
	if r.proven && (!bundle || len(r.chain.Signatures) > 0) {
		return true
	}
	if r.seen < maxAttestations {
		r.seen++
		return false
	}
	if r.rest == 0 {
		r.add(&Attestation{Found: "the others", Unread: fmt.Sprintf("the audit reads %d attestations, and manifests of them, at most", maxAttestations)})
		r.rest = len(r.chain.Attestations)
	}
	rest := &r.chain.Attestations[r.rest-1]
	rest.bundle = rest.bundle || bundle
	return true
}

// descriptorDigest is the form of a digest (OCI image-spec, descriptor.md),
// which goes into a path.
var descriptorDigest = regexp.MustCompile(`^[a-z0-9]+(?:[+._-][a-z0-9]+)*:[a-zA-Z0-9=_-]+$`)

// fetch reads a manifest or a blob by its digest. unread says why the
// registry gave nothing to read; err is a registry that did not answer.
func (r *attestationReader) fetch(kind, digest string) (body []byte, unread string, err error) {
	if !descriptorDigest.MatchString(digest) {
		return nil, fmt.Sprintf("its digest is %q", digest), nil
	}
	accept := manifestTypes
	if kind == "blobs" {
		accept = nil
	}
	status, _, body, err := r.reg.get(http.MethodGet, "/v2/"+r.repo+"/"+kind+"/"+digest, accept...)
	if err == nil && status != http.StatusOK {
		unread = fmt.Sprintf("the registry answered %d for %s/%s", status, kind, digest)
	}
	return body, unread, err
}

// read records the attestations of the manifest a descriptor names.
func (r *attestationReader) read(found string, d *descriptor, bundle bool) error {
	if r.ends(bundle) {
		return nil
	}
	if bundle {
		if p := bundlePredicate(d.Annotations); p != "" {
			r.add(&Attestation{Found: found, Predicate: p, bundle: true})
			return nil
		}
	}
	body, unread, err := r.fetch("manifests", d.Digest)
	if err != nil {
		return err
	}
	if unread != "" {
		r.add(&Attestation{Found: found, Unread: unread, bundle: bundle})
		return nil
	}
	return r.manifest(found, body, bundle)
}

// manifest records the attestations of a manifest, one a layer.
func (r *attestationReader) manifest(found string, body []byte, bundle bool) error {
	m, ok := readLayers(body)
	if !ok {
		r.add(&Attestation{Found: found, Unread: "its manifest lists no attestation", bundle: bundle})
		return nil
	}
	for i := range m.Layers {
		if r.ends(bundle) {
			return nil
		}
		a := Attestation{Found: found, bundle: bundle}
		l := &m.Layers[i]
		a.Predicate = cmp.Or(l.Annotations["in-toto.io/predicate-type"], l.Annotations["predicateType"])
		if bundle && a.Predicate == "" {
			a.Predicate = bundlePredicate(m.Annotations)
		}
		if a.Predicate == "" {
			blob, unread, err := r.fetch("blobs", l.Digest)
			if err != nil {
				return err
			}
			if a.Unread = unread; unread == "" {
				if a.Predicate, err = statementPredicate(blob, 0); err != nil {
					a.Unread = err.Error()
				}
			}
		}
		r.add(&a)
	}
	return nil
}

// bundlePredicate returns what a Sigstore bundle's annotations say it
// holds, empty when they do not: they are optional.
func bundlePredicate(annotations map[string]string) string {
	if annotations["dev.sigstore.bundle.content"] == "message-signature" {
		return cosignSignature
	}
	return annotations["dev.sigstore.bundle.predicateType"]
}

// statementPredicate returns the predicate type of an in-toto statement:
// bare, as BuildKit stores it, in a DSSE envelope, as cosign does, or in a
// Sigstore bundle around that envelope. The body is read field by field, as
// far as the type: what follows may have been cut by the bound.
func statementPredicate(body []byte, depth int) (string, error) {
	unknown := errors.New("it is no in-toto statement, DSSE envelope or Sigstore bundle whose predicate type can be read")
	if depth > 2 {
		return "", unknown
	}
	d := json.NewDecoder(bytes.NewReader(body))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return "", unknown
	}
	for d.More() {
		name, err := d.Token()
		if err != nil {
			return "", unknown
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return "", unknown
		}
		var text string
		isText := json.Unmarshal(value, &text) == nil && text != ""
		switch {
		case name == "predicateType" && isText:
			return text, nil
		case name == "payload" && isText:
			// Standard or URL-safe base64 (DSSE, protocol.md).
			payload, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.NewReplacer("-", "+", "_", "/").Replace(text), "="))
			if err != nil {
				return "", unknown
			}
			return statementPredicate(payload, depth+1)
		case name == "dsseEnvelope":
			return statementPredicate(value, depth+1)
		case name == "messageSignature":
			return cosignSignature, nil
		}
	}
	return "", unknown
}

// unread returns the attestations whose predicate type was not read, those
// that may be a signature alone when bundles is set.
func (c *ImageChain) unread(bundles bool) []string {
	var out []string
	for i := range c.Attestations {
		if a := &c.Attestations[i]; a.Unread != "" && (a.bundle || !bundles) {
			out = append(out, a.Found+": "+a.Unread)
		}
	}
	return out
}

// predicates returns the predicate types read, each once.
func (c *ImageChain) predicates() []string {
	var out []string
	for i := range c.Attestations {
		if p := c.Attestations[i].Predicate; p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}
