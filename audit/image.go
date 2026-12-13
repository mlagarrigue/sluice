package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// What a registry holds beside an image: its signatures and its build
// provenance. Both are artifacts stored next to the image and pointing at
// its digest, found three ways — the OCI 1.1 Referrers API
// (/v2/<name>/referrers/<digest>) or, on a registry without it, the
// referrers tag schema (sha256-<hex>), and cosign's own tags,
// sha256-<hex>.sig and .att — plus BuildKit's attestation manifests,
// carried inside the image index itself. What an attestation states is read
// from its predicate type (image_attestation.go). The audit says whether
// there is a signature, not whether it verifies: a key, a certificate
// identity and a transparency log are a policy the reader holds, not a
// setting.

// ImageChain is what a registry says of an image's supply chain.
type ImageChain struct {
	Ref          string
	Digest       string
	Signatures   []string // how each signature was found
	Attestations []Attestation
}

// imageRef is an image reference cut into the registry's host, the
// repository and the tag or digest.
type imageRef struct {
	host, repo, ref string
}

// parseImageRef reads [host/]repo[:tag][@digest] as Docker does: a first
// component with a dot, a colon or named localhost is a registry; Docker
// Hub's single names live under library/.
func parseImageRef(s string) (imageRef, error) {
	r := imageRef{host: "registry-1.docker.io"}
	rest := s
	if i := strings.Index(rest, "/"); i > 0 {
		if first := rest[:i]; strings.ContainsAny(first, ".:") || first == "localhost" {
			rest = rest[i+1:]
			if first != "docker.io" && first != "index.docker.io" { // Docker Hub's other names
				r.host = first
			}
		}
	}
	name, digest, hasDigest := strings.Cut(rest, "@")
	tag := "latest"
	if i := strings.LastIndex(name, ":"); i >= 0 {
		name, tag = name[:i], name[i+1:]
	}
	if name == "" || strings.ContainsAny(name, " \t") {
		return r, fmt.Errorf("%q: not an image reference", s)
	}
	if r.host == "registry-1.docker.io" && !strings.Contains(name, "/") {
		name = "library/" + name
	}
	r.repo, r.ref = name, tag
	if hasDigest {
		if !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
			return r, fmt.Errorf("%q: a digest other than sha256", s)
		}
		r.ref = digest
	}
	return r, nil
}

// registry is a client of one registry's distribution API: anonymous,
// with the bearer token a registry hands out to anyone for a pull.
type registry struct {
	base   string
	client *http.Client
	token  string
}

// maxRegistryBody bounds what is read of any answer: manifests and
// indexes are a few kilobytes, a registry is not trusted to stop.
const maxRegistryBody = 4 << 20

func newRegistry(host string) *registry {
	scheme := "https"
	// Docker's own rule: a registry on the loopback is reached in clear.
	if h, _, err := net.SplitHostPort(host); (err == nil && (h == "localhost" || net.ParseIP(h).IsLoopback())) || host == "localhost" {
		scheme = "http"
	}
	return &registry{base: scheme + "://" + host, client: &http.Client{Timeout: 20 * time.Second}}
}

// get fetches a path, answering one bearer challenge on the way. It
// returns the status, the headers and the body, read to its bound.
func (r *registry) get(method, path string, accept ...string) (status int, header http.Header, body []byte, err error) {
	for attempt := 0; ; attempt++ {
		var req *http.Request
		if req, err = http.NewRequest(method, r.base+path, http.NoBody); err != nil { //nolint:noctx // bounded by the client's timeout
			return 0, nil, nil, err
		}
		for _, a := range accept {
			req.Header.Add("Accept", a)
		}
		if r.token != "" {
			req.Header.Set("Authorization", "Bearer "+r.token)
		}
		var resp *http.Response
		if resp, err = r.client.Do(req); err != nil {
			return 0, nil, nil, err
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, maxRegistryBody))
		_ = resp.Body.Close()
		if err != nil {
			return 0, nil, nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			if aerr := r.authenticate(resp.Header.Get("WWW-Authenticate")); aerr != nil {
				return 0, nil, nil, aerr
			}
			continue
		}
		return resp.StatusCode, resp.Header, body, nil
	}
}

// authenticate answers a Bearer challenge (RFC 6750 §3) by asking its
// realm for an anonymous token, as Docker does for a public pull.
func (r *registry) authenticate(challenge string) error {
	scheme, params, ok := strings.Cut(challenge, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return fmt.Errorf("the registry asks for %q, not an anonymous bearer token", scheme)
	}
	p := authParams(params)
	realm, err := url.Parse(p["realm"])
	if err != nil || (realm.Scheme != "https" && realm.Scheme != "http") {
		return fmt.Errorf("the registry's token realm %q is not a URL", p["realm"])
	}
	q := realm.Query()
	for _, k := range []string{"service", "scope"} {
		if p[k] != "" {
			q.Set(k, p[k])
		}
	}
	realm.RawQuery = q.Encode()
	resp, err := r.client.Get(realm.String()) //nolint:noctx // bounded by the client's timeout
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the token realm answered %s", resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRegistryBody)).Decode(&tok); err != nil {
		return fmt.Errorf("the token realm's answer: %w", err)
	}
	if r.token = tok.Token; r.token == "" {
		r.token = tok.AccessToken
	}
	if r.token == "" {
		return errors.New("the token realm handed no token")
	}
	return nil
}

// authParams reads a challenge's auth-params, key=value or key="value"
// separated by commas (RFC 9110 §11.2). Quoted commas stay in the value.
func authParams(s string) map[string]string {
	out := map[string]string{}
	for s != "" {
		s = strings.TrimLeft(s, " ,")
		key, rest, ok := strings.Cut(s, "=")
		if !ok {
			break
		}
		var value string
		if strings.HasPrefix(rest, `"`) {
			end := strings.Index(rest[1:], `"`)
			if end < 0 {
				break
			}
			value, s = rest[1:1+end], rest[2+end:]
		} else {
			value, s, _ = strings.Cut(rest, ",")
		}
		out[strings.ToLower(strings.TrimSpace(key))] = value
	}
	return out
}

// The media types a manifest is asked for in, the indexes first.
var manifestTypes = []string{
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.v2+json",
}

// index is what the audit reads of an image index or manifest.
type index struct {
	Manifests []descriptor `json:"manifests"`
}

// descriptor is what an index says of one of its manifests.
type descriptor struct {
	Digest       string            `json:"digest"`
	ArtifactType string            `json:"artifactType"`
	Annotations  map[string]string `json:"annotations"`
}

// maxReferrerPages bounds how many pages of referrers are followed: an
// image has a handful of them, and a registry is not trusted to stop.
const maxReferrerPages = 32

// referrers returns what refers to the image of that digest and where it
// was found: every page of the Referrers API or, on a registry without it,
// the index under the referrers tag. An error, a refusal or a rate limit is
// returned as an error: it says nothing of what refers to the image.
func (r *registry) referrers(repo, digest, tag string) (refs []descriptor, how string, err error) {
	path := "/v2/" + repo + "/referrers/" + digest
	for page := range maxReferrerPages {
		status, h, body, err := r.get(http.MethodGet, path, manifestTypes[0])
		if err != nil {
			return nil, "", err
		}
		if page == 0 && noSuchIndex(status) {
			refs, err = r.taggedReferrers(repo, tag)
			return refs, "referrers tag " + tag, err
		}
		if status != http.StatusOK {
			return nil, "", fmt.Errorf("the registry answered %d for the referrers", status)
		}
		var idx index
		if err := json.Unmarshal(body, &idx); err != nil {
			return nil, "", fmt.Errorf("the referrers: %w", err)
		}
		refs = append(refs, idx.Manifests...)
		next, err := nextLink(h)
		if err != nil {
			return nil, "", fmt.Errorf("the referrers: %w", err)
		}
		if next == "" {
			return refs, "referrer", nil
		}
		if path, err = r.resolve(path, next); err != nil {
			return nil, "", fmt.Errorf("the referrers: %w", err)
		}
	}
	return nil, "", fmt.Errorf("the referrers: more than %d pages", maxReferrerPages)
}

// taggedReferrers reads the referrers tag schema. The tag is asked for in
// every manifest type: some registries answer 400, not 404, for a tag that
// holds a type the request does not accept. A manifest that is no image
// index lists nothing, so it carries no referrer.
func (r *registry) taggedReferrers(repo, tag string) ([]descriptor, error) {
	status, _, body, err := r.get(http.MethodGet, "/v2/"+repo+"/manifests/"+tag, manifestTypes...)
	switch {
	case err != nil:
		return nil, err
	case noSuchIndex(status):
		return nil, nil
	case status != http.StatusOK:
		return nil, fmt.Errorf("the registry answered %d for the referrers tag", status)
	}
	var idx index
	if err := json.Unmarshal(body, &idx); err != nil {
		return nil, fmt.Errorf("the referrers tag: %w", err)
	}
	return idx.Manifests, nil
}

// noSuchIndex says whether a status is a registry's way of saying it has no
// index to give: 404, or the 400 and 406 of one that does not know the path
// or the type asked for. Any other failure leaves the question open.
func noSuchIndex(status int) bool {
	return status == http.StatusNotFound || status == http.StatusBadRequest || status == http.StatusNotAcceptable
}

// resolve turns a link a registry gave for path into the path and query to
// ask next. A link to another host is refused: the pull token is for this
// one.
func (r *registry) resolve(path, link string) (string, error) {
	at, err := url.Parse(r.base + path)
	if err != nil {
		return "", err
	}
	next, err := at.Parse(link)
	if err != nil {
		return "", fmt.Errorf("the next page: %w", err)
	}
	if next.Scheme != at.Scheme || next.Host != at.Host {
		return "", fmt.Errorf("the next page is on another host, %s://%s", next.Scheme, next.Host)
	}
	return next.RequestURI(), nil
}

// nextLink returns the target of the link whose relation is "next" in an
// answer's Link headers (RFC 8288 §3), empty when there is none. A header
// it cannot read is an error: the next page may be in it.
func nextLink(h http.Header) (string, error) {
	for _, s := range h.Values("Link") {
		for s = strings.Trim(s, " \t,"); s != ""; s = strings.TrimLeft(s, " \t,") {
			end := strings.IndexByte(s, '>')
			if s[0] != '<' || end < 2 {
				return "", fmt.Errorf("a Link header not read: %q", s)
			}
			target := s[1:end]
			s = s[end+1:]
			for s = strings.TrimLeft(s, " \t"); strings.HasPrefix(s, ";"); s = strings.TrimLeft(s, " \t") {
				var name, value string
				name, value, s = linkParam(s[1:])
				if strings.EqualFold(name, "rel") &&
					slices.ContainsFunc(strings.Fields(value), func(rel string) bool { return strings.EqualFold(rel, "next") }) {
					return target, nil
				}
			}
			if s != "" && s[0] != ',' {
				return "", fmt.Errorf("a Link header not read: %q", s)
			}
		}
	}
	return "", nil
}

// linkParam cuts one link parameter, name=value or name="value", from the
// front of s and returns what follows it. A quoted value keeps its commas
// and semicolons.
func linkParam(s string) (name, value, rest string) {
	end := strings.IndexAny(s, "=;,")
	if end < 0 {
		return strings.TrimSpace(s), "", ""
	}
	name = strings.TrimSpace(s[:end])
	if s[end] != '=' {
		return name, "", s[end:]
	}
	s = strings.TrimLeft(s[end+1:], " \t")
	if quoted, ok := strings.CutPrefix(s, `"`); ok {
		value, rest, _ = strings.Cut(quoted, `"`)
		return name, value, rest
	}
	if end = strings.IndexAny(s, ";,"); end < 0 {
		end = len(s)
	}
	return name, strings.TrimSpace(s[:end]), s[end:]
}

// openImage reads an image's signatures and provenance from its registry.
func openImage(ref string) (*ImageChain, error) {
	r, err := parseImageRef(ref)
	if err != nil {
		return nil, err
	}
	reg := newRegistry(r.host)
	status, h, body, err := reg.get(http.MethodGet, "/v2/"+r.repo+"/manifests/"+r.ref, manifestTypes...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ref, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%s: the registry answered %d for the manifest", ref, status)
	}
	sum := sha256.Sum256(body)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if strings.HasPrefix(r.ref, "sha256:") && r.ref != digest {
		return nil, fmt.Errorf("%s: the manifest served does not hash to the digest asked for", ref)
	}
	if d := h.Get("Docker-Content-Digest"); d != "" && d != digest {
		return nil, fmt.Errorf("%s: the registry says %s, the manifest hashes to %s", ref, d, digest)
	}
	c := &ImageChain{Ref: ref, Digest: digest}
	var top index
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, fmt.Errorf("%s: the manifest: %w", ref, err)
	}
	read := &attestationReader{reg: reg, repo: r.repo, chain: c}
	for i := range top.Manifests {
		if m := &top.Manifests[i]; m.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
			if err := read.read("BuildKit attestation manifest "+m.Digest, m, false); err != nil {
				return nil, fmt.Errorf("%s: %w", ref, err)
			}
		}
	}

	tagged := "sha256-" + strings.TrimPrefix(digest, "sha256:")
	refs, how, err := reg.referrers(r.repo, digest, tagged)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ref, err)
	}
	for i := range refs {
		m := &refs[i]
		found := how + " " + m.ArtifactType + " " + m.Digest
		switch classifyReferrer(m.ArtifactType) {
		case "signature":
			c.Signatures = append(c.Signatures, found)
		case "attestation":
			err = read.read(found, m, false)
		case "bundle":
			err = read.read(found, m, true)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ref, err)
		}
	}

	// cosign's tags, which every cosign release still writes by default. Every
	// manifest type is asked for, so only a 404 says a tag is not there.
	for _, t := range []struct{ method, suffix string }{{http.MethodHead, ".sig"}, {http.MethodGet, ".att"}} {
		status, _, body, err := reg.get(t.method, "/v2/"+r.repo+"/manifests/"+tagged+t.suffix, manifestTypes...)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ref, err)
		}
		found := "cosign tag " + tagged + t.suffix
		switch {
		case status == http.StatusNotFound:
		case status != http.StatusOK:
			return nil, fmt.Errorf("%s: the registry answered %d for the tag %s%s", ref, status, tagged, t.suffix)
		case t.suffix == ".sig":
			c.Signatures = append(c.Signatures, found)
		default:
			if err := read.manifest(found, body, false); err != nil {
				return nil, fmt.Errorf("%s: %w", ref, err)
			}
		}
	}
	return c, nil
}

// classifyReferrer says what an artifact pointing at the image is, by its
// artifactType: a signature (cosign, Notation), an attestation (in-toto,
// DSSE), a Sigstore bundle, which holds one or the other, or none of them.
// The type says nothing of the attestation's predicate, not even the
// in-toto one that names it (in-toto's envelope.md).
func classifyReferrer(artifactType string) string {
	switch {
	case strings.HasPrefix(artifactType, "application/vnd.dev.sigstore.bundle"):
		return "bundle"
	case artifactType == "application/vnd.dev.cosign.artifact.sig.v1+json",
		artifactType == "application/vnd.cncf.notary.signature":
		return "signature"
	case strings.HasPrefix(artifactType, "application/vnd.in-toto"),
		artifactType == "application/vnd.dsse.envelope.v1+json",
		artifactType == "application/vnd.docker.attestation.manifest.v1+json",
		artifactType == "application/vnd.dev.cosign.artifact.att.v1+json":
		return "attestation"
	}
	return ""
}

func init() {
	Register(Rule{
		Name:  "docker/image-signature",
		Needs: Selection{Components: {"docker"}, Goals: {"security"}, Sources: {"network"}},
		Doc:   "https://docs.sigstore.dev/cosign/signing/signing_with_containers/",
		Check: func(t *Target, _ Answers) []Finding {
			c := t.Image
			if c == nil || len(c.Signatures) > 0 {
				return nil
			}
			if unread := c.unread(true); len(unread) > 0 {
				return []Finding{{
					Case:     "a signature not known",
					Names:    imageNames(c.Ref),
					Current:  fmt.Sprintf("whether %s (%s) is signed is not known: %s", c.Ref, c.Digest, atMost(5, unread)),
					Proposed: "cosign tree " + c.Ref + ", or cosign verify with the identity expected",
					Verdict:  VerdictUndetermined,
					Why: "a Sigstore bundle holds a signature or an attestation, and what this one holds was not read: " +
						"a report that said \"no signature\" would be a guess",
				}}
			}
			return []Finding{{
				Case:    "no signature",
				Names:   imageNames(c.Ref),
				Current: fmt.Sprintf("%s (%s) has no signature in its registry: no referrer, no cosign tag", c.Ref, c.Digest),
				Proposed: "sign the image by its digest at the end of the build (cosign sign, or notation sign), " +
					"and check the signature where it is deployed",
				Why: "an image's tag can be moved by anyone who can push to the repository: without a " +
					"signature the machine that pulls it cannot tell the image that was built from one " +
					"put in its place",
			}}
		},
	})

	Register(Rule{
		Name:  "docker/image-provenance",
		Needs: Selection{Components: {"docker"}, Goals: {"security"}, Sources: {"network"}},
		Doc:   "https://slsa.dev/spec/v1.1/provenance",
		Check: func(t *Target, _ Answers) []Finding {
			c := t.Image
			if c == nil || slices.ContainsFunc(c.Attestations, func(a Attestation) bool { return a.provenance() }) {
				return nil
			}
			others := c.predicates()
			if unread := c.unread(false); len(unread) > 0 {
				current := fmt.Sprintf("whether %s (%s) has a provenance attestation is not known: %s", c.Ref, c.Digest, atMost(5, unread))
				if len(others) > 0 {
					current += "; the others are " + atMost(5, others)
				}
				return []Finding{{
					Case:     "a provenance not known",
					Names:    imageNames(c.Ref),
					Current:  current,
					Proposed: "cosign tree " + c.Ref + ", or docker buildx imagetools inspect " + c.Ref + " --format '{{json .Provenance}}'",
					Verdict:  VerdictUndetermined,
					Why: "an attestation is a provenance, an SBOM or any other statement, as its predicate type says: " +
						"one whose type was not read is neither a provenance nor its absence",
				}}
			}
			lacks := "no BuildKit attestation, no in-toto referrer, no cosign .att tag"
			if len(others) > 0 {
				lacks = "its attestations are " + atMost(5, others) + ", none a SLSA provenance"
			}
			return []Finding{{
				Case:     "no provenance",
				Names:    imageNames(c.Ref),
				Current:  fmt.Sprintf("%s (%s) has no provenance attestation in its registry: %s", c.Ref, c.Digest, lacks),
				Proposed: "docker buildx build --provenance=mode=max --sbom=true, or cosign attest with a SLSA predicate",
				Why: "provenance says which source, which builder and which steps made the image: without " +
					"it a signature proves who pushed the image, not what it was built from",
			}}
		},
	})
}
