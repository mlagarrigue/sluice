package audit

import (
	"encoding/base64"
	"fmt"
	"maps"
	"strings"
	"testing"
)

// TestAnAttestationIsReadForItsPredicate: an SBOM's attestation is no
// provenance, however it is stored; only the predicate type tells, and one
// that cannot be read leaves the question open.
func TestAnAttestationIsReadForItsPredicate(t *testing.T) {
	const (
		slsa   = "https://slsa.dev/provenance/v1"
		spdx   = "https://spdx.dev/Document"
		bundle = "application/vnd.dev.sigstore.bundle.v0.3+json"
		plain  = `{"schemaVersion": 2, "layers": []}`
	)
	statement := func(predicate string) string {
		return `{"_type": "https://in-toto.io/Statement/v1", "subject": [{"predicateType": "no"}], "predicateType": "` + predicate + `", "predicate": {}}`
	}
	envelope := func(predicate string) string {
		return `{"payloadType": "application/vnd.in-toto+json", "payload": "` +
			base64.StdEncoding.EncodeToString([]byte(statement(predicate))) + `", "signatures": []}`
	}
	// The payload of a DSSE envelope may be in URL-safe base64, which has two
	// characters of its own.
	urlSafe := `{"payload": "` + base64.URLEncoding.EncodeToString([]byte(statement(slsa+"?>?>?>"))) + `"}`
	if !strings.ContainsAny(urlSafe, "-_") {
		t.Fatalf("%s is standard base64 too", urlSafe)
	}
	// beside is a manifest of one layer, its blob and its annotation.
	beside := func(key, annotation, blob string) map[string]string {
		return map[string]string{
			"/v2/demo/app/manifests/" + key: `{"layers": [{"digest": "sha256:0b", "annotations": {` + annotation + `}}]}`,
			"/v2/demo/app/blobs/sha256:0b":  blob,
		}
	}
	att := func(annotation, blob string) map[string]string { return beside("DIGEST.att", annotation, blob) }
	referrer := func(artifactType, annotation string) string {
		return `{"manifests": [{"digest": "sha256:aa", "artifactType": "` + artifactType + `", "annotations": {` + annotation + `}}]}`
	}
	buildkit := `{"manifests": [{"digest": "sha256:aa", "annotations": {"vnd.docker.reference.type": "attestation-manifest"}}]}`

	const signed, unsigned = "", "has no signature"
	none, unknown := "none a SLSA provenance", "is not known"
	for _, c := range []struct {
		name, manifest, referrers string
		beside                    map[string]string
		signature, provenance     string // what each rule says, empty when silent
	}{
		{"BuildKit's provenance", buildkit, "", map[string]string{"/v2/demo/app/manifests/sha256:aa": slsaLayer}, unsigned, ""},
		{"BuildKit's SBOM alone", buildkit, "", beside("sha256:aa", `"in-toto.io/predicate-type": "`+spdx+`"`, ""), unsigned, none},
		{"BuildKit's provenance, not annotated", buildkit, "", beside("sha256:aa", "", statement(slsa)), unsigned, ""},
		{"BuildKit's SBOM, cut by the bound", buildkit, "", beside("sha256:aa", "", strings.TrimSuffix(statement(spdx), "}}")+`"x`), unsigned, none},
		{"BuildKit's manifest not served", buildkit, "", nil, unsigned, unknown},
		{"cosign's provenance, annotated", plain, "", att(`"predicateType": "`+slsa+`"`, ""), unsigned, ""},
		{"cosign's SBOM, annotated", plain, "", att(`"predicateType": "`+spdx+`"`, ""), unsigned, none},
		{"cosign's provenance, in its envelope", plain, "", att("", envelope(slsa)), unsigned, ""},
		{"cosign's SBOM, in its envelope", plain, "", att("", envelope(spdx)), unsigned, none},
		{"cosign's provenance, in URL-safe base64", plain, "", att("", urlSafe), unsigned, ""},
		{"an envelope cut short", plain, "", att("", envelope(slsa)[:80]), unsigned, unknown},
		{"another form of attestation", plain, "", att("", "PK"), unsigned, unknown},
		{"a tag that lists nothing", plain, "", map[string]string{"/v2/demo/app/manifests/DIGEST.att": "{}"}, unsigned, unknown},
		{"an in-toto referrer", plain, referrer("application/vnd.in-toto+json", ""), beside("sha256:aa", "", statement(slsa)), unsigned, ""},
		{"an SBOM whose media type says provenance", plain, referrer("application/vnd.in-toto.provenance+dsse", ""), beside("sha256:aa", "", envelope(spdx)), unsigned, none},
		{"a bundle annotated with an SBOM", plain, referrer(bundle, `"dev.sigstore.bundle.predicateType": "`+spdx+`"`), nil, unsigned, none},
		{"a bundle annotated as a signature", plain, referrer(bundle, `"dev.sigstore.bundle.predicateType": "`+cosignSignature+`"`), nil, signed, "no cosign .att tag"},
		{"a bundle of a message's signature", plain, referrer(bundle, ""), beside("sha256:aa", "", `{"mediaType": "x", "messageSignature": {}}`), signed, "no cosign .att tag"},
		{"a bundle of a provenance", plain, referrer(bundle, ""), beside("sha256:aa", "", `{"verificationMaterial": {"a": [1]}, "dsseEnvelope": `+envelope(slsa)+`}`), unsigned, ""},
		{
			"a signature's bundle after a provenance", plain,
			`{"manifests": [{"digest": "sha256:cc", "artifactType": "` + bundle + `", "annotations": {"dev.sigstore.bundle.predicateType": "` + slsa + `"}},
				{"digest": "sha256:aa", "artifactType": "` + bundle + `"}]}`,
			beside("sha256:aa", "", `{"dsseEnvelope": `+envelope(cosignSignature)+`}`), signed, "",
		},
		{"a bundle not served", plain, referrer(bundle, ""), nil, unknown, unknown},
		{"a digest that is a path", plain, strings.Replace(referrer(bundle, ""), "sha256:aa", "../../x", 1), map[string]string{"/v2/demo/app/manifests/../../x": slsaLayer}, unknown, unknown},
	} {
		var referrers *string
		if c.referrers != "" {
			referrers = &c.referrers
		}
		ref, _ := fakeRegistry(t, c.manifest, referrers, c.beside)
		said := imageSaid(t, ref)
		for rule, want := range map[string]string{"docker/image-signature": c.signature, "docker/image-provenance": c.provenance} {
			f := said[rule]
			if (f.Current == "") != (want == "") || !strings.Contains(f.Current, want) || (f.Verdict == VerdictUndetermined) != (want == unknown) {
				t.Errorf("%s: %s said %q %q, want %q", c.name, rule, f.Verdict, f.Current, want)
			}
			if want == none && !strings.Contains(f.Current, spdx) {
				t.Errorf("%s: %s said %q, want it to name %s", c.name, rule, f.Current, spdx)
			}
		}
	}
}

// TestAttestationsAreReadWithinABound: an index that names attestation
// manifests without end is read up to the bound, and the rest is said; the
// first provenance ends the reading.
func TestAttestationsAreReadWithinABound(t *testing.T) {
	var index []string
	served := map[string]string{}
	for i := range 2 * maxAttestations {
		digest := fmt.Sprintf("sha256:%02x", i)
		index = append(index, `{"digest": "`+digest+`", "annotations": {"vnd.docker.reference.type": "attestation-manifest"}}`)
		served["/v2/demo/app/manifests/"+digest] = strings.Replace(slsaLayer, "slsa.dev/provenance/v0.2", "spdx.dev/Document", 1)
	}
	manifest := `{"manifests": [` + strings.Join(index, ",") + `]}`
	ref, _ := fakeRegistry(t, manifest, nil, served)
	if f := imageSaid(t, ref)["docker/image-provenance"]; f.Verdict != VerdictUndetermined || !strings.Contains(f.Current, "64 attestations, and manifests of them, at most") {
		t.Errorf("more attestations than the bound: %q %q", f.Verdict, f.Current)
	}
	served = maps.Clone(served)
	served["/v2/demo/app/manifests/sha256:03"] = slsaLayer
	ref, _ = fakeRegistry(t, manifest, nil, served)
	target, err := Open(Spec{Image: ref})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(target.Image.Attestations); got != 4 {
		t.Errorf("%d attestations read, want the reading to end at the fourth, a provenance", got)
	}
}

// imageSaid returns what each image rule said of an image, by its name.
func imageSaid(t *testing.T, ref string) map[string]Finding {
	t.Helper()
	target, err := Open(Spec{Image: ref})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Run(Selection{Components: {"docker"}, Sources: {"network"}}, nil, target)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Finding{}
	for i := range findings {
		out[findings[i].Rule] = findings[i]
	}
	return out
}

// TestAttestationsAreCountedOneByOne: what a registry lists costs nothing to
// list, so the attestations and the manifests that list them are counted,
// read or not, and what is left out is said of each question it may answer.
func TestAttestationsAreCountedOneByOne(t *testing.T) {
	const signatureBundle = `{"digest": "sha256:aa", "artifactType": "application/vnd.dev.sigstore.bundle.v0.3+json", "annotations": {"dev.sigstore.bundle.content": "message-signature"}}`
	listed := func(one string, n int) string { return strings.TrimSuffix(strings.Repeat(one+",", n), ",") }
	for name, c := range map[string]struct {
		referrers, att string
		signature      string
	}{
		"empty layers":                     {`{"manifests": []}`, `{"layers": [` + listed("{}", 100_000) + `]}`, "has no signature"},
		"referrers not served":             {`{"manifests": [` + listed(`{"digest": "sha256:0f", "artifactType": "application/vnd.in-toto+json"}`, 1000) + `]}`, "", "has no signature"},
		"a signature's bundle behind them": {`{"manifests": [` + listed(`{"digest": "", "artifactType": "application/vnd.in-toto+json"}`, 1000) + `,` + signatureBundle + `]}`, "", "is not known"},
	} {
		beside := map[string]string{}
		if c.att != "" {
			beside["/v2/demo/app/manifests/DIGEST.att"] = c.att
		}
		ref, _ := fakeRegistry(t, `{"schemaVersion": 2, "layers": []}`, &c.referrers, beside)
		target, err := Open(Spec{Image: ref})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(target.Image.Attestations); got > maxAttestations+1 {
			t.Errorf("%s: %d attestations kept, want %d at most", name, got, maxAttestations+1)
		}
		said := imageSaid(t, ref)
		if f := said["docker/image-provenance"]; f.Verdict != VerdictUndetermined {
			t.Errorf("%s: the provenance is %q: %s", name, f.Verdict, f.Current)
		}
		if f := said["docker/image-signature"]; !strings.Contains(f.Current, c.signature) {
			t.Errorf("%s: the signature: %s, want it to say %q", name, f.Current, c.signature)
		}
	}
}
