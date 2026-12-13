package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// fakeRegistry serves one image's manifest under /v2/demo/app, behind an
// anonymous bearer token, and whatever paths extra names beside it.
// Referrers answers its own index when the registry has the API, 404
// otherwise; every other path is 404.
func fakeRegistry(t *testing.T, manifest string, referrers *string, extra map[string]string) (string, string) {
	t.Helper()
	sum := sha256.Sum256([]byte(manifest))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	paths := map[string]string{} // DIGEST stands for the tag form, sha256-<hex>
	for k, v := range extra {
		paths[strings.Replace(k, "DIGEST", strings.Replace(digest, ":", "-", 1), 1)] = v
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if r.URL.Query().Get("scope") != "repository:demo/app:pull" {
				http.Error(w, "scope", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"token": "anon"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer anon" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/token",service="fake",scope="repository:demo/app:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch p := r.URL.Path; {
		case p == "/v2/demo/app/manifests/v1" || p == "/v2/demo/app/manifests/"+digest:
			w.Header().Set("Docker-Content-Digest", digest)
			_, _ = w.Write([]byte(manifest))
		case p == "/v2/demo/app/referrers/"+digest && referrers != nil:
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			_, _ = w.Write([]byte(*referrers))
		default:
			body, ok := paths[p]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(body))
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://") + "/demo/app:v1", digest
}

func imageRules(t *testing.T, ref string) []string {
	t.Helper()
	return fired(t, Selection{Components: {"docker"}, Sources: {"network"}}, Spec{Image: ref})
}

// TestAnUnsignedImageIsFound: a registry that holds nothing beside the
// image — an empty Referrers answer, no cosign tag — gives both findings,
// the anonymous token fetched on the way.
func TestAnUnsignedImageIsFound(t *testing.T) {
	empty := `{"schemaVersion": 2, "manifests": []}`
	ref, _ := fakeRegistry(t, `{"schemaVersion": 2, "layers": []}`, &empty, nil)
	got := imageRules(t, ref)
	if !slices.Equal(got, []string{"docker/image-signature", "docker/image-provenance"}) {
		t.Errorf("an image with nothing beside it: %v", got)
	}
}

// slsaLayer is a manifest whose one layer is annotated as BuildKit does.
const slsaLayer = `{"layers": [{"mediaType": "application/vnd.in-toto+json", "digest": "sha256:ff",
	"annotations": {"in-toto.io/predicate-type": "https://slsa.dev/provenance/v0.2"}}]}`

// TestSignaturesAndProvenanceAreFoundEachWay: a Sigstore bundle and an
// in-toto statement as referrers; cosign's tags with a BuildKit
// attestation in the index; a Notation signature under the referrers tag
// schema of a registry without the API. Each is enough.
func TestSignaturesAndProvenanceAreFoundEachWay(t *testing.T) {
	referred := `{"schemaVersion": 2, "manifests": [
		{"digest": "sha256:aa", "artifactType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		 "annotations": {"dev.sigstore.bundle.content": "message-signature"}},
		{"digest": "sha256:bb", "artifactType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		 "annotations": {"dev.sigstore.bundle.predicateType": "https://slsa.dev/provenance/v1"}}]}`
	ref, _ := fakeRegistry(t, `{"schemaVersion": 2, "layers": []}`, &referred, nil)
	if got := imageRules(t, ref); len(got) != 0 {
		t.Errorf("Sigstore bundles as referrers: %v", got)
	}

	index := `{"schemaVersion": 2, "manifests": [{"digest": "sha256:cc"},
		{"digest": "sha256:dd", "annotations": {"vnd.docker.reference.type": "attestation-manifest"}}]}`
	ref, _ = fakeRegistry(t, index, nil, map[string]string{
		"/v2/demo/app/manifests/DIGEST.sig": "{}", "/v2/demo/app/manifests/sha256:dd": slsaLayer,
	})
	if got := imageRules(t, ref); len(got) != 0 {
		t.Errorf("a cosign tag and a BuildKit attestation: %v", got)
	}

	notation := `{"schemaVersion": 2, "manifests": [{"digest": "sha256:ee", "artifactType": "application/vnd.cncf.notary.signature"}]}`
	ref, _ = fakeRegistry(t, `{"schemaVersion": 2, "layers": []}`, nil, map[string]string{"/v2/demo/app/manifests/DIGEST": notation})
	if got := imageRules(t, ref); !slices.Equal(got, []string{"docker/image-provenance"}) {
		t.Errorf("a Notation signature under the referrers tag schema, no provenance: %v", got)
	}
}

// TestARegistryThatLiesAboutTheDigestIsRefused: the digest the audit
// reports is the one it computed; a registry whose header disagrees is
// not believed.
func TestARegistryThatLiesAboutTheDigestIsRefused(t *testing.T) {
	ref, digest := fakeRegistry(t, `{"schemaVersion": 2}`, nil, nil)
	if _, err := Open(Spec{Image: strings.TrimSuffix(ref, ":v1") + "@sha256:" + strings.Repeat("0", 64)}); err == nil {
		t.Error("a manifest asked by a digest it does not hash to was accepted")
	}
	target, err := Open(Spec{Image: strings.TrimSuffix(ref, ":v1") + "@" + digest})
	if err != nil {
		t.Fatal(err)
	}
	if target.Image.Digest != digest {
		t.Errorf("digest %s, want %s", target.Image.Digest, digest)
	}
}

func TestImageReferencesAreReadAsDockerDoes(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	for in, want := range map[string]imageRef{
		"nginx":                        {"registry-1.docker.io", "library/nginx", "latest"},
		"bitnami/postgresql:17":        {"registry-1.docker.io", "bitnami/postgresql", "17"},
		"docker.io/nginx":              {"registry-1.docker.io", "library/nginx", "latest"},
		"docker.io/library/nginx:1.29": {"registry-1.docker.io", "library/nginx", "1.29"},
		"index.docker.io/org/app":      {"registry-1.docker.io", "org/app", "latest"},
		"ghcr.io/org/app:v1@" + d:      {"ghcr.io", "org/app", d},
		"localhost/app":                {"localhost", "app", "latest"},
		"127.0.0.1:5000/team/app:edge": {"127.0.0.1:5000", "team/app", "edge"},
	} {
		got, err := parseImageRef(in)
		if err != nil || got != want {
			t.Errorf("%s: %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "app@sha512:" + strings.Repeat("a", 128), "app@sha256:short"} {
		if _, err := parseImageRef(bad); err == nil {
			t.Errorf("%q: read", bad)
		}
	}
}

func TestAuthParamsKeepQuotedCommas(t *testing.T) {
	got := authParams(`realm="https://auth.example/token",service="registry",scope="repository:a/b:pull,push"`)
	if got["realm"] != "https://auth.example/token" || got["service"] != "registry" || got["scope"] != "repository:a/b:pull,push" {
		t.Errorf("%v", got)
	}
}

// TestARegistryErrorIsNotAnAbsence: only 404 says a signature or an
// attestation is not there. A server error, a refusal or a rate limit on
// the referrers, on the referrers tag or on a cosign tag leaves it unknown,
// and opening the image fails rather than report "no signature".
func TestARegistryErrorIsNotAnAbsence(t *testing.T) {
	manifest := `{"schemaVersion":2}`
	for _, c := range []struct {
		name   string
		status int
		path   func(digest string) string
	}{
		{"server error on the referrers", http.StatusInternalServerError, func(d string) string { return "/referrers/" + d }},
		{"refusal on the referrers", http.StatusForbidden, func(d string) string { return "/referrers/" + d }},
		{"rate limit on the referrers tag", http.StatusTooManyRequests, func(d string) string { return "/manifests/" + strings.Replace(d, ":", "-", 1) }},
		{"server error on the signature tag", http.StatusBadGateway, func(d string) string { return "/manifests/" + strings.Replace(d, ":", "-", 1) + ".sig" }},
		{"refusal on the attestation tag", http.StatusForbidden, func(d string) string { return "/manifests/" + strings.Replace(d, ":", "-", 1) + ".att" }},
	} {
		sum := sha256.Sum256([]byte(manifest))
		digest := "sha256:" + hex.EncodeToString(sum[:])
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch p := strings.TrimPrefix(r.URL.Path, "/v2/demo/app"); {
			case p == "/manifests/v1":
				_, _ = w.Write([]byte(manifest))
			case p == c.path(digest):
				w.WriteHeader(c.status)
			default:
				http.NotFound(w, r)
			}
		}))
		_, err := Open(Spec{Image: strings.TrimPrefix(srv.URL, "http://") + "/demo/app:v1"})
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), strconv.Itoa(c.status)) {
			t.Errorf("%s: err = %v, want one naming %d", c.name, err, c.status)
		}
	}
}

// registryFunc serves demo/app from answer, which is given the path under
// the repository and the query, and returns the status and the body; the
// image's manifest is at /manifests/v1. It returns the reference and the
// manifest's digest.
func registryFunc(t *testing.T, answer func(w http.ResponseWriter, r *http.Request, path string)) (ref, digest string) {
	t.Helper()
	const manifest = `{"schemaVersion":2,"layers":[]}`
	sum := sha256.Sum256([]byte(manifest))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/v2/demo/app")
		if p == "/manifests/v1" {
			_, _ = w.Write([]byte(manifest))
			return
		}
		answer(w, r, p)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://") + "/demo/app:v1", "sha256:" + hex.EncodeToString(sum[:])
}

// TestTheReferrersFallBackToTheirTag: a registry without the Referrers API
// says so with 404, 400 or 406, and the referrers tag is then read, asked
// for in every manifest type. A tag that is missing, or that holds anything
// but an image index, carries no referrer; cosign's own tag is still found.
func TestTheReferrersFallBackToTheirTag(t *testing.T) {
	const notation = `{"schemaVersion":2,"manifests":[{"digest":"sha256:ee","artifactType":"application/vnd.cncf.notary.signature"}]}`
	for _, c := range []struct {
		name           string
		referrers, tag int
		tagBody        string
		cosign         bool
	}{
		{"API 404, tag 400, cosign tag", 404, 400, "", true},
		{"API 404, tag 406, cosign tag", 404, 406, "", true},
		{"API 404, tag a single manifest, cosign tag", 404, 200, `{"schemaVersion":2,"config":{},"layers":[]}`, true},
		{"API 400, tag an index", 400, 200, notation, false},
		{"API 406, tag an index", 406, 200, notation, false},
	} {
		ref, _ := registryFunc(t, func(w http.ResponseWriter, r *http.Request, p string) {
			switch {
			case strings.HasPrefix(p, "/referrers/"):
				w.WriteHeader(c.referrers)
			case strings.HasSuffix(p, ".sig") && c.cosign:
				_, _ = w.Write([]byte("{}"))
			case strings.HasSuffix(p, ".sig"), strings.HasSuffix(p, ".att"):
				http.NotFound(w, r)
			case !slices.Equal(r.Header.Values("Accept"), manifestTypes):
				w.WriteHeader(http.StatusBadRequest) // the tag holds a type not asked for
			default:
				w.WriteHeader(c.tag)
				_, _ = w.Write([]byte(c.tagBody))
			}
		})
		target, err := Open(Spec{Image: ref})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := target.Image.Signatures; len(got) != 1 || strings.HasPrefix(got[0], "cosign tag") != c.cosign {
			t.Errorf("%s: signatures %q, want one", c.name, got)
		}
	}
}

// TestACosignTagNotServedIsNotAnAbsence: every manifest type is accepted
// for cosign's tags, so a 400 or a 406 is no "not found": the tag may hold
// a signature in a form the registry did not hand over.
func TestACosignTagNotServedIsNotAnAbsence(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusNotAcceptable} {
		ref, _ := registryFunc(t, func(w http.ResponseWriter, r *http.Request, p string) {
			if strings.HasSuffix(p, ".sig") {
				w.WriteHeader(status)
				return
			}
			http.NotFound(w, r)
		})
		if _, err := Open(Spec{Image: ref}); err == nil || !strings.Contains(err.Error(), strconv.Itoa(status)) {
			t.Errorf("a cosign tag answered %d: err = %v, want one naming it", status, err)
		}
	}
}

// TestEveryPageOfReferrersIsRead: a registry hands a long list of referrers
// in pages, each naming the next in a Link header. A signature on the second
// page is found; a page that cannot be read, that is on another host, or
// that always names one more, is an error and never "no signature".
func TestEveryPageOfReferrersIsRead(t *testing.T) {
	const empty = `{"schemaVersion":2,"manifests":[]}`
	const signed = `{"schemaVersion":2,"manifests":[{"digest":"sha256:ee","artifactType":"application/vnd.cncf.notary.signature"}]}`
	for _, c := range []struct {
		name, link, second, want string
		status                   int
	}{
		{"a relative link", `<?page=2>; rel="next"`, signed, "", 200},
		{"among other links", `<https://docs.example/a,b>; rel="help", </v2/demo/app/referrers/x?page=2>; title="a, b"; rel="last next"`, signed, "", 200},
		{"an unquoted relation", `<?page=2>;REL=Next`, signed, "", 200},
		{"a page refused", `<?page=2>; rel="next"`, "", "answered 403", 403},
		{"a page not found", `<?page=2>; rel="next"`, "", "answered 404", 404},
		{"another host", `<https://elsewhere.example/v2/x>; rel="next"`, "", "another host", 200},
		{"no last page", `<?page=1>; rel="next"`, "", "pages", 200},
		{"a link cut short", `<?page=2; rel="next"`, "", "Link", 200},
		{"a link to nothing", `<>; rel="next"`, "", "Link", 200},
	} {
		ref, _ := registryFunc(t, func(w http.ResponseWriter, r *http.Request, p string) {
			switch {
			case !strings.HasPrefix(p, "/referrers/"):
				http.NotFound(w, r)
			case r.URL.Query().Get("page") == "2":
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.second))
			default:
				w.Header().Set("Link", c.link)
				_, _ = w.Write([]byte(empty))
			}
		})
		target, err := Open(Spec{Image: ref})
		switch {
		case c.want != "":
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: err = %v, want one saying %q", c.name, err, c.want)
			}
		case err != nil:
			t.Errorf("%s: %v", c.name, err)
		case len(target.Image.Signatures) != 1:
			t.Errorf("%s: signatures %q, want the second page's", c.name, target.Image.Signatures)
		}
	}
}
