package audit

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// What the Dockerfile says the image is. This reads the text, not the
// image: the text is the instruction, and an image read back is another
// source with its own rules. Six things are checked, and each of them is
// something a reader of the file could miss.

// isUIDZero says whether a USER names uid 0 by number, however it is padded.
func isUIDZero(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n == 0
}

// notWhole is the finding of a rule that the parts of the file not
// understood may have answered otherwise.
func (d *dockerfile) notWhole() Finding {
	var texts, names []string
	for _, u := range d.unread {
		texts, names = append(texts, u.text), append(names, u.name)
	}
	return Finding{
		Case:     "a file not read whole",
		Names:    names,
		Current:  "the Dockerfile was not read whole: " + atMost(3, texts),
		Proposed: "docker build --check says what is wrong there; an instruction of another syntax is to be read by hand",
		Verdict:  VerdictUndetermined,
		Unjudged: true,
		Why: "docker build refuses such a file, or a syntax line gives it instructions of its own: what " +
			"stands there may be a FROM, a USER or a secret, and a report silent about it would read as none",
	}
}

// imageNames are the names of a finding on images, the tag and the digest left
// out, which move.
func imageNames(references ...string) []string {
	var names []string
	for _, r := range references {
		name, _, _ := strings.Cut(r, "@")
		if tag := strings.LastIndexByte(name, ':'); tag > strings.LastIndexByte(name, '/') {
			name = name[:tag]
		}
		names = append(names, name)
	}
	return names
}

// init registers the Dockerfile rules, in this order: docker/pinned-base,
// docker/multi-stage, docker/minimal-runtime, docker/user, docker/no-secret,
// docker/dockerignore. Each is one Register call, read on its own.
func init() {
	needs := func(goal, source string) Selection {
		return Selection{
			Components: {"docker"},
			Goals:      {goal},
			Sources:    {source},
		}
	}
	read := func(t *Target) (*dockerfile, bool) {
		if t.DockerfilePath == "" {
			return nil, false
		}
		return readDockerfile(t.Dockerfile), true
	}

	Register(Rule{
		Name:  "docker/pinned-base",
		Needs: needs("security", "config"),
		Doc:   "https://docs.docker.com/build/building/best-practices/#pin-base-image-versions",
		Check: func(t *Target, _ Answers) []Finding {
			d, ok := read(t)
			if !ok {
				return nil
			}
			var out []Finding
			for i, s := range d.stages {
				image := d.imageOf(i)
				if len(d.parents(i)) > 0 || strings.EqualFold(image, "scratch") {
					continue // an earlier stage of this file, or the empty image
				}
				if strings.Contains(image, "@sha256:") {
					continue
				}
				f := Finding{
					Case:     "a base without a digest",
					Names:    imageNames(s.image),
					Current:  "FROM " + s.image,
					Proposed: "FROM " + s.image + "@sha256:… (the digest the tag points at today)",
					Why: "a tag moves: the image built tomorrow from this file is not the one built " +
						"today, so a build cannot be reproduced and a base that changed under the " +
						"build is invisible. The digest pins the bytes; a bot moves it",
				}
				switch {
				case strings.HasSuffix(image, notKnown): // where a digest would be
					f.Case = "a base whose digest is not known"
					f.Current += ": the file does not say what its variable holds"
					f.Proposed = "give the ARG a default with a digest (image:tag@sha256:…), and check the one the build passes"
					f.Verdict = VerdictUndetermined
				case image != s.image:
					f.Current += ", which names no digest by default"
					f.Proposed = "a digest at the end, in the default of its ARG or after it (image:tag@sha256:…)"
				}
				out = append(out, f)
			}
			if len(d.unread) > 0 {
				out = append(out, d.notWhole())
			}
			return out
		},
	})

	Register(Rule{
		Name:  "docker/multi-stage",
		Needs: needs("security", "config"),
		Doc:   "https://docs.docker.com/build/building/multi-stage/",
		Check: func(t *Target, _ Answers) []Finding {
			d, ok := read(t)
			switch {
			case !ok || len(d.stages) >= 2:
				return nil
			case len(d.unread) > 0:
				return []Finding{d.notWhole()}
			}
			return []Finding{{
				Case:     "one stage",
				Current:  "one stage: the image carries whatever built it",
				Proposed: "a build stage, then a runtime stage that copies only the artefact",
				Why: "the compiler, the module cache and the sources stay in the shipped image: " +
					"every one of them is attack surface and bytes to pull, for something the " +
					"running program never reads",
			}}
		},
	})

	Register(Rule{
		Name:  "docker/minimal-runtime",
		Needs: needs("security", "config"),
		Doc:   "https://github.com/GoogleContainerTools/distroless#why-should-i-use-distroless-images",
		Check: func(t *Target, _ Answers) []Finding {
			d, ok := read(t)
			if !ok {
				return nil
			}
			if len(d.unread) > 0 {
				return []Finding{d.notWhole()}
			}
			var large, unknown []string
			seen := map[string]bool{}
			for _, i := range d.basesOf(len(d.stages) - 1) {
				written := d.stages[i].image
				switch image := strings.ToLower(d.imageOf(i)); {
				case strings.Contains(image, "scratch"), strings.Contains(image, "distroless"):
				case seen[written]: // by another stage
				case strings.Contains(image, notKnown):
					unknown = append(unknown, written)
				default:
					large = append(large, written)
				}
				seen[written] = true
			}
			var out []Finding
			if len(large) > 0 {
				out = append(out, Finding{
					Case:     "a runtime image with a shell",
					Names:    distinct(imageNames(large...)),
					Current:  "the runtime stage is " + atMost(3, large),
					Proposed: "scratch, or a distroless image, when the binary is static",
					Why: "a shell, a package manager and a libc in the image are what an attacker uses " +
						"after the first mistake; a static Go binary needs none of them. The trade is " +
						"that there is nothing to debug with inside the container",
				})
			}
			if len(unknown) > 0 {
				out = append(out, Finding{
					Case:     "a runtime image not known",
					Names:    distinct(imageNames(unknown...)),
					Current:  "the runtime stage is " + atMost(3, unknown) + ": the file does not say what its variable holds",
					Proposed: "scratch, or a distroless image, when the binary is static",
					Verdict:  VerdictUndetermined,
					Why:      "a shell, a package manager and a libc in the image are what an attacker uses after the first mistake",
				})
			}
			return out
		},
	})

	Register(Rule{
		Name:  "docker/user",
		Needs: needs("security", "config"),
		Doc:   "https://docs.docker.com/reference/dockerfile/#user",
		Check: func(t *Target, _ Answers) []Finding {
			d, ok := read(t)
			if !ok {
				return nil
			}
			if len(d.unread) > 0 {
				return []Finding{d.notWhole()}
			}
			var out []Finding
			users := d.usersOf(len(d.stages) - 1)
			bases := map[string][]string{} // those that set no USER here, by name
			var roots []string             // the forms root is written in, all of them one user
			stages := map[string]int64{}   // how many have one of those, "" for root
			for _, u := range users {
				switch {
				case u.written == "":
					of := imageNames(u.base)[0]
					bases[of] = append(bases[of], u.base)
					stages[of] += u.stages
				case isRoot(u.name) && !strings.Contains(u.written, "$"):
					roots = append(roots, u.written)
					stages[""] += u.stages
				}
			}
			for _, u := range users {
				name, _, _ := strings.Cut(u.name, ":")
				current := "USER " + u.written
				switch {
				case u.written == "":
					same := bases[imageNames(u.base)[0]]
					if same[0] != u.base {
						continue // said with the first of them
					}
					current = "no USER in the runtime stage, so root"
					if !strings.EqualFold(u.base, "scratch") {
						current = "no USER in the runtime stage: root, unless " + atMost(3, same) + " sets another"
					}
					out = append(out, Finding{
						Case:     "no USER",
						Names:    imageNames(u.base),
						Count:    stages[imageNames(u.base)[0]],
						Current:  current,
						Proposed: "USER nobody, or a numeric uid the filesystem allows",
						Why: "root in the container is uid 0 on the host: a container escape, a mounted " +
							"volume or a shared namespace then has the host's root, and nothing the " +
							"program does needs it",
					})
				case strings.Contains(name, notKnown):
					out = append(out, Finding{
						Case:     "a USER not known",
						Names:    []string{u.written},
						Count:    u.stages,
						Current:  current + ": the file does not say what its variable holds",
						Proposed: "name the user, or give the ARG a default that is not root",
						Verdict:  VerdictUndetermined,
						Why:      "it may be root, the same uid 0 as the host's: docker image inspect says which the image built has",
					})
				case isRoot(u.name): // an empty one is none
					variable, count := "", stages[""]
					switch {
					case strings.Contains(u.written, "$"):
						current += ", root by default"
						variable, count = u.written, u.stages
					case roots[0] != u.written:
						continue // said with the first of them
					default:
						current = "USER " + atMost(3, roots)
					}
					out = append(out, Finding{
						Case:     "USER root",
						Names:    []string{variable},
						Count:    count,
						Current:  current,
						Proposed: "a non-root user",
						Why:      "the same uid 0 as the host's root, set on purpose rather than by omission",
					})
				}
			}
			for i := range out {
				if n := out[i].Count; n > 1 {
					out[i].Current += " (in " + strconv.FormatInt(n, 10) + " of the stages it may start from)"
				}
			}
			return out
		},
	})

	Register(Rule{
		Name:  "docker/no-secret",
		Needs: needs("security", "config"),
		Doc:   "https://docs.docker.com/build/building/secrets/",
		Check: func(t *Target, _ Answers) []Finding {
			if t.DockerfilePath == "" {
				return nil
			}
			d := readDockerfile(t.Dockerfile)
			var out []Finding
			for _, v := range d.variables() {
				if !v.secret || !v.hasValue {
					continue
				}
				current := v.instruction + " " + v.name + " carries a value"
				if v.name == "" {
					current = v.instruction + " gives a value to a variable named as a secret is"
				}
				out = append(out, Finding{
					Case:     "a secret in a layer",
					Names:    []string{v.name},
					Current:  current,
					Proposed: "pass it at run time, or with a build secret mount (--mount=type=secret)",
					Why: "an ENV or an ARG with a value is a layer of the image, and a layer is " +
						"readable by anyone who can pull it, forever — deleting it in a later " +
						"layer removes nothing",
				})
			}
			if len(d.unread) > 0 {
				out = append(out, d.notWhole())
			}
			return out
		},
	})

	Register(Rule{
		Name:  "docker/dockerignore",
		Needs: needs("reliability", "config"),
		Doc:   "https://docs.docker.com/build/concepts/context/#dockerignore-files",
		Check: func(t *Target, _ Answers) []Finding {
			if t.DockerfilePath == "" {
				return nil
			}
			// The context is where the build is run from, which this cannot
			// know; the repository root above the file is the common case,
			// and so is the file's own directory.
			// <Dockerfile name>.dockerignore beside the Dockerfile takes the place
			// of .dockerignore.
			dir := filepath.Dir(t.DockerfilePath)
			for _, ignore := range []string{
				filepath.Join(dir, filepath.Base(t.DockerfilePath)+".dockerignore"),
				filepath.Join(dir, ".dockerignore"),
				filepath.Join(dir, "..", ".dockerignore"),
			} {
				if _, err := os.Stat(ignore); !absent(err) {
					t.noteUnreadable(err)
					return nil
				}
			}
			return []Finding{{
				Case:     "no .dockerignore",
				Current:  "no .dockerignore beside the Dockerfile or above it",
				Proposed: "a .dockerignore listing .git, the build output and the local overrides",
				Why: "without it the whole context is sent to the daemon and lands in the build " +
					"cache: .git, editor files and any local secret, which slows every build and " +
					"can put a key in a layer through a COPY that was meant to be narrow",
			}}
		},
	})
}
