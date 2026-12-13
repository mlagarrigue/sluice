package audit

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// What the Dockerfile says the image is. This reads the text, not the
// image: the text is the instruction, and an image read back is another
// source with its own rules. Six things are checked, and each of them is
// something a reader of the file could miss.

var userLine = regexp.MustCompile(`(?i)^USER\s+(\S+)`)

// isUIDZero says whether a USER names uid 0 by number, however it is padded.
func isUIDZero(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n == 0
}

// userOf is the last USER of the image's stage, or of the nearest stage it
// starts from that sets one; empty when none does.
func userOf(ss []dockerStage) string {
	for _, s := range lineage(ss) {
		for i := len(s.lines) - 1; i >= 0; i-- {
			if m := userLine.FindStringSubmatch(s.lines[i]); m != nil {
				return m[1]
			}
		}
	}
	return ""
}

// baseOf is the image the runtime stage starts from, through the stages
// between; empty for a file with no FROM.
func baseOf(ss []dockerStage) string {
	l := lineage(ss)
	if len(l) == 0 {
		return ""
	}
	return l[len(l)-1].image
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
	read := func(t *Target) ([]dockerStage, bool) {
		if t.Dockerfile == "" {
			return nil, false
		}
		return stages(t.Dockerfile), true
	}

	Register(Rule{
		Name:  "docker/pinned-base",
		Needs: needs("security", "config"),
		Doc:   "https://docs.docker.com/build/building/best-practices/#pin-base-image-versions",
		Check: func(t *Target, _ Answers) []Finding {
			ss, ok := read(t)
			if !ok {
				return nil
			}
			var out []Finding
			for i, s := range ss {
				if parent(ss, i) >= 0 || strings.EqualFold(s.image, "scratch") {
					continue // an earlier stage of this file, or the empty image
				}
				if strings.Contains(s.image, "@sha256:") {
					continue
				}
				out = append(out, Finding{
					Current:  "FROM " + s.image,
					Proposed: "FROM " + s.image + "@sha256:… (the digest the tag points at today)",
					Why: "a tag moves: the image built tomorrow from this file is not the one built " +
						"today, so a build cannot be reproduced and a base that changed under the " +
						"build is invisible. The digest pins the bytes; a bot moves it",
				})
			}
			return out
		},
	})

	Register(Rule{
		Name:  "docker/multi-stage",
		Needs: needs("security", "config"),
		Doc:   "https://docs.docker.com/build/building/multi-stage/",
		Check: func(t *Target, _ Answers) []Finding {
			ss, ok := read(t)
			if !ok || len(ss) >= 2 {
				return nil
			}
			return []Finding{{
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
			ss, ok := read(t)
			if !ok {
				return nil
			}
			base := baseOf(ss)
			for _, small := range []string{"scratch", "distroless"} {
				if strings.Contains(strings.ToLower(base), small) {
					return nil
				}
			}
			return []Finding{{
				Current:  "the runtime stage is " + base,
				Proposed: "scratch, or a distroless image, when the binary is static",
				Why: "a shell, a package manager and a libc in the image are what an attacker uses " +
					"after the first mistake; a static Go binary needs none of them. The trade is " +
					"that there is nothing to debug with inside the container",
			}}
		},
	})

	Register(Rule{
		Name:  "docker/user",
		Needs: needs("security", "config"),
		Doc:   "https://docs.docker.com/reference/dockerfile/#user",
		Check: func(t *Target, _ Answers) []Finding {
			ss, ok := read(t)
			if !ok {
				return nil
			}
			user := userOf(ss)
			switch name, _, _ := strings.Cut(user, ":"); {
			case user == "":
				current := "no USER in the runtime stage, so root"
				if base := baseOf(ss); !strings.EqualFold(base, "scratch") {
					current = "no USER in the runtime stage: root, unless " + base + " sets another"
				}
				return []Finding{{
					Current:  current,
					Proposed: "USER nobody, or a numeric uid the filesystem allows",
					Why: "root in the container is uid 0 on the host: a container escape, a mounted " +
						"volume or a shared namespace then has the host's root, and nothing the " +
						"program does needs it",
				}}
			case name == "root" || isUIDZero(name):
				return []Finding{{
					Current:  "USER " + user,
					Proposed: "a non-root user",
					Why:      "the same uid 0 as the host's root, set on purpose rather than by omission",
				}}
			}
			return nil
		},
	})

	Register(Rule{
		Name:  "docker/no-secret",
		Needs: needs("security", "config"),
		Doc:   "https://docs.docker.com/build/building/secrets/",
		Check: func(t *Target, _ Answers) []Finding {
			if t.Dockerfile == "" {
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
					Current:  current,
					Proposed: "pass it at run time, or with a build secret mount (--mount=type=secret)",
					Why: "an ENV or an ARG with a value is a layer of the image, and a layer is " +
						"readable by anyone who can pull it, forever — deleting it in a later " +
						"layer removes nothing",
				})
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
			dir := filepath.Dir(t.DockerfilePath)
			for _, candidate := range []string{dir, filepath.Join(dir, "..")} {
				if _, err := os.Stat(filepath.Join(candidate, ".dockerignore")); !absent(err) {
					t.noteUnreadable(err)
					return nil
				}
			}
			return []Finding{{
				Current:  "no .dockerignore beside the Dockerfile or above it",
				Proposed: "a .dockerignore listing .git, the build output and the local overrides",
				Why: "without it the whole context is sent to the daemon and lands in the build " +
					"cache: .git, editor files and any local secret, which slows every build and " +
					"can put a key in a layer through a COPY that was meant to be narrow",
			}}
		},
	})
}
