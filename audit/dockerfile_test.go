package audit

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// dockerSelection asks for everything a Dockerfile rule needs.
var dockerSelection = Selection{Components: {"docker"}, Sources: {"config"}}

// firedOn returns the rules that spoke about a Dockerfile written here.
func firedOn(t *testing.T, name, body string, beside ...string) []string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range beside {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	target, err := Open(Spec{Dockerfile: path})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Run(dockerSelection, nil, target)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := range findings {
		f := &findings[i]
		if f.Current == "" || f.Proposed == "" || f.Why == "" || f.Doc == "" || f.Goal == "" {
			t.Errorf("a finding of %s is missing one of its five fields: %+v", f.Rule, f)
		}
		out = append(out, f.Rule)
	}
	return out
}

// TestASeededDockerfileIsReadForEveryFault: one file carrying all of them
// at once, because that is how they arrive — and because a rule that only
// fires alone is a rule that will miss the real file.
func TestASeededDockerfileIsReadForEveryFault(t *testing.T) {
	seeded := `# A single stage, a moving base, root, and a secret in a layer.
FROM golang:latest
WORKDIR /src
COPY . .
ENV API_TOKEN=s3cret
ARG DB_PASSWORD=hunter2
RUN go build -o /app ./cmd/app
ENTRYPOINT ["/app"]
`
	fired := firedOn(t, "Dockerfile", seeded)
	for _, want := range []string{
		"docker/pinned-base", "docker/multi-stage", "docker/minimal-runtime",
		"docker/user", "docker/no-secret", "docker/dockerignore",
	} {
		if !slices.Contains(fired, want) {
			t.Errorf("%s stayed silent on the seeded file: %v", want, fired)
		}
	}
	// Two secrets, two findings: a rule that stops at the first leaves the
	// second in the image.
	if n := strings.Count(strings.Join(fired, " "), "docker/no-secret"); n != 2 {
		t.Errorf("%d secret findings, want one per line that carries one", n)
	}
}

// TestACleanDockerfileIsSilent: the same rules on a file that does
// everything they ask. Silence here is what proves they read the file
// rather than fire on anything.
func TestACleanDockerfileIsSilent(t *testing.T) {
	clean := `FROM golang:1.26-bookworm@sha256:1111111111111111111111111111111111111111111111111111111111111111 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /app ./cmd/app

FROM gcr.io/distroless/static-debian12@sha256:2222222222222222222222222222222222222222222222222222222222222222
COPY --from=build /app /app
USER nonroot
ENTRYPOINT ["/app"]
`
	if fired := firedOn(t, "Dockerfile", clean, ".dockerignore"); len(fired) != 0 {
		t.Errorf("a file that does everything asked was reported: %v", fired)
	}
}

// TestTheRepositorysOwnDockerfileHoldsTheThreeItClaims: interop/Dockerfile
// is multi-stage and pins its bases; those three rules must be silent on
// it. The ones it does trip are its own choices, and this test does not
// hide them — it names what it checks and nothing else.
func TestTheRepositorysOwnDockerfileHoldsTheThreeItClaims(t *testing.T) {
	path := filepath.Join("..", "interop", "Dockerfile")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("%s is not here: %v", path, err)
	}
	target, err := Open(Spec{Dockerfile: path})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Run(dockerSelection, nil, target)
	if err != nil {
		t.Fatal(err)
	}
	var fired []string
	for _, f := range findings {
		fired = append(fired, f.Rule)
	}
	for _, quiet := range []string{"docker/multi-stage", "docker/no-secret", "docker/dockerignore"} {
		if slices.Contains(fired, quiet) {
			t.Errorf("%s fired on %s: %v", quiet, path, findings)
		}
	}
}

// TestAContinuationLineIsOneInstruction: a RUN or an ENV broken over
// several lines is read whole, or a secret hides behind a backslash.
func TestAContinuationLineIsOneInstruction(t *testing.T) {
	body := `FROM scratch@sha256:3333333333333333333333333333333333333333333333333333333333333333
USER 65532
ENV API_TOKEN=\
	s3cret
`
	fired := firedOn(t, "Dockerfile", body, ".dockerignore")
	if !slices.Contains(fired, "docker/no-secret") {
		t.Errorf("a secret split over two lines went unseen: %v", fired)
	}
}

// TestAStageNamedByAnEarlierOneIsNotABase: "FROM build" copies from a
// stage of this file, and asking it for a digest would be nonsense.
func TestAStageNamedByAnEarlierOneIsNotABase(t *testing.T) {
	body := `FROM golang:1.26@sha256:4444444444444444444444444444444444444444444444444444444444444444 AS build
RUN true

FROM build AS test
RUN true

FROM scratch
COPY --from=build /app /app
USER 65532
`
	fired := firedOn(t, "Dockerfile", body, ".dockerignore")
	if slices.Contains(fired, "docker/pinned-base") {
		t.Errorf("a stage of the file was asked for a digest: %v", fired)
	}
}

// TestSBOMListsWhatTheBinaryLinks: the bill of materials is a reading of
// the binary, so it carries the main module, the toolchain, and no
// recommendation.
func TestSBOMListsWhatTheBinaryLinks(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"go.mod":  "module probe\n\ngo 1.26.0\n",
		"main.go": "package main\n\nfunc main() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(dir, "probe")
	build(t, dir, bin)

	target, err := Open(Spec{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	modules := SBOM(target)
	if len(modules) < 2 {
		t.Fatalf("the bill of materials holds %d lines: %+v", len(modules), modules)
	}
	if modules[0].Path != "probe" || !modules[0].Main {
		t.Errorf("the first line is not the main module: %+v", modules[0])
	}
	if modules[1].Path != "stdlib" || !strings.HasPrefix(modules[1].Version, "go1.") {
		t.Errorf("the toolchain is not in the bill of materials: %+v", modules[1])
	}
	if SBOM(&Target{}) != nil {
		t.Error("a target with no binary produced a bill of materials")
	}
}

// dockerFindingsOf runs the Dockerfile rules on a file and returns what they
// said.
func dockerFindingsOf(t *testing.T, body string) []Finding {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Dockerfile")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	target, err := Open(Spec{Dockerfile: path})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Run(dockerSelection, nil, target)
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

// TestAFromWithAFlagIsAStage: FROM --platform=… names its image after the
// flag, and the stage is read like any other.
func TestAFromWithAFlagIsAStage(t *testing.T) {
	ss := readDockerfile("FROM --platform=$BUILDPLATFORM golang AS build\nRUN go build\nFROM scratch\n").stages
	if len(ss) != 2 || ss[0].image != "golang" || ss[0].as != "build" {
		t.Fatalf("stages = %+v, want golang AS build, then scratch", ss)
	}
	fired := firedOn(t, "Dockerfile", "FROM --platform=$BUILDPLATFORM golang AS build\nRUN go build\nFROM scratch\nUSER 65532\n", ".dockerignore")
	if !slices.Contains(fired, "docker/pinned-base") {
		t.Errorf("an unpinned base behind a --platform flag went unseen: %v", fired)
	}
}

// TestASecretIsNamedNeverQuoted: every pair of an ENV is examined, the
// older "ENV name value" form included, and the report holds the name of the
// variable, never what it was set to.
func TestASecretIsNamedNeverQuoted(t *testing.T) {
	for _, c := range []struct{ name, line, want string }{
		{"a second pair", "ENV FOO=bar DB_PASSWORD=hunter2", "ENV DB_PASSWORD carries a value"},
		{"the older form", "ENV API_TOKEN hunter2", "ENV API_TOKEN carries a value"},
		{"a quoted value", `ENV FOO="a b" API_TOKEN="x y z"`, "ENV API_TOKEN carries a value"},
		{"an ARG with two names", "ARG A=1 DB_PASSWORD=hunter2", "ARG DB_PASSWORD carries a value"},
	} {
		got := dockerFindingsOf(t, "FROM scratch@sha256:5555555555555555555555555555555555555555555555555555555555555555\nUSER 65532\n"+c.line+"\n")
		var secrets []Finding
		for _, f := range got {
			if f.Rule == "docker/no-secret" {
				secrets = append(secrets, f)
			}
		}
		if len(secrets) != 1 || secrets[0].Current != c.want {
			t.Errorf("%s: %+v, want %q alone", c.name, secrets, c.want)
		}
		for _, f := range got {
			if strings.Contains(f.Current+f.Proposed+f.Why, "hunter2") || strings.Contains(f.Current, "x y z") {
				t.Errorf("%s: the report holds the value: %+v", c.name, f)
			}
		}
	}
	for _, line := range []string{"ENV FOO=bar BAZ=qux", "ENV API_TOKEN=", "ARG API_TOKEN"} {
		for _, f := range dockerFindingsOf(t, "FROM scratch@sha256:5555555555555555555555555555555555555555555555555555555555555555\nUSER 65532\n"+line+"\n") {
			if f.Rule == "docker/no-secret" {
				t.Errorf("%q: reported %+v", line, f)
			}
		}
	}
}

// TestRootIsRootInEveryForm: a user and a group, and a numeric zero, are
// uid 0 as much as "root" is.
func TestRootIsRootInEveryForm(t *testing.T) {
	for _, user := range []string{"root", "0", "root:root", "0:0", "root:0", "00"} {
		var rules []string
		for _, f := range dockerFindingsOf(t, "FROM scratch@sha256:5555555555555555555555555555555555555555555555555555555555555555\nUSER "+user+"\n") {
			rules = append(rules, f.Rule)
		}
		if !slices.Contains(rules, "docker/user") {
			t.Errorf("USER %s was not read as root: %v", user, rules)
		}
	}
	for _, user := range []string{"65532", "nonroot:nonroot", "1000:0"} {
		for _, f := range dockerFindingsOf(t, "FROM scratch@sha256:5555555555555555555555555555555555555555555555555555555555555555\nUSER "+user+"\n") {
			if f.Rule == "docker/user" {
				t.Errorf("USER %s was read as root: %+v", user, f)
			}
		}
	}
}

// TestRootInAnotherFormIsNoOtherUser: alone, or in one of two stages that the
// last one may start from.
func TestRootInAnotherFormIsNoOtherUser(t *testing.T) {
	given := func(one, two string) Report {
		stages := "FROM scratch AS s-1\nUSER " + one + "\nFROM scratch AS s-2\nUSER " + two + "\nFROM s-$TARGETARCH\n"
		return reportOf(t, hostTarget(t, Spec{Dockerfile: seedFile(t, "Dockerfile", stages)}), nil)
	}
	forms := []string{"root", "0", "root:root", "0:0"}
	for _, was := range forms {
		for _, is := range forms {
			for _, beside := range []string{was, is, "1"} {
				causes, d := compared(t, "docker/user", given(was, beside), given(is, beside))
				if len(causes)+len(d.Resolved)+len(d.NotReadAnyMore) > 0 {
					t.Errorf("USER %s, then %s, beside %s: the gate says %q, %+v", was, is, beside, causes, d)
				}
			}
		}
	}
	if causes, _ := compared(t, "docker/user", given("1", "1"), given("1", "0")); len(causes) == 0 {
		t.Error("a user become root is not said")
	}
	if got := saidOf(t, "FROM scratch AS s-1\nUSER root\nFROM scratch AS s-2\nUSER 0:0\nFROM s-$TARGETARCH\n")["docker/user"]; got != " USER 0:0; root (in 2 of the stages it may start from)\n" {
		t.Errorf("two forms: %q, want both said once", got)
	}
	variable := "FROM scratch AS s-1\nUSER root\nFROM scratch AS s-2\nARG U=root\nUSER $U\nFROM s-$TARGETARCH\n"
	if got := saidOf(t, variable)["docker/user"]; got != " USER $U, root by default\n USER root\n" {
		t.Errorf("root beside a variable: %q, want two findings", got)
	}
}

// TestOneMoreStageThatRunsAsRootIsNew: one of several that the last stage may
// start from, beside another that did already.
func TestOneMoreStageThatRunsAsRootIsNew(t *testing.T) {
	const between, beside = "CMD x\nFROM m\n", "FROM scratch AS m-2\nUSER root\nFROM m$TARGETVARIANT\n"
	two := func(one, other string) string {
		return "FROM alpine:3 AS s-1\n" + one + "FROM alpine:3 AS s-2\n" + other + "FROM s-$TARGETARCH AS m\n"
	}
	for _, c := range []struct {
		what, was, is string
		trips         bool
	}{
		{"a user become root", two("USER 1\n", "USER root\n"), two("USER 0\n", "USER root\n"), true},
		{"a user become root, in the same form", two("USER 1\n", "USER root\n"), two("USER root\n", "USER root\n"), true},
		{"root in another form", two("USER 1\n", "USER root\n"), two("USER 1\n", "USER 0\n"), false},
		{"root in another form, of two", two("USER 0\n", "USER root\n"), two("USER root\n", "USER root\n"), false},
		{"a USER taken out", two("USER 1\n", ""), two("", ""), true},
		{"a USER taken out, of another tag", two("USER 1\n", ""), strings.Replace(two("", ""), "alpine:3", "alpine:4", 1), true},
		{"a USER become a variable not known", two("USER 1\n", "USER $U\n"), two("USER $U\n", "USER $U\n"), true},
		{"a USER become root by default", two("USER 1\n", "ARG U=root\nUSER $U\n"), two("ARG U=root\nUSER $U\n", "ARG U=root\nUSER $U\n"), true},
		{"a USER become root, under a stage between", two("USER 1\n", "USER root\n") + between, two("USER 0\n", "USER root\n") + between, true},
		{"a USER become root, kept for the last", two("ONBUILD USER 1\n", "ONBUILD USER root\n"), two("ONBUILD USER root\n", "ONBUILD USER root\n"), true},
		{"a USER become root, under one of several", two("USER 1\n", "USER root\n") + beside, two("USER root\n", "USER root\n") + beside, true},
		{"one stage more of another user", two("", "USER root\n"), "FROM alpine:3 AS s-0\nUSER 1\n" + two("", "USER root\n"), false},
		{"an ENV become root, under a USER of the last", two("ENV U=1\n", "ENV U=root\n") + "USER $U\n", two("ENV U=root\n", "ENV U=root\n") + "USER $U\n", true},
		{"an ENV taken out, under a USER of the last", two("ENV U=1\n", "") + "USER $U\n", two("", "") + "USER $U\n", true},
		{"an ENV taken out, under a USER of the last with a default", two("ENV U=1\n", "") + "USER ${U:-root}\n", two("", "") + "USER ${U:-root}\n", true},
		{
			"one stage more under a variable of the last", two("", "") + "ARG U=root\nUSER $U\n",
			"FROM alpine:3 AS s-0\n" + two("", "") + "ARG U=root\nUSER $U\n", false,
		},
		{"one stage more under a USER of the last", two("", "") + "USER root\n", "FROM alpine:3 AS s-0\n" + two("", "") + "USER root\n", false},
	} {
		given := func(text string) Report {
			return reportOf(t, hostTarget(t, Spec{Dockerfile: seedFile(t, "Dockerfile", text)}), nil)
		}
		was, is := given(c.was), given(c.is)
		if causes, _ := compared(t, "docker/user", was, is); (len(causes) > 0) != c.trips {
			t.Errorf("%s: the gate says %q, want it tripped: %t", c.what, causes, c.trips)
		}
		if causes, _ := compared(t, "docker/user", is, was); c.trips && len(causes) > 0 {
			t.Errorf("%s, then back: the gate says %q", c.what, causes)
		}
	}
}

// secretsOf are what docker/no-secret found in a file of one stage holding
// body, whose every value is hunter2: no finding of any rule may quote it.
func secretsOf(t *testing.T, body string) []string {
	t.Helper()
	var out []string
	found := dockerFindingsOf(t, body)
	for i := range found {
		f := &found[i]
		if strings.Contains(f.Current+f.Proposed+f.Why, "hunter2") {
			t.Errorf("%q: the report holds the value: %+v", body, f)
		}
		if f.Rule == "docker/no-secret" {
			out = append(out, f.Current)
		}
	}
	return out
}

// userOf is who the image of a file runs as, when there is one answer.
func userOf(body string) string {
	d := readDockerfile(body)
	if users := d.usersOf(len(d.stages) - 1); len(users) == 1 {
		return users[0].name
	}
	return ""
}

// TestAContinuationIsJoinedAsDockerJoinsIt: the next line keeps its
// indentation, which parts two words; comments and empty lines between are
// skipped; and a comment continues nothing, whatever it ends with.
func TestAContinuationIsJoinedAsDockerJoinsIt(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{"ENV LANG=C\\\n    DB_PASSWORD=hunter2\n", "ENV DB_PASSWORD carries a value"},
		{"ENV FOO=bar \\\n# c\n  DB_PASSWORD=hunter2\n", "ENV DB_PASSWORD carries a value"},
		{"ENV FOO=bar \\\n\n  DB_PASSWORD=hunter2\n", "ENV DB_PASSWORD carries a value"},
		{"ENV FOO=bar \\  \n  DB_PASSWORD=hunter2\n", "ENV DB_PASSWORD carries a value"},
		{"ENV FOO=bar \\\r\n  DB_PASSWORD=hunter2\r\n", "ENV DB_PASSWORD carries a value"},
		{"ENV\\\n  DB_PASSWORD=hunter2\n", "ENV DB_PASSWORD carries a value"},
		{"ENV DB_PASS\\\nWORD=hunter2\n", "ENV DB_PASSWORD carries a value"},
		{"# ENV \\\nENV DB_PASSWORD=hunter2\n", "ENV DB_PASSWORD carries a value"},
		{"ENV FOO=bar \\\\\nENV DB_PASSWORD=hunter2\n", "ENV DB_PASSWORD carries a value"},
		{"ENV FOO=bar \\\n  # DB_PASSWORD=hunter2\nRUN x\n", ""},
	} {
		if got := strings.Join(secretsOf(t, "FROM scratch\nUSER 1\n"+c.body), "; "); got != c.want {
			t.Errorf("%q: %q, want %q", c.body, got, c.want)
		}
	}
	for body, want := range map[string]string{
		"FROM scratch\nUSER\\\n  1000\n":                     "1000",
		"FROM scratch\n# RUN foo \\\nUSER 65532\n":           "65532",
		"FROM golang:1.26\\\n  AS build\nUSER 1\nFROM build": "1",
	} {
		if got := userOf(body); got != want {
			t.Errorf("%q: user %q, want %q", body, got, want)
		}
	}
}

// TestAVariablesNameEndsAtAnyBlank: a tab parts a name from its value as a
// space does, and what is not written as a name is not quoted.
func TestAVariablesNameEndsAtAnyBlank(t *testing.T) {
	for _, c := range []struct{ line, want string }{
		{"ENV DB_PASSWORD\thunter2", "ENV DB_PASSWORD carries a value"},
		{"ENV DB_PASSWORD\thunter2 tail", "ENV DB_PASSWORD carries a value"},
		{"ENV DB_PASSWORD \t a token=hunter2", "ENV DB_PASSWORD carries a value"},
		{"ENV A=1\tDB_PASSWORD=hunter2", "ENV DB_PASSWORD carries a value"},
		{"ENV my.password:hunter2 x", "ENV gives a value to a variable named as a secret is"},
		{`ENV "DB_PASSWORD"="hunter2"`, "ENV DB_PASSWORD carries a value"},
		{"ONBUILD ENV DB_PASSWORD=hunter2", "ENV DB_PASSWORD carries a value"},
		{"ENV --unset DB_PASSWORD API_TOKEN", ""},
		{"ENV FOO='a DB_PASSWORD=hunter2'", ""},
		{"ARG DB_PASSWORD API_TOKEN", ""},
	} {
		if got := strings.Join(secretsOf(t, "FROM scratch\nUSER 1\n"+c.line+"\n"), "; "); got != c.want {
			t.Errorf("%q: %q, want %q", c.line, got, c.want)
		}
	}
}

// TestOnlyInstructionsAreRead: the body of a here-document is a script's
// text, the escape directive names the character that continues a line, and
// an ARG before the first FROM is an ARG.
func TestOnlyInstructionsAreRead(t *testing.T) {
	for _, body := range []string{
		"FROM scratch\nUSER 1\nRUN <<EOF\nUSER root\nFROM users\nENV API_TOKEN=x\nEOF\n",
		"FROM scratch\nUSER 1\nRUN cat <<-'EOF' > x && cat 3<<\"B\"\nUSER root\n\tEOF\nFROM users\nB\n",
		"FROM scratch\nUSER 1\nCOPY <<a <<b /\nUSER root\na\nFROM users\nb\n",
	} {
		ss := readDockerfile(body).stages
		if len(ss) != 1 || userOf(body) != "1" || len(secretsOf(t, body)) != 0 {
			t.Errorf("%q: the script was read as instructions: %+v", body, ss)
		}
	}
	after := "FROM scratch\nRUN <<EOF\necho\nEOF\nENV API_TOKEN=hunter2\n"
	if got := secretsOf(t, after); len(got) != 1 {
		t.Errorf("what follows a here-document: %q", got)
	}
	windows := "# syntax=docker/dockerfile:1\n# Escape = `\nFROM scratch\nENV DIR=c:\\temp\\\nUSER app\nENV A=1 `\n  API_TOKEN=hunter2\n"
	if user := userOf(windows); user != "app" || len(secretsOf(t, windows)) != 1 {
		t.Errorf("the escape directive: user %q", user)
	}
	late := "# a comment\n# escape=`\nFROM scratch\nENV A=1 \\\n  API_TOKEN=hunter2\n"
	if got := secretsOf(t, late); len(got) != 1 {
		t.Errorf("an escape after a comment is a comment: %q", got)
	}
	if got := secretsOf(t, "ARG API_TOKEN=hunter2\nFROM scratch\nARG API_TOKEN\nUSER 1\n"); len(got) != 1 || got[0] != "ARG API_TOKEN carries a value" {
		t.Errorf("an ARG before the first FROM: %q", got)
	}
}

// TestAStageStartsFromAnEarlierOne: the image has the USER and the base of
// the stages it starts from, and a stage is no base of its own.
func TestAStageStartsFromAnEarlierOne(t *testing.T) {
	said := func(body string) map[string]string {
		out := map[string]string{}
		found := dockerFindingsOf(t, body)
		for i := range found {
			out[found[i].Rule] = found[i].Current
		}
		return out
	}
	if got := said("FROM scratch AS Base\nUSER app\nFROM base AS mid\nFROM mid\nCMD x\n"); got["docker/user"] != "" || got["docker/minimal-runtime"] != "" || got["docker/pinned-base"] != "" {
		t.Errorf("a USER and a base two stages up: %v", got)
	}
	if got := said("FROM scratch AS base\nUSER app\nFROM base\nUSER root\n"); got["docker/user"] != "USER root" {
		t.Errorf("a USER of its own: %v", got)
	}
	if got := said("FROM alpine AS alpine\nUSER app\n"); got["docker/pinned-base"] != "FROM alpine" {
		t.Errorf("a stage named as its image: %v", got)
	}
	// What the base sets is not in the file.
	if got := said("FROM gcr.io/distroless/static:nonroot\n"); !strings.Contains(got["docker/user"], "unless gcr.io/distroless/static:nonroot sets another") {
		t.Errorf("no USER over an image that may set one: %v", got)
	}
	if got := said("FROM debian:13 AS s-1\nFROM debian:12 AS s-2\nFROM s-$TARGETARCH\n"); !strings.Contains(got["docker/user"], "unless debian:12; debian:13 sets another") {
		t.Errorf("no USER over an image under two tags: %v", got)
	}
	if got := said("FROM scratch\n"); got["docker/user"] != "no USER in the runtime stage, so root" {
		t.Errorf("no USER over scratch: %v", got)
	}
}

// TestADockerignoreNamedForTheDockerfileCounts: build.Dockerfile.dockerignore
// beside build.Dockerfile is the one the build reads, ahead of .dockerignore.
func TestADockerignoreNamedForTheDockerfileCounts(t *testing.T) {
	body := "FROM scratch@sha256:3333333333333333333333333333333333333333333333333333333333333333\nUSER 65532\n"
	if fired := firedOn(t, "build.Dockerfile", body, "build.Dockerfile.dockerignore"); slices.Contains(fired, "docker/dockerignore") {
		t.Errorf("reported with build.Dockerfile.dockerignore beside: %v", fired)
	}
	if fired := firedOn(t, "build.Dockerfile", body, "other.Dockerfile.dockerignore"); !slices.Contains(fired, "docker/dockerignore") {
		t.Errorf("another Dockerfile's ignore file counted: %v", fired)
	}
}
