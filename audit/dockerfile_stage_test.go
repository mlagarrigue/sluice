package audit

import (
	"fmt"
	"strings"
	"testing"
)

// saidOf is what each Dockerfile rule said of a file, by rule.
func saidOf(t *testing.T, body string) map[string]string {
	t.Helper()
	out := map[string]string{}
	found := dockerFindingsOf(t, body)
	for i := range found {
		out[found[i].Rule] += found[i].Verdict + " " + found[i].Current + "\n"
	}
	return out
}

// TestWhatFollowsAHereDocumentIsRead: its end is the word a shell makes of
// the one that opens it, the quotes and the escapes taken off wherever they
// stand.
func TestWhatFollowsAHereDocumentIsRead(t *testing.T) {
	for _, c := range []struct{ opens, end string }{
		{`<<EOF`, "EOF"},
		{`<<\EOF`, "EOF"},
		{`<<E"O"F`, "EOF"},
		{`<<'E'O\F`, "EOF"},
		{`<<"E\"OF"`, `E"OF`},
		{`<<"E\OF"`, `E\OF`},
		{`<<"E OF"`, "E OF"},
		{`<< EOF`, "EOF"},
		{`<<-EOF`, "\t\tEOF"},
		{`0<<A <<B`, "A\nUSER nobody\nB"},
	} {
		for _, escape := range []string{"", "# escape=`\n"} { // the word is a shell's, whatever the file's escape
			body := escape + "FROM scratch\nRUN cat " + c.opens + "\nUSER nobody\n" + c.end + "\nENV API_TOKEN=hunter2\nUSER root\n"
			got := saidOf(t, body)
			if got["docker/no-secret"] != " ENV API_TOKEN carries a value\n" || got["docker/user"] != " USER root\n" {
				t.Errorf("%q: %q", body, got)
			}
		}
	}
	for _, none := range []string{`RUN echo "<<EOF"`, `RUN cat <<<EOF`, `RUN echo it's <<EOF`, `LABEL a=b<<EOF`, `RUN cat <<""`, `RUN cat <<- EOF`} {
		if got := saidOf(t, "FROM scratch\n"+none+"\nUSER root\n"); got["docker/user"] != " USER root\n" {
			t.Errorf("%q opens no here-document: %q", none, got)
		}
	}
}

// TestAFileNotUnderstoodIsNotAnswered: a line that is no instruction, a
// here-document without its end, and a file with no FROM leave each rule
// without an answer, and the finding holds the line's number, not its text.
func TestAFileNotUnderstoodIsNotAnswered(t *testing.T) {
	const multi = "FROM scratch AS a\nFROM scratch\nUSER 1\n"
	for _, c := range []struct{ body, says string }{
		{multi + "RUN cat <<EOF\nUSER root\nENV API_TOKEN=hunter2\n", "what follows line 4, a here-document that no line ends"},
		{multi + "hunter2 root\n", "line 4, which is no instruction it knows"},
		{multi + "FROM a b c\nUSER root\n", "line 4, which is no instruction it knows"},
		{multi + "USER\n", "line 4, which is no instruction it knows"},
		{"", "no line of it is a FROM"},
		{"ARG A=1\n", "no line of it is a FROM"},
	} {
		got := saidOf(t, c.body)
		for _, rule := range []string{"docker/pinned-base", "docker/minimal-runtime", "docker/user", "docker/no-secret"} {
			if want := "undetermined the Dockerfile was not read whole: " + c.says + "\n"; got[rule] != want {
				t.Errorf("%q, %s: %q, want %q", c.body, rule, got[rule], want)
			}
		}
		if strings.Contains(got["docker/no-secret"], "hunter2") {
			t.Errorf("%q: the report holds the line", c.body)
		}
	}
	for _, body := range []string{"\xef\xbb\xbfFROM scratch\nUSER root\n", " FROM scratch\n \fUSER\froot\n"} {
		if got := saidOf(t, body); got["docker/user"] != " USER root\n" {
			t.Errorf("%q: %q", body, got)
		}
	}
}

// TestAVariableIsReadByItsDefault: what FROM and USER name is judged on the
// values the file gives, and not known when it gives none.
func TestAVariableIsReadByItsDefault(t *testing.T) {
	const pinned = "alpine@sha256:5555555555555555555555555555555555555555555555555555555555555555"
	for _, c := range []struct{ name, body, rule, want string }{
		{"a digest in the ARG", "ARG BASE=" + pinned + "\nFROM ${BASE}\n", "docker/pinned-base", ""},
		{"a digest in a quoted ARG", "ARG BASE=\"" + pinned + "\"\nFROM $BASE\n", "docker/pinned-base", ""},
		{"a digest in an ARG of an ARG", "ARG D=@sha256:5 B=x\nARG BASE=alpine$D\nFROM ${BASE:-alpine}\n", "docker/pinned-base", ""},
		{"a tag in the ARG", "ARG BASE=alpine:3\nFROM ${BASE}\n", "docker/pinned-base", " FROM ${BASE}, which names no digest by default\n"},
		{"a default of its own", "ARG BASE\nFROM ${BASE:-alpine:3}\n", "docker/pinned-base", " FROM ${BASE:-alpine:3}, which names no digest by default\n"},
		{"no default", "ARG BASE\nFROM ${BASE}\n", "docker/pinned-base", "undetermined FROM ${BASE}: the file does not say what its variable holds\n"},
		{"an ARG of no FROM", "FROM scratch AS a\nARG BASE=" + pinned + "\nFROM ${BASE}\n", "docker/pinned-base", "undetermined FROM ${BASE}: the file does not say what its variable holds\n"},
		{"a tag after the platform", "FROM $TARGETARCH/alpine:3\n", "docker/pinned-base", " FROM $TARGETARCH/alpine:3, which names no digest by default\n"},
		{"a stage for each platform", "FROM scratch AS build-amd64\nFROM scratch AS build-arm64\nFROM build-${TARGETARCH}\nUSER 1\n", "docker/pinned-base", ""},
		{"a stage the ARG names", "ARG KIND=prod\nFROM scratch AS base-prod\nFROM base-$KIND\n", "docker/pinned-base", ""},
		{"scratch, the ARG's", "ARG BASE=scratch\nFROM $BASE\n", "docker/minimal-runtime", ""},
		{"a runtime not known", "FROM $BASE\n", "docker/minimal-runtime", "undetermined the runtime stage is $BASE: the file does not say what its variable holds\n"},

		{"root by an ARG", "FROM alpine\nARG U=root\nUSER $U\n", "docker/user", " USER $U, root by default\n"},
		{"root by a global ARG", "ARG U=root\nFROM alpine\nARG U\nUSER ${U}\n", "docker/user", " USER ${U}, root by default\n"},
		{"a global ARG the stage does not take", "ARG U=app\nFROM scratch\nUSER ${U}\n", "docker/user", " USER ${U}, root by default\n"},
		{"an ENV, then an ARG", "FROM alpine\nENV U=app\nARG U=root\nUSER $U\n", "docker/user", " USER $U, root by default\n"},
		{"an ENV, then an ARG of its name alone", "FROM alpine\nENV U=app\nARG U\nUSER $U\n", "docker/user", ""},
		{"an ENV of the stage below, then an ARG", "FROM alpine AS a\nARG U=1\nENV U=root\nFROM a\nARG U=app\nUSER $U\n", "docker/user", ""},
		{"an ARG of the stage below", "FROM scratch AS a\nARG U=app\nFROM a\nUSER ${U:-root}\n", "docker/user", " USER ${U:-root}, root by default\n"},
		{"an ENV after", "FROM alpine\nENV U app\nUSER $U\nENV U=root\n", "docker/user", ""},
		{"an ENV taken away", "FROM scratch\nENV U=app\nENV --unset U\nUSER ${U:-root}\n", "docker/user", " USER ${U:-root}, root by default\n"},
		{"an ENV of the stage below", "FROM alpine AS a\nENV U=root\nFROM a\nUSER $U:$U\n", "docker/user", " USER $U:$U, root by default\n"},
		{"an ENV the image may set", "FROM alpine\nUSER ${U:-app}\n", "docker/user", "undetermined USER ${U:-app}: the file does not say what its variable holds\n"},
		{"another word when set", "FROM scratch\nENV U=1\nUSER ${U:+root}\n", "docker/user", " USER ${U:+root}, root by default\n"},
		{"quoted", "FROM alpine\nUSER \"root\"\n", "docker/user", " USER \"root\"\n"},
		{"quoted, a variable", "FROM alpine\nARG U=root\nUSER \"$U\"\n", "docker/user", " USER \"$U\", root by default\n"},
		{"no variable between single quotes", "FROM alpine\nARG U=root\nUSER '$U'\n", "docker/user", ""},
		{"a form not read", "FROM alpine\nARG U=xroot\nUSER ${U#x}\n", "docker/user", "undetermined USER ${U#x}: the file does not say what its variable holds\n"},
		{"one of two stages", "FROM scratch AS a-amd64\nUSER root\nFROM scratch AS a-arm64\nUSER 1\nFROM a-$TARGETARCH\n", "docker/user", " USER root\n"},
		{"two stages of a name", "FROM scratch AS a\nUSER root\nFROM scratch AS a\nUSER 1\nFROM a\n", "docker/user", ""},
		{"kept for the next stage", "FROM scratch AS a\nUSER 1\nONBUILD USER root\nFROM a\n", "docker/user", " USER root\n"},

		{"the file a secret is in", "FROM scratch\nENV POSTGRES_PASSWORD_FILE=/run/secrets/pg\n", "docker/no-secret", ""},
		{"no file", "FROM scratch\nENV POSTGRES_PASSWORD_FILE=hunter2\n", "docker/no-secret", " ENV POSTGRES_PASSWORD_FILE carries a value\n"},
		{"a tokenizer", "FROM scratch\nENV TOKENIZERS_PARALLELISM=false\n", "docker/no-secret", ""},
		{"a tokenizer's token", "FROM scratch\nENV TOKENIZER_TOKEN=hunter2\n", "docker/no-secret", " ENV TOKENIZER_TOKEN carries a value\n"},
		{"a blank of another kind", "FROM scratch\nENV A=1\fDB_PASSWORD=hunter2\n", "docker/no-secret", " ENV DB_PASSWORD carries a value\n"},
	} {
		if got := saidOf(t, c.body)[c.rule]; got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// TestManyStagesOfManyNames: stages that each may start from any one before
// them are followed once each.
func TestManyStagesOfManyNames(t *testing.T) {
	body := strings.Repeat("FROM s-$TARGETARCH AS s-x\nENV A=$A\n", 60)
	if got := saidOf(t, body)["docker/user"]; !strings.Contains(got, "no USER in the runtime stage") {
		t.Errorf("%q", got)
	}
}

// TestAVariableThatDoublesIsNotKnown: sixty lines that each write the one
// before twice are answered without being written out, and the length of a
// value the file gives is no doubt.
func TestAVariableThatDoublesIsNotKnown(t *testing.T) {
	var body strings.Builder
	body.WriteString("FROM scratch\nENV V0=xxxxxxxxxx\n")
	for i := range 60 {
		fmt.Fprintf(&body, "ENV V%d=${V%d}${V%d}\n", i+1, i, i)
	}
	const unknown = ": the file does not say what its variable holds\n"
	for user, want := range map[string]string{
		"$V60":                               "undetermined USER $V60" + unknown,
		"$V3":                                "",
		"$V60$V0" + strings.Repeat("$V8", 9): "undetermined USER $V60$V0" + strings.Repeat("$V8", 9) + unknown,
		"${V60:+root}":                       "undetermined USER ${V60:+root}" + unknown,
	} {
		if got := saidOf(t, body.String()+"USER "+user+"\n")["docker/user"]; got != want {
			t.Errorf("USER %s: %.200q, want %q", user, got, want)
		}
	}
	long := "FROM scratch\nENV P=" + strings.Repeat("/opt/bin:", 1000) + "\nENV U=root\nUSER $U\n"
	if got := saidOf(t, long)["docker/user"]; got != " USER $U, root by default\n" {
		t.Errorf("beside a long value: %q", got)
	}
}

// TestAnEscapeEscapesWhereTheBuilderSaysSo: two escapes at the end of a line
// are one character and continue nothing, an escape between apostrophes is a
// character like another, for the builder and for a here-document's shell,
// and a here-document opened without "-" ends on no indented line.
func TestAnEscapeEscapesWhereTheBuilderSaysSo(t *testing.T) {
	const root = " no USER in the runtime stage, so root\n"
	for _, c := range []struct{ name, body, rule, want string }{
		{"two escapes at the end", "FROM scratch\nRUN echo a\\\\\nUSER root\n", "docker/user", " USER root\n"},
		{"one between apostrophes, then a secret", `FROM scratch` + "\n" + `ENV A='\' API_TOKEN=hunter2` + "\n", "docker/no-secret", " ENV API_TOKEN carries a value\n"},
		{"one inside a user's name", `FROM scratch` + "\n" + `USER 'ro\ot'` + "\n", "docker/user", ""},
		{"one before a here-document", "FROM scratch\nRUN echo '\\' <<EOF\nUSER nobody\nEOF\n", "docker/user", root},
		{"an indented end", "FROM scratch\nRUN cat <<EOF\n\tEOF\nUSER nobody\nEOF\n", "docker/user", root},
	} {
		if got := saidOf(t, c.body)[c.rule]; got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
