package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// runTo runs the command with its output in a file, and returns the file's
// text and the run's error.
func runTo(t *testing.T, args ...string) (string, error) {
	t.Helper()
	out, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	runErr := run(args, out)
	b, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b), runErr
}

// TestTheGateFailsOnANewApplicableCVE: a PostgreSQL 14.0 with cert
// authentication carries CVE-2021-23214. The gate trips when it is new,
// and stays green when the earlier report had it already, or when nothing
// in pg_hba.conf reaches it.
func TestTheGateFailsOnANewApplicableCVE(t *testing.T) {
	settings := write(t, "settings.csv", "name,setting,unit\nserver_version,14.0,\n")
	cert := write(t, "cert.conf", "hostssl all all 0.0.0.0/0 cert\n")
	scram := write(t, "scram.conf", "hostssl all all 10.0.0.0/8 scram-sha-256\n")
	args := func(hba string, extra ...string) []string {
		return append([]string{"-pg-settings", settings, "-pg-hba", hba, "-components", "postgres", "-cve", "yes", "-goals", "security", "-output", "json"}, extra...)
	}

	before, err := runTo(t, args(scram)...)
	if err != nil {
		t.Fatal(err)
	}
	earlier := write(t, "before.json", before)

	_, err = runTo(t, args(cert, "-compare", earlier, "-fail-on", "cve")...)
	var gate gateError
	if !errors.As(err, &gate) || len(gate) != 1 || !strings.Contains(gate[0], "CVE-2021-23214") {
		t.Fatalf("a new applicable CVE: %v", err)
	}

	now, err := runTo(t, args(cert)...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runTo(t, args(cert, "-compare", write(t, "now.json", now), "-fail-on", "cve")...); err != nil {
		t.Errorf("the same CVE, already reported: %v", err)
	}
	if _, err := runTo(t, args(scram, "-compare", earlier, "-fail-on", "cve")...); err != nil {
		t.Errorf("does not apply: %v", err)
	}
}

func TestTheComparisonReadsAsText(t *testing.T) {
	settings := write(t, "settings.csv", "name,setting,unit\nserver_version,17.2,\nssl,off,\n")
	before, _ := runTo(t, "-pg-settings", settings, "-components", "postgres", "-output", "json", "-answer", "exposure=internet", "-pg-hba", write(t, "h", "local all all peer\n"))
	fixed := write(t, "fixed.csv", "name,setting,unit\nserver_version,17.2,\nssl,on,\n")
	out, err := runTo(t, "-pg-settings", fixed, "-components", "postgres", "-answer", "exposure=internet", "-pg-hba", write(t, "h", "local all all peer\n"),
		"-compare", write(t, "before.json", before))
	if err != nil || !strings.Contains(out, "resolved  postgres/ssl") || !strings.Contains(out, "1 resolved") {
		t.Errorf("%v\n%s", err, out)
	}
	out, err = runTo(t, "-root", t.TempDir(), "-compare", write(t, "before.json", before))
	if err != nil || !strings.Contains(out, "not read any more  postgres/ssl") || !strings.Contains(out, "0 resolved") ||
		!strings.Contains(out, "postgres ssl: off -> not in the report\n") || strings.Contains(out, "-> absent") {
		t.Errorf("without the settings: %v\n%s", err, out)
	}
	const trust = "host all all 10.0.0.0/8 trust\n"
	before, _ = runTo(t, "-components", "postgres", "-output", "json", "-pg-hba", write(t, "h", "host all postgres all reject\n"+trust))
	out, err = runTo(t, "-components", "postgres", "-pg-hba", write(t, "h", trust), "-compare", write(t, "before.json", before))
	if err != nil || !strings.Contains(out, "\n          no longer excepted: all all 10.0.0.0/8 trust in clear except all postgres 10.0.0.0/8, ") {
		t.Errorf("an exception that went: %v\n%s", err, out)
	}
	if _, err := runTo(t, "-pg-settings", fixed, "-compare", write(t, "x.json", "[]")); err == nil {
		t.Error("a file that is not a report was compared")
	}
}

// TestProposeWritesAndNeverReplaces: the files land in the directory
// named, and a second run refuses to write over them.
func TestProposeWritesAndNeverReplaces(t *testing.T) {
	settings := write(t, "settings.csv", "name,setting,unit\npassword_encryption,md5,\n")
	dir := filepath.Join(t.TempDir(), "fixes")
	if _, err := runTo(t, "-pg-settings", settings, "-propose", dir); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "sluice-audit.sql")) //nolint:gosec // G304: the test's own directory
	if err != nil || !strings.Contains(string(b), "password_encryption = 'scram-sha-256'") {
		t.Fatalf("%v\n%s", err, b)
	}
	if _, err := runTo(t, "-pg-settings", settings, "-propose", dir); err == nil {
		t.Error("a proposed file was replaced")
	}
}

// TestARuleWithNoInputIsListedAtTheEndOfTheReport: with a root and no
// process, the nofile rule has nothing to read; the text report ends on the
// rules in that case, one line an input, and the JSON report carries each
// in not_read, so that their silence is not read as a clean bill.
func TestARuleWithNoInputIsListedAtTheEndOfTheReport(t *testing.T) {
	root := t.TempDir()
	text, err := runTo(t, "-root", root, "-components", "linux", "-sources", "config")
	if err != nil {
		t.Fatal(err)
	}
	_, last, listed := strings.Cut(text, "not read, for want of their input")
	if !listed || !strings.Contains(last, "-root and -pid: linux/nofile\n") {
		t.Errorf("the text report does not list it:\n%s", text)
	}
	js, err := runTo(t, "-root", root, "-components", "linux", "-sources", "config", "-output", "json")
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		NotRead []struct{ Rule, Needs string } `json:"not_read"`
	}
	if err := json.Unmarshal([]byte(js), &report); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(report.NotRead, func(n struct{ Rule, Needs string }) bool { return n.Rule == "linux/nofile" }) {
		t.Errorf("not_read = %+v", report.NotRead)
	}
}

// TestAnInputMissingIsOneLineOfTheReport: a run given a Dockerfile and no
// selection has most rules not read; the report gives each input missing
// one line, the first rules it silences and how many others.
func TestAnInputMissingIsOneLineOfTheReport(t *testing.T) {
	text, err := runTo(t, "-dockerfile", write(t, "Dockerfile", "FROM scratch\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, last, _ := strings.Cut(text, "no clean bill\n")
	lines := strings.Split(strings.TrimSpace(last), "\n")
	inputs := map[string]bool{}
	for _, line := range lines {
		what, rules, ok := strings.Cut(line, ": ")
		if !ok || inputs[what] || strings.Count(rules, "/") > 3 {
			t.Errorf("not one line an input, naming three rules at most: %q", line)
		}
		inputs[what] = true
	}
	if !strings.Contains(last, "  the host's files, -root: ") || !strings.Contains(last, " more\n") {
		t.Errorf("the host's files are not among the inputs missing:\n%s", last)
	}
}

// TestAnAnswerIsCheckedWhereItIsGiven: a typo in -answer ends the run with
// the choices, before anything is read.
func TestAnAnswerIsCheckedWhereItIsGiven(t *testing.T) {
	for answer, want := range map[string]string{
		"exposure=internett": "want internet, private",
		"pools=sixty":        "want a whole number, or unknown",
		"colour=blue":        "no question is named",
		"exposure":           "want key=value",
		"exposure=internet":  "name what to read",
		"pools=unknown":      "name what to read",
	} {
		if _, err := runTo(t, "-answer", answer); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("-answer %s: err = %v, want %q", answer, err, want)
		}
	}
}
