package sluice_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// scripts/check-links.sh fails on an address that does not answer, so one
// that nobody follows must never be fetched: a reserved example name or an
// address the text cuts short keeps the weekly pass red, and the day a real
// page goes, nothing changes colour. curl is stubbed and answers 404 to
// everything, over a repository holding one document.
func TestLinkCheckFetchesOnlyWhatAReaderFollows(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	script, err := os.ReadFile("scripts/check-links.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, url string
		fetched   bool
	}{
		{"a page", "https://www.rfc-editor.org/rfc/rfc9000", true},
		{"a name that only contains the word", "https://example.company.dev/a", true},
		{"a path that only contains the word", "https://pkg.go.dev/example.com", true},
		{"a reserved top-level name", "https://idp.example", false},
		{"a reserved top-level name with a path", "https://api.shop.example/v1", false},
		{"an example domain with nothing after it", "https://example.com", false},
		{"a host of an example domain", "https://db.example.org:8443/x", false},
		{"an address the text cuts short", "https://slsa.dev/provenance/…", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, bin := t.TempDir(), t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "scripts"), 0o700); err != nil {
				t.Fatal(err)
			}
			for path, text := range map[string]string{
				filepath.Join(dir, "scripts", "check-links.sh"): string(script),
				filepath.Join(dir, "page.md"):                   "See `" + tc.url + "`.\n",
				filepath.Join(bin, "curl"):                      "#!/bin/sh\nprintf 404\n",
			} {
				if err := os.WriteFile(path, []byte(text), 0o700); err != nil { //nolint:gosec // G306: the script and the stub are run, by this test alone
					t.Fatal(err)
				}
			}
			for _, args := range [][]string{{"init", "-q"}, {"add", "page.md"}} {
				if out, err := exec.Command(git, append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil { //nolint:gosec // G204: git, on this test's own directory
					t.Fatalf("git %v: %v\n%s", args, err, out)
				}
			}
			cmd := exec.Command("sh", filepath.Join(dir, "scripts", "check-links.sh")) //nolint:gosec // G204: the repository's script, copied above
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "TMPDIR="+bin)
			out, err := cmd.CombinedOutput()
			if fetched := strings.Contains(string(out), tc.url+" answered 404"); fetched != tc.fetched {
				t.Fatalf("fetched %v, want %v:\n%s", fetched, tc.fetched, out)
			}
			if (err != nil) != tc.fetched {
				t.Fatalf("exit %v, want a failure %v:\n%s", err, tc.fetched, out)
			}
		})
	}
}
