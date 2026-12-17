package interop

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The pass crosses the pairs scripts/interop-runner.sh --matrix prints: a list
// it could not read must fail there, with the address, rather than in a later
// job that names neither.
func TestMatrixFailsWithoutARunnerList(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq is not installed")
	}
	const (
		list   = `{"quic-go":{"image":"x/quic-go","role":"both"},"mvfst":{"image":"x/mvfst","role":"both"}}`
		unread = "cannot be read at https://raw.githubusercontent.com/"
	)
	for _, tc := range []struct {
		name, curl string
		fails      bool
		says       string
	}{
		{"the list", "printf '%s' '" + list + "'", false, `[{"peer":"quic-go","side":"server"},{"peer":"quic-go","side":"client"}]`},
		{"a host that answers 404", "echo 'curl: (22) 404' >&2; exit 22", true, unread},
		{"an empty answer", "exit 0", true, unread},
		{"a list cut short", "printf '%s' '{\"quic-go\":'; exit 18", true, unread},
		{"a page in place of the list", "printf '%s' '<html></html>'", true, unread},
		{"a list of nothing", "printf '%s' '{}'", true, unread},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			stub(t, bin, "curl", tc.curl)
			cmd := exec.Command("sh", "../scripts/interop-runner.sh", "--matrix")
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "UNPULLABLE=mvfst")
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.fails {
				t.Fatalf("exit %v, want a failure %v:\n%s", err, tc.fails, out)
			}
			if !strings.Contains(string(out), tc.says) {
				t.Fatalf("the output does not say %q:\n%s", tc.says, out)
			}
		})
	}
}
