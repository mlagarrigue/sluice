package quic

import (
	"fmt"
	"strings"
	"testing"
)

// fmt hands %w and %p to no method: it prints the operand itself, by
// reflection, from depth zero. A Listener and a Stream still show no secret
// there, because what they hold is behind a pointer, printed as an address
// below the first level.
func TestAListenerAndAStreamUnderWAndPShowNoSecret(t *testing.T) {
	l, c, _, secrets := established(t, ListenerConfig{})
	quiet := &Listener{lcfg: l.lcfg} // what the live listener holds that matters, with no goroutine writing to it
	for name, v := range map[string]any{"*Listener": quiet, "*Stream": &Stream{id: 4, conn: c}} {
		for _, verb := range []string{"%w", "%p"} {
			out := printedBy(verb, v)
			for sname, k := range secrets {
				for _, form := range secretForms(k) {
					if strings.Contains(out, form) {
						t.Errorf("%s under %s shows %s as %q", name, verb, sname, form)
					}
				}
			}
		}
	}
}

// printedBy prints v with a verb vet and staticcheck refuse to see on it:
// the verb is what these tests are about.
func printedBy(verb string, v any) string { return fmt.Sprintf(verb, v) }
