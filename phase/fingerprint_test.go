package phase

import (
	"context"
	"strings"
	"testing"
)

// TestFingerprintIsStable pins the fingerprint of one job. It is stored in
// every record and compared on every run, so a change to what it hashes —
// a field renamed in the struct it marshals, as Job.Logic becoming
// LogicVersion would have done — makes every stored record look like
// another job's and reruns every phase. Changing it is a decision, made by
// changing this value.
func TestFingerprintIsStable(t *testing.T) {
	j := Job{
		Name:         "ingest",
		Input:        Input{"day": "2026-11-14"},
		LogicVersion: 3,
		Phases: []Phase{
			{Name: "extract", Run: func(context.Context) (Counts, error) { return nil, nil }},
			{Name: "load", Run: func(context.Context) (Counts, error) { return nil, nil }},
		},
	}
	const want = "3badb68555cb547f0b1d014549f438525587981d41c91a8603026dd2c1c9458a"
	if got := j.startRecord().Fingerprint; got != want {
		t.Errorf("fingerprint %s, want %s", got, want)
	}
}

// The order of the phases is part of the fingerprint: two jobs whose phases
// are swapped do not share a record.
func TestFingerprintFollowsThePhasesOrder(t *testing.T) {
	run := func(context.Context) (Counts, error) { return nil, nil }
	load, extract := Phase{Name: "load", Run: run}, Phase{Name: "extract", Run: run}
	a := Job{Name: "j", Phases: []Phase{load, extract}}
	b := Job{Name: "j", Phases: []Phase{extract, load}}
	if a.startRecord().Fingerprint == b.startRecord().Fingerprint {
		t.Error("swapped phases keep the fingerprint")
	}
}

// What is fingerprinted is hashed, and recorded, as JSON, which writes every
// invalid UTF-8 byte as the same replacement character: two inputs differing
// by such bytes alone would resume each other's run. Run refuses them, before
// it takes the lock.
func TestRunRefusesAFingerprintThatWouldLoseBytes(t *testing.T) {
	run := func(context.Context) (Counts, error) { t.Error("a phase ran"); return nil, nil }
	for name, j := range map[string]Job{
		"an Input value": {Input: Input{"file": "a\xffb"}, Phases: []Phase{{Name: "p", Run: run}}},
		"an Input key":   {Input: Input{"a\xffb": "file"}, Phases: []Phase{{Name: "p", Run: run}}},
		"a phase's name": {Phases: []Phase{{Name: "a\xffb", Run: run}}},
	} {
		j.Name, j.Store = "j", Dir(t.TempDir())
		if _, err := j.Run(t.Context()); err == nil || !strings.Contains(err.Error(), `a\xffb`) || !strings.Contains(err.Error(), "UTF-8") {
			t.Errorf("%s: Run = %v, want an error naming it and UTF-8", name, err)
		}
	}
}
