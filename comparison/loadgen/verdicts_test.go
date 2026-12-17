package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"testing"

	"github.com/mlagarrigue/sluice/comparison/loadgen/stats"
)

// TestVerdicts: a synthetic campaign of 21 rounds, one family, three
// contenders — fast is three steps and 20 % of p99 ahead of base, twin is
// base again. The declared comparisons come out one line each per metric,
// fast ahead of base, twin equivalent to it; an undeclared pair is not
// judged, and a family short of rounds is refused.
func TestVerdicts(t *testing.T) {
	var in strings.Builder
	step := func(k int) float64 { return math.Round(100 * math.Pow(1.05, float64(k))) }
	for r := 1; r <= 21; r++ {
		jitter := float64(r%3) * 0.01
		for _, c := range []struct {
			name string
			k    int
			p99  float64
		}{{"base", 40, 10}, {"fast", 43, 8}, {"twin", 40, 10}} {
			fmt.Fprintf(&in, `{"scenario":"unit","proto":"h1","contender":%q,"round":%d,"capacity_rps":%v,"p99_ms":%v}`+"\n",
				c.name, r, step(c.k), c.p99*(1+jitter+float64(len(c.name))*0.001))
		}
	}
	var out bytes.Buffer
	if err := runVerdicts(strings.NewReader(in.String()), "fast:base,twin:base", stats.DefaultFloors, &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		var l verdictLine
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatal(err)
		}
		if l.Family != "unit/h1" || l.Rounds != 20 || l.Holm == 0 {
			t.Fatalf("%+v", l)
		}
		got[l.Name+" "+l.Metric] = l.Verdict
	}
	want := map[string]string{
		"fast vs base capacity": "faster", "fast vs base p99": "faster",
		"twin vs base capacity": "equivalent", "twin vs base p99": "equivalent",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("verdicts %v, want %v", got, want)
	}

	short := strings.Join(strings.Split(in.String(), "\n")[:30], "\n")
	if err := runVerdicts(strings.NewReader(short), "fast:base", stats.DefaultFloors, &out); err == nil {
		t.Fatal("ten rounds judged")
	}
	if err := runVerdicts(strings.NewReader(in.String()), "fast", stats.DefaultFloors, &out); err == nil {
		t.Fatal("a comparison with one side accepted")
	}
}

// A comparison that was declared and has no round in common is an error
// that names it: dropping it would shrink Holm's family to what the data
// happened to hold.
func TestVerdictsRefuseADeclaredComparisonWithNoCommonRound(t *testing.T) {
	var in strings.Builder
	for r := 1; r <= 21; r++ {
		fmt.Fprintf(&in, `{"scenario":"unit","proto":"h1","contender":"a","round":%d,"capacity_rps":1000,"p99_ms":10}`+"\n", r)
		fmt.Fprintf(&in, `{"scenario":"unit","proto":"h1","contender":"b","round":%d,"capacity_rps":1000,"p99_ms":10}`+"\n", r+100)
	}
	err := runVerdicts(strings.NewReader(in.String()), "a:b", stats.DefaultFloors, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "a vs b") {
		t.Fatalf("error %v, want one naming the comparison a vs b", err)
	}
}

// A family with no fixed point has no p99 in any round: its comparisons
// are judged on capacity alone, and Holm's family is those.
func TestVerdictsJudgeACapacityOnlyFamily(t *testing.T) {
	var in strings.Builder
	for r := 1; r <= 21; r++ {
		for _, c := range []string{"a", "b"} {
			fmt.Fprintf(&in, `{"scenario":"unit","proto":"h1","contender":%q,"round":%d,"capacity_rps":704}`+"\n", c, r)
		}
	}
	var out bytes.Buffer
	if err := runVerdicts(strings.NewReader(in.String()), "a:b", stats.DefaultFloors, &out); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(out.String(), "\n"); lines != 1 || !strings.Contains(out.String(), `"metric":"capacity"`) {
		t.Errorf("verdicts %q, want the one capacity line", out.String())
	}
}

// Once a contender of the family has a p99, a declared pair without a p99
// round in common is an error naming the metric, not a comparison left out.
func TestVerdictsRefuseAPairWithoutCommonP99WhenAnotherHasOne(t *testing.T) {
	var in strings.Builder
	for r := 1; r <= 21; r++ {
		fmt.Fprintf(&in, `{"scenario":"unit","proto":"h1","contender":"a","round":%d,"capacity_rps":704}`+"\n", r)
		fmt.Fprintf(&in, `{"scenario":"unit","proto":"h1","contender":"b","round":%d,"capacity_rps":704}`+"\n", r)
		fmt.Fprintf(&in, `{"scenario":"unit","proto":"h1","contender":"c","round":%d,"capacity_rps":704,"p99_ms":10}`+"\n", r)
	}
	err := runVerdicts(strings.NewReader(in.String()), "a:b", stats.DefaultFloors, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "a vs b (p99)") {
		t.Fatalf("error %v, want one naming a vs b (p99)", err)
	}
}

// Declared pairs whose family holds no metric at all are an error.
func TestVerdictsRefuseAFamilyWithNoMetric(t *testing.T) {
	in := `{"scenario":"unit","proto":"h1","contender":"a","round":1}` + "\n" +
		`{"scenario":"unit","proto":"h1","contender":"b","round":1}` + "\n"
	if err := runVerdicts(strings.NewReader(in), "a:b", stats.DefaultFloors, io.Discard); err == nil {
		t.Fatal("a family with no metric was passed over")
	}
}

// A pair is declared for the campaign, not for a family: one family of two
// may hold it, but a pair no family holds is a typo and is refused.
func TestVerdictsRefuseAPairNoFamilyHolds(t *testing.T) {
	var in strings.Builder
	for r := 1; r <= 21; r++ {
		for _, proto := range []string{"h1", "h2"} {
			for _, c := range []string{"a", "b"} {
				if proto == "h2" && c == "b" {
					continue // b is only in h1
				}
				fmt.Fprintf(&in, `{"scenario":"unit","proto":%q,"contender":%q,"round":%d,"capacity_rps":704}`+"\n", proto, c, r)
			}
		}
	}
	if err := runVerdicts(strings.NewReader(in.String()), "a:b", stats.DefaultFloors, io.Discard); err != nil {
		t.Fatalf("a pair held by one family of two: %v", err)
	}
	err := runVerdicts(strings.NewReader(in.String()), "a:b,a:typo", stats.DefaultFloors, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "a:typo") {
		t.Fatalf("error %v, want one naming a:typo", err)
	}
}

// A pair named twice, or once each way, would count twice in Holm's family
// and move its thresholds: it is refused, and named.
func TestParsePairsRefuseAPairDeclaredTwice(t *testing.T) {
	for _, compare := range []string{"a:b,a:b", "a:b,b:a", "a:b,c:d,b:a"} {
		_, err := parsePairs(compare)
		if err == nil || !strings.Contains(err.Error(), "a:b") {
			t.Errorf("-compare %q: error %v, want one naming the pair a:b", compare, err)
		}
	}
	if _, err := parsePairs("a:b,a:c,b:c"); err != nil {
		t.Errorf("three different pairs: %v", err)
	}
}

// A family that is refused leaves nothing written for the one judged
// before it: a report never reads half a campaign's verdicts.
func TestVerdictsWriteNothingWhenALaterFamilyIsRefused(t *testing.T) {
	var in strings.Builder
	for r := 1; r <= 21; r++ {
		for _, c := range []string{"a", "b"} {
			fmt.Fprintf(&in, `{"scenario":"unit","proto":"h1","contender":%q,"round":%d,"capacity_rps":704}`+"\n", c, r)
		}
		fmt.Fprintf(&in, `{"scenario":"unit","proto":"h2","contender":"a","round":%d,"capacity_rps":704}`+"\n", r)
		fmt.Fprintf(&in, `{"scenario":"unit","proto":"h2","contender":"b","round":%d,"capacity_rps":704}`+"\n", r+100)
	}
	var out bytes.Buffer
	if err := runVerdicts(strings.NewReader(in.String()), "a:b", stats.DefaultFloors, &out); err == nil {
		t.Fatal("a family without a common round was judged")
	}
	if out.Len() != 0 {
		t.Errorf("the judged family's verdicts were written before the refusal: %q", out.String())
	}
}
