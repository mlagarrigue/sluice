package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/mlagarrigue/sluice/comparison/loadgen/stats"
)

// The verdicts of a campaign (§7.4), from its rounds. The input is one
// JSON line per contender per round, the two primary metrics on it:
//
//	{"scenario":"unit","proto":"h1","contender":"sluice-std","round":1,"capacity_rps":8000,"p99_ms":11.2}
//
// The comparisons are declared before the campaign (-compare a:b,…), and
// a family is a scenario × a protocol over both metrics: every declared
// comparison of the family is judged together, Holm over all of them. A
// round where either side is missing is not a round of that comparison.
// Both metrics are judged where a contender of the family took them, and a
// declared comparison with no round in common on one of them is an error,
// never dropped: Holm's family is the declared pairs over the metrics taken.
// A metric no contender of the family took (a family without an eligible
// fixed point has no p99) is not judged there. A declared pair no family
// holds is an error too, and nothing is written when any is refused.

// observation is one contender's round.
type observation struct {
	Scenario  string   `json:"scenario"`
	Proto     string   `json:"proto"`
	Contender string   `json:"contender"`
	Round     int      `json:"round"`
	Capacity  *float64 `json:"capacity_rps"`
	P99       *float64 `json:"p99_ms"`
}

// verdictLine is what the command writes, one per comparison per metric.
type verdictLine struct {
	Family string `json:"family"` // scenario/proto
	stats.Result
}

// runVerdicts reads the rounds from in, judges the declared comparisons
// family by family, and writes one line per comparison and metric.
func runVerdicts(in io.Reader, compare string, floors stats.Floors, out io.Writer) error {
	pairs, err := parsePairs(compare)
	if err != nil {
		return err
	}
	type key struct{ family, contender string }
	byRound := map[key]map[int]observation{}
	took := map[string]map[stats.Metric]bool{} // per family, the metrics some round holds
	var families []string
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for line := 1; sc.Scan(); line++ {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var o observation
		if err := json.Unmarshal(sc.Bytes(), &o); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
		if o.Scenario == "" || o.Proto == "" || o.Contender == "" || o.Round <= 0 {
			return fmt.Errorf("line %d: scenario, proto, contender and a positive round are required", line)
		}
		fam := o.Scenario + "/" + o.Proto
		if !slices.Contains(families, fam) {
			families = append(families, fam)
		}
		k := key{fam, o.Contender}
		if byRound[k] == nil {
			byRound[k] = map[int]observation{}
		}
		if _, dup := byRound[k][o.Round]; dup {
			return fmt.Errorf("line %d: %s round %d twice in %s", line, o.Contender, o.Round, fam)
		}
		byRound[k][o.Round] = o
		if took[fam] == nil {
			took[fam] = map[stats.Metric]bool{}
		}
		for _, m := range []stats.Metric{stats.Capacity, stats.P99} {
			if _, ok := metricOf(o, m); ok {
				took[fam][m] = true
			}
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	for _, p := range pairs {
		if !slices.ContainsFunc(families, func(fam string) bool {
			return byRound[key{fam, p[0]}] != nil && byRound[key{fam, p[1]}] != nil
		}) {
			return fmt.Errorf("-compare %s:%s: no family holds both contenders", p[0], p[1])
		}
	}
	// Nothing is written unless every family is judged.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, fam := range families {
		// A measure no contender of the family took is not judged there: a
		// family without an eligible fixed point has its capacity alone.
		var taken []stats.Metric
		for _, m := range []stats.Metric{stats.Capacity, stats.P99} {
			if took[fam][m] {
				taken = append(taken, m)
			}
		}
		var family []stats.Comparison
		declared := 0
		for _, p := range pairs {
			ra, rb := byRound[key{fam, p[0]}], byRound[key{fam, p[1]}]
			if ra == nil || rb == nil {
				continue // the pair is not in this family
			}
			declared++
			for _, m := range taken {
				c := stats.Comparison{Name: p[0] + " vs " + p[1], Metric: m}
				for _, r := range slices.Sorted(maps.Keys(ra)) {
					a, okA := metricOf(ra[r], m)
					b, okB := metricOf(rb[r], m)
					if okA && okB {
						c.A, c.B = append(c.A, a), append(c.B, b)
					}
				}
				if len(c.A) == 0 {
					return fmt.Errorf("%s: %s (%s): no round in common, and a declared comparison is not dropped", fam, c.Name, m)
				}
				family = append(family, c)
			}
		}
		if declared > 0 && len(taken) == 0 {
			return fmt.Errorf("%s: the declared comparisons have no metric in any round", fam)
		}
		if len(family) == 0 {
			continue
		}
		results, err := stats.Judge(family, floors)
		if err != nil {
			return fmt.Errorf("%s: %w", fam, err)
		}
		for i := range results {
			if err := enc.Encode(verdictLine{Family: fam, Result: results[i]}); err != nil {
				return err
			}
		}
	}
	_, err = out.Write(buf.Bytes())
	return err
}

func metricOf(o observation, m stats.Metric) (float64, bool) {
	p := o.Capacity
	if m == stats.P99 {
		p = o.P99
	}
	if p == nil {
		return 0, false
	}
	return *p, true
}

// parsePairs reads "a:b,a:c" into the declared comparisons.
func parsePairs(s string) ([][2]string, error) {
	var pairs [][2]string
	for part := range strings.SplitSeq(s, ",") {
		a, b, ok := strings.Cut(strings.TrimSpace(part), ":")
		if !ok || a == "" || b == "" || a == b {
			return nil, fmt.Errorf("-compare %q: want contender:contender, comma-separated", s)
		}
		// Once a pair counts twice in Holm's family, whichever way it is written.
		if i := slices.IndexFunc(pairs, func(p [2]string) bool { return p == [2]string{a, b} || p == [2]string{b, a} }); i >= 0 {
			return nil, fmt.Errorf("-compare: %s:%s is already declared as %s:%s", a, b, pairs[i][0], pairs[i][1])
		}
		pairs = append(pairs, [2]string{a, b})
	}
	if len(pairs) == 0 {
		return nil, errors.New("-compare names no comparison")
	}
	return pairs, nil
}

// verdictsFile opens the rounds -verdicts names, "-" for stdin.
func verdictsFile(name string) (io.ReadCloser, error) {
	if name == "-" {
		return io.NopCloser(os.Stdin), nil
	}
	return os.Open(name) //nolint:gosec // G304: the file is the flag's
}
