package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The report is checked on readings written here rather than on a
// campaign's: a campaign takes hours and a machine of its own, and what
// has to be true of the report — every point of §5 present, zero
// published as a result, a verdict on the primary metrics and nowhere
// else, charts a parser accepts — is true of three stages as much as of
// thirty. Writing them by hand is also what discovers a field §5 asks for
// and no file of the campaign carries.

// synthetic writes a campaign directory: one family, two contenders,
// three rates, two rounds each. sluice-std groups (its counters say so),
// nethttp does not; nethttp crashes once at the top rate, sluice-std never.
func synthetic(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("matrix.json", `{
	  "name": "trial-unit", "trial": false, "rows": 100000,
	  "contenders": {"sluice-std": {"image": "sluice-study:doc", "args": []},
	                 "nethttp": {"image": "sluice-go-nethttp:standard-doc", "args": []}},
	  "families": [{"scenario": "unit", "proto": "h2",
	                "contenders": ["sluice-std", "nethttp"], "points": [1000, 2000]}]
	}`)

	write("summary.json", `{
	  "name": "trial-unit", "trial": false, "publishable": true,
	  "families": [{"family": "unit/h2",
	    "capacity": {"rounds": 2, "contenders": {
	      "sluice-std": {"median": 8000, "lo": 7600, "hi": 8400, "unstable": false, "values": [8000, 8000]},
	      "nethttp":    {"median": 4000, "lo": 3800, "hi": 4200, "unstable": true,  "values": [4000, 4200]}}},
	    "points": {"designated": 2000, "full_rounds": [1, 2],
	      "p99": {"rounds": 2, "contenders": {
	        "sluice-std": {"median": 11.2, "lo": 10.8, "hi": 11.6, "unstable": false, "values": [11.2, 11.3]},
	        "nethttp":    {"median": 24.5, "lo": 23.0, "hi": 26.0, "unstable": false, "values": [24.5, 24.9]}}}}}]
	}`)

	// One merged stage line, as chain.sh writes it: the generator's report
	// plus the collector's roles, crash, valid.
	line := func(rate int, p50, p99, rssKB float64, closed, overflows, bad int, crash string, batches, keys uint64) string {
		metrics := "null, \"end\": null"
		if batches > 0 {
			metrics = fmt.Sprintf(`{"batches": {"count": 0, "keys": 0}}, "end": {"batches": {"count": %d, "keys": %d}}`, batches, keys)
		}
		return fmt.Sprintf(`{"rate": %d, "conns": 50, "slo_ms": 25, "rtt_ms": 0, "held": true, "cause": "",
		  "sent": 20000, "ok": 20000, "bad_key": %d, "timed_out": 0, "errors": 0,
		  "status_4xx": 0, "status_5xx": 0, "refused": 0, "reset": 0, "connect_timeout": 0, "other": 0,
		  "closed": %d, "reconnects": 0,
		  "ttlb_ms": {"p50": %g, "p99": %g, "p999": %g},
		  "roles": {"web": {"cpu_s": 8.1, "rss_kb_max": %g, "established_max": 50,
		                    "listen_overflows": %d, "listen_drops": 0},
		            "db": {"connections": 16}},
		  "crash": "%s", "valid": true, "metrics": {"start": %s}}`,
			rate, bad, closed, p50, p99, p99*1.4, rssKB, overflows, crash, metrics)
	}

	var raw strings.Builder
	rec := func(contender, kind string, round, rate int, body string) {
		t.Helper()
		record := fmt.Sprintf(`{"family": "unit/h2", "measure": "capacity", "phase": "round", "round": %d,`+
			`"contender": %q, "attempt": 1, "kind": %q, "rate": %d, "line": %s}`,
			round, contender, kind, rate, body)
		// raw.jsonl is one record per line, as the campaign writes it: the
		// fixture's readable spacing is compacted away rather than fed as is.
		var one bytes.Buffer
		if err := json.Compact(&one, []byte(record)); err != nil {
			t.Fatalf("the fixture is not JSON: %v", err)
		}
		raw.Write(one.Bytes())
		raw.WriteString("\n")
	}
	for round := 1; round <= 2; round++ {
		// A warm-up measures nothing and must not reach a curve.
		rec("sluice-std", "warmup", round, 500, line(500, 99, 999, 1<<20, 0, 0, 0, "no", 0, 0))
		for i, rate := range []int{1000, 2000, 4000} {
			rec("sluice-std", "ramp", round, rate, line(rate, 2+float64(i), 6+2*float64(i), 18000+float64(i)*500, 0, 0, 0, "no", 1000, 8000))
			crash := "no"
			if rate == 4000 {
				crash = "yes: pid/restarts 11 -> 12, oom/running true true"
			}
			rec("nethttp", "ramp", round, rate, line(rate, 3+float64(i), 9+4*float64(i), 42000+float64(i)*900, 7, 3, 0, crash, 0, 0))
		}
	}
	write("raw.jsonl", raw.String())

	write("verdicts.jsonl", `{"family":"unit/h2","name":"sluice-std vs nethttp","metric":"capacity","rounds":2,"wins":2,"losses":0,"p":0.5,"holm_threshold":0.025,"gap":1,"lo":1,"hi":1,"percent":"+5.0%","margin":1,"verdict":"faster"}
{"family":"unit/h2","name":"sluice-std vs nethttp","metric":"p99","rounds":2,"wins":2,"losses":0,"p":0.5,"holm_threshold":0.05,"gap":0.46,"lo":0.44,"hi":0.48,"percent":"-54.0%","margin":0.05,"verdict":"faster"}
`)
	return dir
}

func TestReportCoversSection5(t *testing.T) {
	dir := synthetic(t)
	out := filepath.Join(t.TempDir(), "report")
	if err := run(dir, "", "", out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "COMPARISON.md")) //nolint:gosec // G304: the directory is the test's own
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)

	// §5's nine points, in the order the study lists them.
	points := []string{
		"### What is measured",
		"### Latency and memory against the rate",
		"### The short table",
		"### Why",
		"### Verdicts",
		"### Batch size observed",
		"### Wrong answers",
		"### Per stage: the server's closures, the accept queue, the errors",
		"### Crashes",
	}
	at := -1
	for _, p := range points {
		i := strings.Index(doc, p)
		if i < 0 {
			t.Errorf("§5: %q is missing from the report", p)
			continue
		}
		if i < at {
			t.Errorf("§5: %q comes out of order", p)
		}
		at = i
	}

	// The scope of Holm is written beside the verdicts (§5.5, §7.4).
	for _, want := range []string{
		"Holm's correction holds over a family",
		"not over the publication",
		"primary metrics only",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the verdicts' scope does not say %q", want)
		}
	}

	// A verdict on each primary metric, and none anywhere else: the short
	// table publishes medians and intervals without one.
	for _, want := range []string{
		"| sluice-std vs nethttp | capacity | **faster** | +5.0% | 1.00 – 1.00 steps |",
		"| sluice-std vs nethttp | p99 | **faster** | -54.0% | ×0.44 – ×0.48 |",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the verdict table is missing %q", want)
		}
	}
	if n := strings.Count(doc, "**faster**"); n != 2 {
		t.Errorf("%d verdicts in the report, want the two primary metrics' only", n)
	}

	// Zero is a result: the counters are published even when nothing
	// happened (§5.7 to §5.9).
	for _, want := range []string{
		"| sluice-std | 0 | 120,000 |",              // wrong answers, none over the six stages
		"| sluice-std | 1000 | 2 | 0 | 0 | 0 | 0 |", // closures and the accept queue, none in two stages
		"| sluice-std | 0 | — |",                    // crashes, none
		"| nethttp | 2 | yes: pid/restarts",         // and the two that happened, with their cause
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the report does not publish %q", want)
		}
	}
	if !strings.Contains(doc, "| nethttp | 1000 | 2 | 14 | 0 | 6 | 0 |") {
		t.Error("the stage table loses the server's closures or the accept queue's overflows")
	}

	// The capacity with its interval, and the unstable one marked.
	if !strings.Contains(doc, "8000 req/s (7600 – 8400)") {
		t.Error("the short table does not publish the capacity and its interval")
	}
	if !strings.Contains(doc, "4000 req/s (3800 – 4200), **unstable**") {
		t.Error("an unstable capacity is published as if it were steady")
	}

	// The batch size of the variant that groups, and the silence of the one
	// that does not (§5.6).
	if !strings.Contains(doc, "| sluice-std | 6,000 | 48,000 | 8.00 |") {
		t.Error("the batch size observed is not what the counters say")
	}
	if !strings.Contains(doc, "| nethttp | — | — | no grouping counter |") {
		t.Error("a contender without a grouping counter must be named all the same")
	}

	// The two columns cost.sh counts are left empty, and said to be.
	if !strings.Contains(doc, "Lines of code and dependencies are counted by comparison/chain/cost.sh") {
		t.Error("the report does not say why two columns of §5.3 are empty")
	}
	// The three sentences are the author's, and the hole is visible.
	if !strings.Contains(doc, "**To write, three sentences:**") {
		t.Error("§5.4 is neither written nor marked as to write")
	}
}

func TestReportChartsParse(t *testing.T) {
	dir := synthetic(t)
	out := filepath.Join(t.TempDir(), "report")
	if err := run(dir, "", "", out); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"unit-h2-apparatus.svg", "unit-h2-latency.svg", "unit-h2-memory.svg"} {
		b, err := os.ReadFile(filepath.Join(out, name)) //nolint:gosec // G304: idem
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		d := xml.NewDecoder(strings.NewReader(string(b)))
		for {
			if _, err := d.Token(); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Fatalf("%s is not well-formed XML: %v", name, err)
			}
		}
		if !strings.Contains(string(b), `xmlns="http://www.w3.org/2000/svg"`) {
			t.Errorf("%s carries no SVG namespace", name)
		}
	}
	// A warm-up stage must not reach a curve: its p99 of 999 ms would
	// flatten every real point against the frame.
	b, err := os.ReadFile(filepath.Join(out, "unit-h2-latency.svg")) //nolint:gosec // G304: idem
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "999") {
		t.Error("a warm-up stage reached the latency chart")
	}
	// Both contenders, p50 and p99, are in the legend.
	for _, want := range []string{"sluice-std p50", "sluice-std p99", "nethttp p50", "nethttp p99"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the latency chart has no series %q", want)
		}
	}
}

func TestReportRefusesAnIncompleteCampaign(t *testing.T) {
	dir := synthetic(t)
	if err := os.Remove(filepath.Join(dir, "raw.jsonl")); err != nil {
		t.Fatal(err)
	}
	err := run(dir, "", "", filepath.Join(t.TempDir(), "report"))
	if err == nil || !strings.Contains(err.Error(), "raw.jsonl") {
		t.Errorf("a campaign without its stages: %v, want an error naming raw.jsonl", err)
	}
	if _, err := read(t.TempDir(), "nowhere.jsonl"); err == nil {
		t.Error("an empty directory passed for a campaign")
	}
}

func TestReportSaysATrialIsNotPublishable(t *testing.T) {
	dir := synthetic(t)
	b, err := os.ReadFile(filepath.Join(dir, "summary.json")) //nolint:gosec // G304: idem
	if err != nil {
		t.Fatal(err)
	}
	trial := strings.Replace(string(b), `"publishable": true`, `"publishable": false`, 1)
	if trial == string(b) {
		t.Fatal("the fixture no longer says publishable")
	}
	if err := os.WriteFile(filepath.Join(dir, "summary.json"), []byte(trial), 0o600); err != nil { //nolint:gosec // G703: dir is this test's own TempDir
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "report")
	if err := run(dir, "", "", out); err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(filepath.Join(out, "COMPARISON.md")) //nolint:gosec // G703,G304: the directory is the test's own
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), "**Not publishable.**") {
		t.Error("a campaign that is not publishable produces a report that does not say so")
	}
}

// TestReportFillsTheWritingCost: with cost.sh's table, a contender whose
// matrix entry names its line gets its lines and dependencies, one that
// names none keeps the dash; a line the table lacks is refused, not
// published as nothing to count.
func TestReportFillsTheWritingCost(t *testing.T) {
	dir := synthetic(t)
	matrix := `{
	  "name": "trial-unit", "trial": false, "rows": 100000,
	  "contenders": {"sluice-std": {"image": "sluice-reference:local", "args": [], "cost": "sluice/reference"},
	                 "nethttp": {"image": "sluice-go-nethttp:standard-doc", "args": []}},
	  "families": [{"scenario": "unit", "proto": "h2",
	                "contenders": ["sluice-std", "nethttp"], "points": [1000, 2000]}]
	}`
	if err := os.WriteFile(filepath.Join(dir, "matrix.json"), []byte(matrix), 0o600); err != nil {
		t.Fatal(err)
	}
	cost := filepath.Join(t.TempDir(), "cost.tsv")
	table := "contender\tversion\tlines\tcontract lines\tdirect deps\tall deps\tconcepts\n" +
		"sluice\treference\t430\t283\t1\t4\tgateway\n"
	if err := os.WriteFile(cost, []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "report")
	if err := run(dir, "", cost, out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "COMPARISON.md")) //nolint:gosec // G304: the directory is the test's own
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	if !strings.Contains(doc, "| sluice-std | 430 (+283 contract) | 1 direct, 4 in all |") {
		t.Error("the cost line the matrix names is not in the short table")
	}
	if !strings.Contains(doc, "| nethttp | — | — |") || !strings.Contains(doc, "comparison/chain/cost.sh's (§1.1)") {
		t.Error("a contender without a cost line keeps the dash, and the source is named")
	}
	if err := os.WriteFile(cost, []byte("contender\tversion\tlines\tcontract lines\tdirect deps\tall deps\tconcepts\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(dir, "", cost, filepath.Join(t.TempDir(), "r")); err == nil || !strings.Contains(err.Error(), "sluice/reference") {
		t.Errorf("a cost line the table lacks: %v, want a refusal naming it", err)
	}
}

// TestReportOfATrialNeedsNoVerdicts: loadgen -verdicts refuses a trial's
// rounds, so a trial's report is written without the file; a campaign
// that is no trial still needs it.
func TestReportOfATrialNeedsNoVerdicts(t *testing.T) {
	dir := synthetic(t)
	if err := os.Remove(filepath.Join(dir, "verdicts.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := run(dir, "", "", filepath.Join(t.TempDir(), "report")); err == nil || !strings.Contains(err.Error(), "verdicts.jsonl") {
		t.Errorf("a campaign that is no trial, without its verdicts: %v, want an error naming the file", err)
	}
	m := filepath.Join(dir, "matrix.json")
	b, err := os.ReadFile(m) //nolint:gosec // G304: the directory is the test's own
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m, bytes.Replace(b, []byte(`"trial": false`), []byte(`"trial": true`), 1), 0o600); err != nil { //nolint:gosec // G703: the directory is the test's own
		t.Fatal(err)
	}
	if err := run(dir, "", "", filepath.Join(t.TempDir(), "report")); err != nil {
		t.Errorf("a trial without verdicts: %v, want its report", err)
	}
}

// A §5 counter missing from raw.jsonl — a campaign written before the
// counter existed, or a collector that lost it — was read as 0 and
// published as "0", which the report holds to be a result. The read refuses
// the line instead, naming the counter, as the head of read.go promises.
func TestAMissingCounterIsRefusedNotPublishedAsZero(t *testing.T) {
	dir := synthetic(t)
	p := filepath.Join(dir, "raw.jsonl")
	b, err := os.ReadFile(p) //nolint:gosec // G304: the test's own fixture
	if err != nil {
		t.Fatal(err)
	}
	stripped := regexp.MustCompile(`"listen_overflows":\d+,`).ReplaceAll(b, nil)
	if len(stripped) == len(b) {
		t.Fatal("fixture: listen_overflows not found")
	}
	if err := os.WriteFile(p, stripped, 0o600); err != nil { //nolint:gosec // G703: the test's own fixture
		t.Fatal(err)
	}
	err = run(dir, "", "", filepath.Join(t.TempDir(), "report"))
	if err == nil || !strings.Contains(err.Error(), "roles.web.listen_overflows") {
		t.Fatalf("a raw.jsonl without listen_overflows was read: %v", err)
	}
}

// An attempt the apparatus invalidated stays in raw.jsonl, written before
// the campaign replays it (campaign.repeat): the §5.2 curves take the
// replay alone. They took both, so a rejected attempt at 100 ms pulled a
// curve whose stage read 2 ms.
func TestCurvesLeaveOutAnInvalidatedAttempt(t *testing.T) {
	mk := func(valid bool, p50 float64) stage {
		var l stageLine
		l.Rate, l.Valid, l.OK = 1000, valid, 1000
		l.TTLB.P50, l.TTLB.P99 = p50, p50*2
		return stage{family: "unit/h2", contender: "c", measure: "capacity", kind: "ramp", round: 1, line: l}
	}
	in := &inputs{stages: []stage{mk(true, 2)}}
	if lat := curves(in, "unit/h2")[0].latency; lat[0].points[0].y != 2 {
		t.Fatalf("witness: p50 = %v, want 2", lat[0].points[0].y)
	}
	in = &inputs{stages: []stage{mk(false, 100), mk(true, 2)}}
	if lat := curves(in, "unit/h2")[0].latency; lat[0].points[0].y != 2 {
		t.Errorf("an invalidated attempt moves the curve: p50 = %v, want the replay's 2", lat[0].points[0].y)
	}
}

// stageOf is one valid stage of a hand-written campaign.
func stageOf(contender, measure string, rate, ok int, p50, rtt float64) stage {
	var l stageLine
	l.Rate, l.Valid, l.Sent, l.OK, l.RTT = rate, true, 1000, ok, rtt
	l.TTLB.P50, l.TTLB.P99 = p50, p50*2
	return stage{family: "unit/h2", contender: contender, measure: measure, kind: "ramp", round: 1, line: l}
}

// A contender's p50 and p99 are drawn in its colour, and the next
// contender's in another: the legend is the only other key to a line.
func TestLatencyChartGivesEachContenderOneColour(t *testing.T) {
	in := &inputs{stages: []stage{
		stageOf("c0", "capacity", 100, 1000, 1, 0), stageOf("c0", "capacity", 200, 1000, 2, 0),
		stageOf("c1", "capacity", 100, 1000, 1, 0), stageOf("c1", "capacity", 200, 1000, 2, 0),
	}}
	lat := curves(in, "unit/h2")[0].latency
	m := regexp.MustCompile(`l 22 0" stroke="(#[0-9a-f]{6})"`).FindAllStringSubmatch(chart("t", "ms", lat), -1)
	if len(m) != 4 {
		t.Fatalf("legend lines = %d, want 4", len(m))
	}
	if m[0][1] != m[1][1] {
		t.Errorf("c0 p50 is %s and c0 p99 is %s", m[0][1], m[1][1])
	}
	if m[1][1] == m[2][1] {
		t.Errorf("c0 p99 and c1 p50 share %s", m[1][1])
	}
}

// A stage the server never answered has no latency: the generator leaves
// its quantiles at zero, and a zero is not a measurement.
func TestCurvesLeaveOutAStageWithNoAnswer(t *testing.T) {
	in := &inputs{stages: []stage{stageOf("c", "capacity", 1000, 1000, 2, 0), stageOf("c", "capacity", 1050, 0, 0, 0)}}
	lat := curves(in, "unit/h2")[0].latency
	for _, s := range lat {
		for _, p := range s.points {
			if p.rate == 1050 {
				t.Errorf("%s: a stage with no answer is drawn at %v ms", s.name, p.y)
			}
		}
	}
}

// legendPxPerChar is the width the legend test allows a character of 12 px
// sans-serif: DejaVu Sans averages about 6.3 on the contenders' names, and
// the test does not render a font, it compares this estimate with the room
// from the entry's text to the image's right edge.
const legendPxPerChar = 7

// The rehearsal's families have 4, 5 and 9 contenders, each played under
// both measures. In every chart of a family a contender has one colour no
// other shares, and each legend entry, at the estimated width of its text,
// lies inside the image: its y above the bottom edge, its end before the
// right edge.
func TestChartsKeepOneColourPerContenderAndTheirLegendInside(t *testing.T) {
	var m matrix
	if err := readJSON(filepath.Join("..", "..", "chain", "rehearsal.json"), &m); err != nil {
		t.Fatal(err)
	}
	entry := regexp.MustCompile(`<path d="M \d+ (\d+) l 22 0" stroke="(#[0-9a-f]{6})"[^>]*/><text x="(\d+)" y="\d+">([^<]*)</text>`)
	viewBox := regexp.MustCompile(`viewBox="0 0 (\d+) (\d+)"`)
	for i, f := range m.Families {
		family := f.Scenario + "/" + f.Proto
		in := &inputs{matrix: m}
		in.matrix.Families = m.Families[i : i+1]
		for _, c := range f.Contenders {
			for _, measure := range []string{"capacity", "points"} {
				for _, rate := range []int{1000, 2000} {
					st := stageOf(c, measure, rate, 1000, float64(rate/200), 0)
					st.family = family
					in.stages = append(in.stages, st)
				}
			}
		}
		colourOf := map[string]string{} // contender → colour, over every chart
		for name, svg := range render(in).charts {
			if !strings.Contains(name, "latency") && !strings.Contains(name, "memory") {
				continue
			}
			vb := viewBox.FindStringSubmatch(svg)
			w, _ := strconv.Atoi(vb[1])
			h, _ := strconv.Atoi(vb[2])
			for _, e := range entry.FindAllStringSubmatch(svg, -1) {
				y, _ := strconv.Atoi(e[1])
				if y+6 > h {
					t.Errorf("%s: %q is drawn at y=%d in an image %d high", name, e[4], y, h)
				}
				x, _ := strconv.Atoi(e[3])
				if room := w - x; float64(room) < float64(len(e[4]))*legendPxPerChar {
					t.Errorf("%s: %q has %d px to the right edge, wants %.0f", name, e[4], room, float64(len(e[4]))*legendPxPerChar)
				}
				c, _, _ := strings.Cut(e[4], " ")
				if prev, ok := colourOf[c]; ok && prev != e[2] {
					t.Errorf("%s: %s is %s here and %s elsewhere", name, c, e[2], prev)
				}
				colourOf[c] = e[2]
			}
		}
		owner := map[string]string{}
		for c, col := range colourOf {
			if other, ok := owner[col]; ok {
				t.Errorf("%s: %s and %s share %s", family, c, other, col)
			}
			owner[col] = c
		}
		if len(colourOf) != len(f.Contenders) {
			t.Errorf("%s: %d contenders in the legends, want %d", family, len(colourOf), len(f.Contenders))
		}
	}
}

// The capacity stages are played without a client round trip and the fixed
// points with one: a median across the two is a latency nobody measured,
// so each measure keeps its own curve.
func TestCurvesKeepEachMeasureApart(t *testing.T) {
	in := &inputs{stages: []stage{
		stageOf("c", "capacity", 1000, 1000, 10, 0),
		stageOf("c", "points", 1000, 1000, 30, 20),
	}}
	got := map[string]float64{}
	for _, set := range curves(in, "unit/h2") {
		for _, s := range set.latency {
			for _, p := range s.points {
				got[set.measure+" "+s.name] = p.y
			}
		}
	}
	want := map[string]float64{
		"capacity c p50": 10, "capacity c p99": 20, "points c p50": 30, "points c p99": 60,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("curves %v, want %v", got, want)
	}
}

// With two measures a family has four charts, each under its own name and
// each cited by the document: one written under another's name would
// overwrite it, and the reader would see a measure's curves as the other's.
func TestRenderNamesAndCitesEachMeasuresCharts(t *testing.T) {
	in := &inputs{stages: []stage{
		stageOf("c", "capacity", 1000, 1000, 10, 0),
		stageOf("c", "points", 1000, 1000, 30, 20),
	}}
	if err := json.Unmarshal([]byte(`{"families":[{"scenario":"unit","proto":"h2","contenders":["c"]}]}`), &in.matrix); err != nil {
		t.Fatal(err)
	}
	out := render(in)
	for _, name := range []string{
		"unit-h2-latency-capacity.svg", "unit-h2-latency-points.svg",
		"unit-h2-memory-capacity.svg", "unit-h2-memory-points.svg",
	} {
		if _, ok := out.charts[name]; !ok {
			t.Errorf("no chart %s among %d", name, len(out.charts))
		}
		if !strings.Contains(out.markdown, "("+name+")") {
			t.Errorf("the document does not cite %s", name)
		}
	}
	// Their titles apart, the two latency charts differ: the p50 is 10 ms in
	// one and 30 ms in the other.
	drawn := func(measure string) string {
		return strings.ReplaceAll(out.charts["unit-h2-latency-"+measure+".svg"], measure, "")
	}
	if drawn("capacity") == drawn("points") {
		t.Error("the points chart draws the capacity curves")
	}
}

// The legend grows the image, never leaves it: past 18 lines a frame fixed
// at 360 high would cut the last entries off.
func TestChartGrowsToHoldItsLegend(t *testing.T) {
	var all []series
	for i := range 24 {
		all = append(all, series{name: fmt.Sprintf("c%d", i), colour: i, points: []point{{rate: 100, y: 1}, {rate: 200, y: 2}}})
	}
	svg := chart("t", "ms", all)
	vb := regexp.MustCompile(`viewBox="0 0 \d+ (\d+)"`).FindStringSubmatch(svg)
	h, _ := strconv.Atoi(vb[1])
	if h <= 360 {
		t.Fatalf("image %d high for 24 legend lines", h)
	}
	ys := regexp.MustCompile(`l 22 0" stroke="#[0-9a-f]{6}" stroke-width="2"/><text x="\d+" y="(\d+)"`).FindAllStringSubmatch(svg, -1)
	if len(ys) != 24 {
		t.Fatalf("legend lines = %d, want 24", len(ys))
	}
	if last, _ := strconv.Atoi(ys[23][1]); last > h {
		t.Errorf("last legend line at y=%d in an image %d high", last, h)
	}
}

// The capacity stages and the fixed points play under different client
// round trips: the diagram of what is measured says each, not the first
// stage's alone.
func TestSchemaSaysTheRoundTripOfEachMeasure(t *testing.T) {
	in := &inputs{stages: []stage{
		stageOf("c", "capacity", 1000, 1000, 10, 0),
		stageOf("c", "points", 1000, 1000, 30, 20),
	}}
	svg := schema(in, "unit/h2")
	for _, want := range []string{"capacity 0 ms", "points 20 ms"} {
		if !strings.Contains(svg, want) {
			t.Errorf("the diagram does not say %q", want)
		}
	}
	in.stages[1].line.RTT = 0
	if svg := schema(in, "unit/h2"); !strings.Contains(svg, "client round trip 0 ms") {
		t.Error("with one round trip for every measure the diagram says it once")
	}
}

// The connections follow the rate and the round trip, stage by stage: the
// diagram says the range, not the first stage's count.
func TestSchemaSaysTheRangeOfConnections(t *testing.T) {
	a, b, c := stageOf("c", "capacity", 1000, 1000, 10, 0), stageOf("c", "capacity", 2000, 1000, 10, 0), stageOf("c", "points", 1000, 1000, 30, 20)
	a.line.Conns, b.line.Conns, c.line.Conns = 64, 32, 512
	if svg := schema(&inputs{stages: []stage{a, b, c}}, "unit/h2"); !strings.Contains(svg, "32 to 512 client connections") {
		t.Errorf("the diagram does not say %q", "32 to 512 client connections")
	}
	if svg := schema(&inputs{stages: []stage{a, a}}, "unit/h2"); !strings.Contains(svg, " 64 client connections") {
		t.Errorf("the diagram does not say %q", "64 client connections")
	}
}
