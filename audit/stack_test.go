package audit

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func stackFindings(t *testing.T, spec Spec) map[string][]Finding {
	t.Helper()
	target, err := Open(spec)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Run(Selection{Components: {"app"}, Sources: {"config", "logs"}}, nil, target)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]Finding{}
	for i := range findings {
		f := &findings[i]
		out[f.Rule] = append(out[f.Rule], *f)
	}
	return out
}

func mentions(fs []Finding, text string) bool {
	for i := range fs {
		f := &fs[i]
		if strings.Contains(f.Current, text) {
			return true
		}
	}
	return false
}

// TestStackDefaultsAreNamed: each stack's ceiling left at its default is
// found in the file that sets it, and nothing once each is set.
func TestStackDefaultsAreNamed(t *testing.T) {
	spring := seedFile(t, "application.properties", "server.port=8443\n# nothing tuned\n")
	uvicorn := seedFile(t, "start.txt", "STUDY_POOL=8\nuvicorn main:app --host 0.0.0.0 --port 8443\n")
	node := seedFile(t, "server.js", "const pool = new pg.Pool({ connectionString });\nconst server = http.createServer(app);\n")
	dotnet := seedFile(t, "appsettings.json", `{"ConnectionStrings": {"study": "Host=db;Username=study;Database=study"}}`)
	load := seedFile(t, "stage.jsonl", stageLine(100000, 10000, 0, 0))
	pg := seedFile(t, "s.csv", "name,setting,unit\nmax_connections,100,\n")
	got := stackFindings(t, Spec{StackConfig: strings.Join([]string{spring, uvicorn, node, dotnet}, ","), LoadLine: load, PGSettings: pg})
	for rule, want := range map[string][]string{
		"app/tomcat-threads":   {"threads.max left at 200", "max-connections left at 8192", "HikariCP's 10"},
		"app/uvicorn-defaults": {"--timeout-keep-alive left at 5 seconds", "access log on", "--workers left at 1"},
		"app/node-defaults":    {"keepAliveTimeout left at 5 seconds", "node-postgres's 10"},
		"app/npgsql-pool":      {"Npgsql's 100, in " + dotnet + ", against max_connections 100"},
	} {
		for _, w := range want {
			if !mentions(got[rule], w) {
				t.Errorf("%s: no %q in %+v", rule, w, got[rule])
			}
		}
	}

	spring = seedFile(t, "application.properties", "spring.threads.virtual.enabled=true\nserver.tomcat.max-connections=20000\n"+
		"spring.datasource.hikari.maximum-pool-size: 16\n")
	uvicorn = seedFile(t, "start.txt", "python -m uvicorn main:app --workers 4 --timeout-keep-alive=75 --no-access-log\n")
	node = seedFile(t, "server.js", "const pool = new pg.Pool({ max: 16 });\nserver.keepAliveTimeout = 75000;\n")
	dotnet = seedFile(t, "appsettings.json", `{"ConnectionStrings": {"study": "Host=db;Maximum Pool Size=16"}}`)
	if got := stackFindings(t, Spec{StackConfig: strings.Join([]string{spring, uvicorn, node, dotnet}, ","), LoadLine: load}); len(got) != 0 {
		t.Errorf("every ceiling set: %+v", got)
	}
}

// TestSpringRelaxedBinding: the environment's form of a property is the
// property.
func TestSpringRelaxedBinding(t *testing.T) {
	env := seedFile(t, "env.txt", "SPRING_THREADS_VIRTUAL_ENABLED=true\nSPRING_DATASOURCE_HIKARI_MAXIMUMPOOLSIZE=16\n")
	if got := stackFindings(t, Spec{StackConfig: env}); len(got) != 0 {
		t.Errorf("set through the environment: %+v", got)
	}
}

func TestStackFileRefused(t *testing.T) {
	for name, body := range map[string]string{
		"notes.txt":                   "nothing a stack reads\n",
		"logging.json":                `{"Logging": {}}`,
		"broken.json":                 "{",
		"appsettings.Production.json": `{"Kestrel": {"Limits": []}}`,
	} {
		if _, err := Open(Spec{StackConfig: seedFile(t, name, body)}); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// TestEveryNpgsqlConnectionStringIsJudgedInAFixedOrder: a file with several
// connection strings gives the same findings on every read, one for each
// string that leaves the pool at Npgsql's default, whichever way the JSON
// object happens to be walked.
func TestEveryNpgsqlConnectionStringIsJudgedInAFixedOrder(t *testing.T) {
	doc := seedFile(t, "appsettings.json", `{"ConnectionStrings":{
		"zeta":"Host=h;Database=z",
		"alpha":"Host=h;Database=a",
		"pooled":"Host=h;Database=p;Maximum Pool Size=20",
		"cache":"redis:6379"}}`)
	for range 50 {
		var got []string
		for _, f := range stackFindings(t, Spec{StackConfig: doc})["app/npgsql-pool"] {
			got = append(got, f.Current[max(strings.LastIndex(f.Current, "(connection string"), 0):])
		}
		want := []string{`(connection string "alpha")`, `(connection string "zeta")`}
		if !slices.Equal(got, want) {
			t.Fatalf("findings %q, want %q", got, want)
		}
	}
}

// TestAConnectionStringIsJudgedByItsDriver: SQL Server's and MySQL's
// clients read the same key=value form. A string with a key Npgsql refuses,
// or in their own spelling, is none of its; Npgsql's synonyms are its own;
// and one that SQL Server's or MySQL's client would take as well is left
// undetermined, naming them.
func TestAConnectionStringIsJudgedByItsDriver(t *testing.T) {
	for cs, want := range map[string]string{
		`Server=(localdb)\\mssqllocaldb;Database=app;Trusted_Connection=True;MultipleActiveResultSets=true`: "none",
		`Server=db;Initial Catalog=app;User Id=u;Password=p`:                                                "none",
		`Data Source=db;Initial Catalog=app;Integrated Security=True`:                                       "none",
		`Server=db;Database=app;Integrated Security=True`:                                                   "none",
		`Server=db;Database=x;Uid=u;Pwd=p`:                                                                  "none",
		`Server=db;Port=3306;Database=x;User Id=u;Password=p`:                                               "none",
		`redis:6379,password=p`:                                                                             "none",
		`Host=h;Database=z`:                                                                                 "",
		`host=h;DB=z;UID=u;PWD=p;SSL Mode=Require;Trust Server Certificate=true`:                            "",
		`Server=127.0.0.1;Port=5432;Database=z;User Id=u;Password=p;`:                                       "",
		`Server=127.0.0.1;Port=5432;Database=z;Uid=u;Pwd=p`:                                                 "",
		`Server=h;Username=u;Password=p;SearchPath=s;Minimum Pool Size=2`:                                   "",
		`Host=h;Username=u;Password=\"a;b=c\"\"d\";Include Error Detail=true`:                               "",
		`Host=h;Username=u;Password='x;Trusted_Connection=y' ; Application Name = a `:                       "",
		`Server=h;Database=z;User Id=u;Password=p`:                                                          VerdictUndetermined,
		`Server=db;Port=3307;Database=x;User Id=u;Password=p`:                                               VerdictUndetermined,
		`Host=h;Password=\"a;Maximum Pool Size=3\"`:                                                         "",
		`Host=h;Password=\"never closed;Database=z`:                                                         "none",
	} {
		doc := seedFile(t, "appsettings.json", `{"ConnectionStrings":{"Default":"`+cs+`"}}`)
		got := stackFindings(t, Spec{StackConfig: doc})["app/npgsql-pool"]
		switch {
		case want == "none" && len(got) != 0:
			t.Errorf("%s: %+v, want nothing", cs, got)
		case want != "none" && (len(got) != 1 || got[0].Verdict != want):
			t.Errorf("%s: %+v, want one finding of verdict %q", cs, got, want)
		case want == VerdictUndetermined && (!strings.Contains(got[0].Why, "MySQL") || strings.Contains(got[0].Why, "SQL Server") == strings.Contains(cs, "Port")):
			t.Errorf("%s: %q does not name the drivers that take it", cs, got[0].Why)
		}
	}
}

// TestAValueGivenTwiceIsRefused: .NET ignores the case of a key and refuses
// a file that gives one value twice; so does the audit in the sections it
// reads, naming both keys, on every read.
func TestAValueGivenTwiceIsRefused(t *testing.T) {
	for doc, want := range map[string]string{
		`{"ConnectionStrings":{"pg":"Host=h","PG":"Host=h;Maximum Pool Size=3"}}`:                                 `"pg" and "PG"`,
		`{"ConnectionStrings":{"pg":"Host=h"},"connectionstrings":{"pg":"Host=g"}}`:                               `"pg" and "pg"`,
		`{"Kestrel":{"Limits":{"KeepAliveTimeout":"00:00:01","keepalivetimeout":"00:00:02"}}}`:                    `"KeepAliveTimeout" and "keepalivetimeout"`,
		`{"Kestrel":{"Limits":{"KeepAliveTimeout":"00:00:01"}},"Kestrel:Limits":{"KeepAliveTimeout":"00:00:02"}}`: `"KeepAliveTimeout" and "KeepAliveTimeout"`,
	} {
		path := seedFile(t, "appsettings.json", doc)
		for range 100 {
			_, err := Open(Spec{StackConfig: path})
			if err == nil || !strings.Contains(err.Error(), want+" are one key") {
				t.Fatalf("%s: err = %v, want one naming %s", doc, err, want)
			}
		}
	}
}

// TestAnAppsettingsIsReadAsDotNetReadsIt: two objects of one name are one
// section, a fault in a section the audit does not read is none of its, and
// a UTF-8 mark, comments and a last comma are no fault at all.
func TestAnAppsettingsIsReadAsDotNetReadsIt(t *testing.T) {
	const limits = `"Kestrel":{"Limits":{"KeepAliveTimeout":"00:01:15"}}`
	const strs = `"ConnectionStrings":{"pg":"Host=h;Application Name=//a,}"}`
	for name, doc := range map[string]string{
		"two Logging objects":   `{` + limits + `,` + strs + `,"Logging":{"LogLevel":{"Default":"Warning"}},"Logging":{"Console":{}}}`,
		"a value twice, unread": `{` + limits + `,` + strs + `,"AllowedHosts":"*","allowedhosts":"*"}`,
		"a section in two":      `{"Kestrel":{"Endpoints":{}},` + strs + `,"kestrel":{"limits":{}},` + limits + `,"connectionSTRINGS":{"cache":"redis:6379"}}`,
		"paths as keys":         `{"Kestrel:Limits:KeepAliveTimeout":"00:01:15","ConnectionStrings:pg":"Host=h"}`,
		"a UTF-8 mark":          "\xef\xbb\xbf{" + limits + "," + strs + "}",
		"comments":              "{ // the \"limits\"\n" + limits + ", /* , } */ " + strs + ", // last\n}",
		"last commas":           `{"Kestrel":{"Limits":{"KeepAliveTimeout":"00:01:15", },},` + strs + " ,\n}",
	} {
		target, err := Open(Spec{StackConfig: seedFile(t, "appsettings.json", doc)})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		st := target.Stack
		if st.Kestrel.keepAlive.d != 75*time.Second || len(st.Npgsql) != 1 || st.Npgsql[0].Name != "pg" {
			t.Errorf("%s: keep-alive %v, %d connection strings", name, st.Kestrel.keepAlive, len(st.Npgsql))
		}
	}
}

// TestALimitGivenNoValueIsTheDefault: to .NET an array or an object is keys
// under the limit, and null is no value.
func TestALimitGivenNoValueIsTheDefault(t *testing.T) {
	for value, set := range map[string]bool{`["00:00:05"]`: false, `{"a": "00:00:05"}`: false, "null": false, `"00:00:05"`: true, "5": true} {
		target, err := Open(Spec{StackConfig: seedFile(t, "appsettings.json", `{"Kestrel": {"Limits": {"KeepAliveTimeout": `+value+`}}}`)})
		if err != nil {
			t.Errorf("%s: %v", value, err)
			continue
		}
		if got := target.Stack.Kestrel.keepAlive; got.set != set || !set && got.d != kestrelKeepAliveDflt {
			t.Errorf("%s: %+v, want it given: %v", value, got, set)
		}
	}
}

// TestEveryStackFileGivenIsJudged: appsettings files are one configuration,
// the last value given in effect and named by its file; so are Spring
// Boot's; two Node sources and two uvicorn command lines are two servers
// each.
func TestEveryStackFileGivenIsJudged(t *testing.T) {
	first := seedFile(t, "appsettings.json", `{"Kestrel":{"Limits":{"KeepAliveTimeout":"-00:00:01","RequestHeadersTimeout":"-00:00:01"}},`+
		`"ConnectionStrings":{"pg":"Host=h","reports":"Host=r"}}`)
	logging := seedFile(t, "appsettings.Production.json", `{"Logging":{}}`)
	over := seedFile(t, "appsettings.Production.json", `{"kestrel":{"limits":{"keepalivetimeout":"-00:00:02"}},"ConnectionStrings":{"PG":"Host=h;Maximum Pool Size=9"}}`)
	off := func(name, file string) string { return "Kestrel:Limits:" + name + " with no limit, in " + file }
	for name, c := range map[string]struct {
		files   []string
		strings int
		want    string
	}{
		"nothing over it": {[]string{first, logging}, 2, off("RequestHeadersTimeout", first) + "; " + off("KeepAliveTimeout", first)},
		"two values over": {[]string{first, over}, 1, off("RequestHeadersTimeout", first) + "; " + off("KeepAliveTimeout", over)},
		"the other order": {[]string{over, first}, 2, off("RequestHeadersTimeout", first) + "; " + off("KeepAliveTimeout", first)},
	} {
		got := stackFindings(t, Spec{StackConfig: strings.Join(c.files, ",")})
		if guards := got["app/read-timeouts"]; len(guards) != 1 || guards[0].Current != c.want {
			t.Errorf("%s: %+v, want %q", name, guards, c.want)
		}
		if pools := got["app/npgsql-pool"]; len(pools) != c.strings || !mentions(pools, "in "+first+" (connection string") {
			t.Errorf("%s: %+v, want %d connection strings of %s", name, pools, c.strings, first)
		}
	}
	load := seedFile(t, "stage.jsonl", idleLine(100000, 250, 100000, 100000))
	idle := stackFindings(t, Spec{StackConfig: logging + "," + seedFile(t, "appsettings.json", "{}"), LoadLine: load})["app/idle-timeout"]
	if len(idle) != 1 || !mentions(idle, "appsettings.json leave it out") {
		t.Errorf("a default of two files: %+v", idle)
	}

	one, two := seedFile(t, "one.js", "new Pool()"), seedFile(t, "two.mjs", "server.keepAliveTimeout = 0;")
	got := stackFindings(t, Spec{StackConfig: one + "," + two})
	if !mentions(got["app/node-defaults"], "node-postgres's 10, in "+one) || !mentions(got["app/read-timeouts"], "in "+two) {
		t.Errorf("two Node sources: %+v", got)
	}
	a, b := seedFile(t, "a.txt", "uvicorn a:app --workers 2\n"), seedFile(t, "b.txt", "uvicorn b:app --no-access-log\n")
	lines := stackFindings(t, Spec{StackConfig: a + "," + b})["app/uvicorn-defaults"]
	if !mentions(lines, "the access log on (no --no-access-log), in "+a) || !mentions(lines, "--workers left at 1 (or $WEB_CONCURRENCY), in "+b) {
		t.Errorf("two uvicorn command lines: %+v", lines)
	}
	base := seedFile(t, "application.properties", "server.tomcat.threads.max=64\nserver.tomcat.keep-alive-timeout=-1\nserver.tomcat.connection-timeout=-1\n")
	prod := seedFile(t, "application-prod.properties", "spring.datasource.hikari.maximum-pool-size=16\nserver.tomcat.connection-timeout=5s\n")
	got = stackFindings(t, Spec{StackConfig: base + "," + prod})
	if guards := got["app/read-timeouts"]; len(got["app/tomcat-threads"]) != 0 || len(guards) != 1 ||
		guards[0].Current != "server.tomcat.keep-alive-timeout with no limit, in "+base {
		t.Errorf("a profile over its application.properties: %+v", got)
	}
}

// TestAPoolIsJudgedByTheKeysItIsGiven: max is a key of the object a Pool is
// given, quoted, alone or with a value, whatever its neighbours hold; a word
// of a string, of a comment or of an object inside is none.
func TestAPoolIsJudgedByTheKeysItIsGiven(t *testing.T) {
	for js, want := range map[string]string{
		"new Pool({ connectionString, max })":                         "none",
		`new Pool({ "max": 20 })`:                                     "none",
		"new Pool({ 'max' : 20, host })":                              "none",
		"new Pool({ password: 'a)b', max: 20 })":                      "none",
		"new Pool({ password: `${a}) b`, max: 20 })":                  "none",
		"new pg.Pool({ connectionString: url(), max: 16 })":           "none",
		"new Pool({ host, poolSize: 20 })":                            "none",
		"new Pool(Object.assign({ max: 4 }, base))":                   "none",
		"new Pool({ host, /* max: 5 */ })":                            "",
		"new Pool({ host, // max: 5\n })":                             "",
		"new Pool({ host: 'max: 5' })":                                "",
		"new Pool({ ssl: { max: 1 } })":                               "",
		"new Pool({ max_lifetime: 5, lifetime: max })":                "",
		"new Pool({ host } as PoolConfig)":                            "",
		"new Pool({ host }, Client)":                                  "",
		"new Pool({ [size]: 5 })":                                     VerdictUndetermined,
		"new Pool({ host }.with(x))":                                  VerdictUndetermined,
		"new Pool(Object.assign({ host }, base))":                     VerdictUndetermined,
		"new Pool({ host":                                             VerdictUndetermined,
		"new Pool({ host }":                                           VerdictUndetermined,
		"// new Pool({ host })\nconst p = new pg.Pool({ max: 2 })":    "none",
		"null; const u = 'http://a/*'; new Pool({ host: '*/', max })": "none",
	} {
		doc := seedFile(t, "server.js", "server.keepAliveTimeout = 75000;\nconst pool = "+js+";\n")
		if !strings.HasSuffix(js, ")") { // the file is cut there
			doc = seedFile(t, "server.js", "server.keepAliveTimeout = 75000;\nconst pool = "+js)
		}
		got := stackFindings(t, Spec{StackConfig: doc})["app/node-defaults"]
		if want == "none" && len(got) != 0 || want != "none" && (len(got) != 1 || got[0].Verdict != want) {
			t.Errorf("%s: %+v, want %q", js, got, want)
		}
	}
}

// TestATimeoutIsFoundHoweverItsNameIsWritten: quoted, alone or between
// brackets, a timeout the source sets is never said left at its default;
// one in a comment is not set.
func TestATimeoutIsFoundHoweverItsNameIsWritten(t *testing.T) {
	for js, want := range map[string]string{
		`http.createServer({ "keepAliveTimeout": 75000 }, app);`:   "",
		"http.createServer({ keepAliveTimeout, host }, app);":      "",
		"server['keepAliveTimeout'] = 75_000;":                     "",
		"// server.keepAliveTimeout = 75000;\nserver.listen(1);\n": "server.keepAliveTimeout left at 5 seconds",
		"/* server.keepAliveTimeout = 0; */ server.listen(1);\n":   "server.keepAliveTimeout left at 5 seconds",
	} {
		got := stackFindings(t, Spec{StackConfig: seedFile(t, "server.js", js)})
		if found := got["app/node-defaults"]; (want == "") != (len(found) == 0) || want != "" && !mentions(found, want) {
			t.Errorf("%s: %+v, want %q", js, found, want)
		}
		if mentions(got["app/read-timeouts"], "no limit") {
			t.Errorf("%s: %+v", js, got["app/read-timeouts"])
		}
	}
}

// TestASettingNotReadIsNotSaidMissing: a pg Pool given a variable, or a
// spread, may have its max there, and a Spring placeholder may turn the
// virtual threads on. An object written in place is read to its end.
func TestASettingNotReadIsNotSaidMissing(t *testing.T) {
	for js, want := range map[string]string{
		"new Pool(config)":                             VerdictUndetermined,
		"new pg.Pool({ ...base, host })":               VerdictUndetermined,
		"new Pool({ host: env(\"PGHOST\"), max: 16 })": "none",
		"new Pool({ host: env(\"PGHOST\"), idle: 3 })": "",
		"new Pool()": "",
		"new Pool({ ...base, max: Number(process.env.POOL) })": "none",
	} {
		doc := seedFile(t, "server.js", "server.keepAliveTimeout = 75000;\nconst pool = "+js+";\n")
		got := stackFindings(t, Spec{StackConfig: doc})["app/node-defaults"]
		if want == "none" && len(got) != 0 || want != "none" && (len(got) != 1 || got[0].Verdict != want) {
			t.Errorf("%s: %+v, want %q", js, got, want)
		}
	}
	spring := seedFile(t, "application.properties", "spring.threads.virtual.enabled=${VT:true}\nspring.datasource.hikari.maximum-pool-size=16\n")
	got := stackFindings(t, Spec{StackConfig: spring})["app/tomcat-threads"]
	if len(got) != 1 || got[0].Verdict != VerdictUndetermined || !mentions(got, "${VT:true}") {
		t.Errorf("virtual threads set by a placeholder: %+v", got)
	}
}

// TestAPropertyIsReadAsSpringReadsIt: true has four spellings, whatever
// their case, and a key is parted from its value by '=', ':' or blanks.
func TestAPropertyIsReadAsSpringReadsIt(t *testing.T) {
	const pool = "spring.datasource.hikari.maximum-pool-size\t16\n"
	for line, want := range map[string]string{
		"spring.threads.virtual.enabled=TRUE":    "none",
		"spring.threads.virtual.enabled=on":      "none",
		"spring.threads.virtual.enabled=Yes":     "none",
		"spring.threads.virtual.enabled=1":       "none",
		"spring.threads.virtual.enabled true":    "none",
		"spring.threads.virtual.enabled   true ": "none",
		"spring.threads.virtual.enabled\t: true": "none",
		"spring.threads.virtual.enabled = true":  "none",
		"spring.threads.virtual.enabled=OFF":     "",
		"spring.threads.virtual.enabled=":        "",
		"spring.threads.virtual.enabled=@vt@":    VerdictUndetermined,
		"spring.application.name: a=b":           "",
		"server.tomcat.threads.max: 64":          "none",
	} {
		got := stackFindings(t, Spec{StackConfig: seedFile(t, "application.properties", line+"\n"+pool)})["app/tomcat-threads"]
		if want == "none" && len(got) != 0 || want != "none" && (len(got) != 1 || got[0].Verdict != want) {
			t.Errorf("%q: %+v, want %q", line, got, want)
		}
	}
}

// TestAFileOfNoEndIsRefused: what opens a comment or a call is looked for
// to the end of the file, so a file that opens thousands of them and ends
// none is refused, and one that ends each is read whole.
func TestAFileOfNoEndIsRefused(t *testing.T) {
	for name, text := range map[string]string{
		"server.js":            strings.Repeat("/* \"", 20_000),
		"appsettings.json":     strings.Repeat("/* \"", 20_000),
		"appsettings.Dev.json": "{" + strings.Repeat("/* \"", 20_000),
		"calls.js":             strings.Repeat("new Pool(", 5_000),
	} {
		if _, err := Open(Spec{StackConfig: seedFile(t, name, text)}); err == nil || !strings.Contains(err.Error(), errLookahead.Error()) {
			t.Errorf("%s: err = %v, want one saying %q", name, err, errLookahead)
		}
	}
	target, err := Open(Spec{StackConfig: seedFile(t, "server.js", strings.Repeat("/* a */ new Pool({ max: 2 })\n", 20_000))})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(target.Stack.Node[0].pools); got != 20_000 {
		t.Errorf("%d pools read, want 20000", got)
	}
}

// TestEachPoolOfANodeServerIsJudged: a max given to one pool says nothing of
// the others, and each is named by its line.
func TestEachPoolOfANodeServerIsJudged(t *testing.T) {
	const tail = "server.keepAliveTimeout = 75000;\n"
	const sized, bare, given = "new pg.Pool({ max: 16 });\n", "new pg.Pool({ host });\n", "new pg.Pool(options);\n"
	for name, c := range map[string]struct {
		source string
		want   map[string]string // the lines said, by verdict
	}{
		"one of two without max":  {sized + bare, map[string]string{"": "(line 2)"}},
		"the first one without":   {bare + sized, map[string]string{"": "(line 1)"}},
		"one of two not read":     {sized + given, map[string]string{VerdictUndetermined: "(line 2)"}},
		"one of each":             {sized + given + bare, map[string]string{"": "(line 3)", VerdictUndetermined: "(line 2)"}},
		"two without max":         {bare + sized + bare, map[string]string{"": "(line 1, 3)"}},
		"all with max":            {sized + sized, map[string]string{}},
		"a comment is no pool":    {"// new Pool()\n" + sized, map[string]string{}},
		"a comment keeps a line":  {"/* a\n b */\n" + bare, map[string]string{"": "(line 3)"}},
		"two on one line, no max": {"a = new Pool(); b = new Pool();\n", map[string]string{"": "(line 1)"}},
	} {
		got := stackFindings(t, Spec{StackConfig: seedFile(t, "server.js", c.source+tail)})["app/node-defaults"]
		if len(got) != len(c.want) {
			t.Errorf("%s: %+v, want %d findings", name, got, len(c.want))
		}
		for i := range got {
			if want, ok := c.want[got[i].Verdict]; !ok || !strings.Contains(got[i].Current, want) {
				t.Errorf("%s: %+v, want %q", name, got[i], c.want)
			}
		}
	}
}
