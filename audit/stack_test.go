package audit

import (
	"slices"
	"strings"
	"testing"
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
// and one that SQL Server's client would take as well is left undetermined.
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
		}
	}
}

// TestTwoKeysOfOneNameAreRefused: .NET ignores the case of a key and
// refuses a file that gives one twice; so does the audit, naming both, on
// every read and at every level it reads.
func TestTwoKeysOfOneNameAreRefused(t *testing.T) {
	for doc, want := range map[string]string{
		`{"ConnectionStrings":{"pg":"Host=h"},"connectionstrings":{}}`:                         `"ConnectionStrings" and "connectionstrings"`,
		`{"ConnectionStrings":{"pg":"Host=h","PG":"Host=h;Maximum Pool Size=3"}}`:              `"pg" and "PG"`,
		`{"Kestrel":{"Limits":{},"limits":{"KeepAliveTimeout":"00:00:01"}}}`:                   `"Limits" and "limits"`,
		`{"Kestrel":{"Limits":{"KeepAliveTimeout":"00:00:01","keepalivetimeout":"00:00:02"}}}`: `"KeepAliveTimeout" and "keepalivetimeout"`,
		`{"Kestrel":{"Limits":{"KeepAliveTimeout":"00:00:01"}},"Kestrel":{}}`:                  `"Kestrel" and "Kestrel"`,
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
