package audit

import (
	"slices"
	"strings"
)

// A connection string of an appsettings.json is "key=value;…" for every
// .NET driver, and names none of them: Npgsql, SQL Server's client and
// MySQL's share Server, Database, User Id and Password. It is put on
// Npgsql from its keys.

// npgsqlKeys are the keys Npgsql 3.2 to 10 takes, in lower case: each
// property of its NpgsqlConnectionStringBuilder by its documented name, its
// .NET name and its synonyms. Npgsql refuses any other.
var npgsqlKeys = strings.Split(`application name|applicationname|array nullability mode|arraynullabilitymode|`+
	`auto prepare min usages|autoprepareminusages|backend timeouts|backendtimeouts|cancellation timeout|cancellationtimeout|`+
	`channel binding|channelbinding|check certificate revocation|checkcertificaterevocation|client certificate|`+
	`client certificate key|client encoding|clientcertificate|clientcertificatekey|clientencoding|command timeout|`+
	`commandtimeout|connection idle lifetime|connection lifetime|connection pruning interval|connectionidlelifetime|`+
	`connectionlifetime|connectionpruninginterval|continuous processing|continuousprocessing|convert infinity datetime|`+
	`convertinfinitydatetime|database|db|ef admin database|ef template database|encoding|enlist|entityadmindatabase|`+
	`entitytemplatedatabase|gss encryption mode|gssencryptionmode|host|host recheck seconds|hostrecheckseconds|`+
	`include error detail|include error details|include failed batched command|include realm|includeerrordetail|`+
	`includeerrordetails|includefailedbatchedcommand|includerealm|integrated security|integratedsecurity|`+
	`internal command timeout|internalcommandtimeout|keepalive|kerberos service name|kerberosservicename|krbsrvname|`+
	`load balance hosts|load balance timeout|load table composites|loadbalancehosts|loadtablecomposites|log parameters|`+
	`logparameters|max auto prepare|maxautoprepare|maximum pool size|maxpoolsize|minimum pool size|minpoolsize|multiplexing|`+
	`no reset on close|noresetonclose|options|passfile|password|persist security info|persistsecurityinfo|pooling|port|`+
	`preload reader|preloadreader|psw|pwd|read buffer size|readbuffersize|replication mode|replicationmode|require auth|`+
	`requireauth|root certificate|rootcertificate|search path|searchpath|server|server compatibility mode|`+
	`servercompatibilitymode|socket receive buffer size|socket send buffer size|socketreceivebuffersize|`+
	`socketsendbuffersize|ssl certificate|ssl key|ssl mode|ssl negotiation|ssl password|sslcertificate|sslkey|sslmode|`+
	`sslnegotiation|sslpassword|target session attributes|targetsessionattributes|tcp keepalive|tcp keepalive interval|`+
	`tcp keepalive time|tcpkeepalive|tcpkeepaliveinterval|tcpkeepalivetime|timeout|timezone|trust server certificate|`+
	`trustservercertificate|uid|use extended types|use perf counters|use ssl stream|useextendedtypes|useperfcounters|`+
	`user id|user name|userid|username|usesslstream|write buffer size|write coalescing buffer threshold bytes|`+
	`write coalescing delay us|writebuffersize|writecoalescingbufferthresholdbytes|writecoalescingdelayus`, "|")

// npgsqlConfig is one of Npgsql's connection strings.
type npgsqlConfig struct {
	Path    string
	Name    string // the key of the connection string under ConnectionStrings
	maxPool string // Maximum Pool Size, empty when left out
	sure    bool   // Npgsql's for sure
	others  string // whose clients would take it too, when it is not sure
}

// parseNpgsql reads a connection string, nil when it is not one of
// Npgsql's: no host, a key Npgsql refuses, or the spelling of another
// driver — MySQL's port, or Server beside MySQL's Uid or SQL Server's
// Integrated Security, with nothing that says PostgreSQL. A port of neither
// leaves MySQL's clients, which take Server, Port, Database, User Id and
// Password as Npgsql does; SQL Server's has no Port.
func parseNpgsql(cs string) *npgsqlConfig {
	keys, ok := connectionKeys(cs)
	if !ok {
		return nil
	}
	for k := range keys {
		if !slices.Contains(npgsqlKeys, k) {
			return nil
		}
	}
	has := func(names ...string) bool {
		return slices.ContainsFunc(names, func(k string) bool { _, set := keys[k]; return set })
	}
	n := &npgsqlConfig{maxPool: keys["maximum pool size"] + keys["maxpoolsize"]}
	switch {
	case !has("host", "server") || keys["port"] == "3306":
		return nil
	case has("host", "username") || keys["port"] == "5432":
		n.sure = true
	case has("uid", "integrated security", "integratedsecurity"):
		return nil
	case has("port"):
		n.others = "MySQL's client takes"
	default:
		n.others = "SQL Server's and MySQL's clients take"
	}
	return n
}

// connectionKeys reads a connection string as .NET's
// DbConnectionStringBuilder does: pairs separated by ';', the key's case
// ignored, a value in single or double quotes holding any character, the
// quote itself doubled. False when it is no such string.
func connectionKeys(s string) (map[string]string, bool) {
	keys := map[string]string{}
	for {
		s = strings.TrimLeft(s, "; \t\r\n")
		if s == "" {
			return keys, true
		}
		key, rest, ok := strings.Cut(s, "=")
		if !ok {
			return nil, false
		}
		rest = strings.TrimLeft(rest, " \t\r\n")
		var value string
		if rest != "" && (rest[0] == '"' || rest[0] == '\'') {
			if value, rest, ok = quoted(rest); !ok {
				return nil, false
			}
			_, s, _ = strings.Cut(rest, ";")
		} else {
			value, s, _ = strings.Cut(rest, ";")
		}
		keys[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
	}
}

// quoted cuts the value in quotes s starts with, a doubled quote standing
// for one, and returns what follows it; false when it is never closed.
func quoted(s string) (value, rest string, ok bool) {
	quote := s[:1]
	var b strings.Builder
	for s = s[1:]; ; s = s[1:] {
		part, after, closed := strings.Cut(s, quote)
		if !closed {
			return "", "", false
		}
		b.WriteString(part)
		if !strings.HasPrefix(after, quote) {
			return b.String(), after, true
		}
		b.WriteString(quote)
		s = after
	}
}
