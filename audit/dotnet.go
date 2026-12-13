package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The configuration of an ASP.NET Core application, read as .NET reads it
// (JsonConfigurationFileParser): each value under the path of its keys,
// "ConnectionStrings:pg", the case ignored. Two objects of one name are one
// section, whether they stand in one file or in two; a value given again by
// a later file takes the place of the earlier one, and a value given twice
// in one file is refused, as .NET refuses it.

// dotnetSections are the sections the audit reads, their paths in lower
// case. What the others hold is left alone: the audit has no use for a
// fault in it.
var dotnetSections = []string{"kestrel", "kestrel:limits", "connectionstrings"}

// dotnetValue is one value: its last key as written, and the file it is in.
type dotnetValue struct {
	name, path string
	raw        json.RawMessage
}

// dotnetConfig is what the appsettings*.json files given hold together.
type dotnetConfig struct {
	paths  []string
	values map[string]dotnetValue // by path, in lower case
}

// add reads one file over those before it. A JSON file is taken for an
// appsettings.json by its name (appsettings*.json) or by a section read.
func (c *dotnetConfig) add(path string, b []byte) error {
	text, err := dotnetJSON(b)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	file := map[string]dotnetValue{}
	known, err := dotnetSection(path, "", text, file)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if !known && !strings.HasPrefix(strings.ToLower(filepath.Base(path)), "appsettings") {
		return errors.New(path + ": neither Kestrel nor ConnectionStrings: not an appsettings.json")
	}
	if c.values == nil {
		c.values = map[string]dotnetValue{}
	}
	maps.Copy(c.values, file)
	c.paths = append(c.paths, path)
	return nil
}

// dotnetSection reads the object raw, the section at, into values, and says
// whether it holds one of the sections the audit reads. null is an empty
// section.
func dotnetSection(path, at string, raw []byte, values map[string]dotnetValue) (known bool, err error) {
	fault := func(err error) error {
		if at == "" {
			return fmt.Errorf("not appsettings.json: %w", err)
		}
		return fmt.Errorf("%s: %w", at, err)
	}
	var object map[string]json.RawMessage // refuses what is no object
	if err := json.Unmarshal(raw, &object); err != nil {
		return false, fault(err)
	}
	if object == nil {
		return false, nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if _, err := d.Token(); err != nil { // the opening brace
		return false, fault(err)
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return false, fault(err)
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return false, fault(err)
		}
		name := fmt.Sprint(key)
		full := strings.TrimPrefix(at+":"+name, ":")
		folded := strings.ToLower(full)
		if slices.Contains(dotnetSections, folded) {
			if _, err := dotnetSection(path, full, value, values); err != nil {
				return false, err
			}
			known = true
			continue
		}
		cut := strings.LastIndexByte(folded, ':')
		if cut < 0 || !slices.Contains(dotnetSections, folded[:cut]) || value[0] == '{' || value[0] == '[' {
			continue
		}
		if first, twice := values[folded]; twice {
			return false, fmt.Errorf("%s: %q and %q are one key to .NET, given twice", full[:cut], first.name, full[cut+1:])
		}
		values[folded] = dotnetValue{name: full[cut+1:], path: path, raw: value}
		known = true
	}
	return known, nil
}

// dotnetJSON is the JSON .NET's reader makes of a file: a UTF-8 mark at its
// head, comments and a comma after the last element, which it accepts and
// Go does not, are taken out.
func dotnetJSON(b []byte) ([]byte, error) {
	text, err := blankComments(strings.TrimPrefix(string(b), "\xef\xbb\xbf"), `"`)
	if err != nil {
		return nil, err
	}
	out := []byte(text)
	comma := -1 // the last one, when nothing but space follows it
	for i := 0; i < len(text); i++ {
		switch c := text[i]; c {
		case '"':
			i += quotedEnd(text[i:], c) - 1
			comma = -1
		case ',':
			comma = i
		case ' ', '\t', '\r', '\n':
		case '}', ']':
			if comma >= 0 {
				out[comma] = ' '
			}
			comma = -1
		default:
			comma = -1
		}
	}
	return out, nil
}

// kestrel is the Kestrel:Limits section, each limit left out at its default.
func (c *dotnetConfig) kestrel() *kestrelConfig {
	return &kestrelConfig{
		Path:      strings.Join(c.paths, ", "),
		keepAlive: c.limit("KeepAliveTimeout", kestrelKeepAliveDflt),
		headers:   c.limit("RequestHeadersTimeout", kestrelHeadersDefault),
	}
}

// limit is one of Kestrel's limits, its default when left out.
func (c *dotnetConfig) limit(name string, def time.Duration) timeout {
	setting := "Kestrel:Limits:" + name
	given, ok := c.values[strings.ToLower(setting)]
	if !ok || string(given.raw) == "null" {
		return defaultTimeout(setting, def)
	}
	o := timeout{setting: setting, set: true, path: given.path}
	var v string
	if json.Unmarshal(given.raw, &v) == nil {
		o.d, o.known = timeSpan(v)
	}
	return o
}

// npgsqls are the connection strings that are Npgsql's, in the order of
// their names.
func (c *dotnetConfig) npgsqls() []*npgsqlConfig {
	var out []*npgsqlConfig
	for _, key := range slices.Sorted(maps.Keys(c.values)) {
		var cs string
		given := c.values[key]
		if !strings.HasPrefix(key, "connectionstrings:") || json.Unmarshal(given.raw, &cs) != nil {
			continue
		}
		if n := parseNpgsql(cs); n != nil {
			n.Path, n.Name = given.path, given.name
			out = append(out, n)
		}
	}
	return out
}
