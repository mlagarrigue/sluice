package audit

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

const (
	mitText = `MIT License

Copyright (c) 2013 TOML authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software [...]

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND [...]`
	gplText    = "                    GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007\n"
	apacheText = "                                 Apache License\n                           Version 2.0, January 2004\n"
	bsd3Text   = "Redistribution and use in source and binary forms, with or without\nmodification [...]\n" +
		"   * Neither the name of Google Inc. nor the names of its\ncontributors may be used [...]"
	bsd2Text = "Redistribution and use in source and binary forms, with or without\nmodification, are permitted [...]"
)

func TestLicencesAreNamedByTheirClauses(t *testing.T) {
	for text, want := range map[string]string{
		mitText:    "MIT",
		gplText:    "GPL-3.0",
		apacheText: "Apache-2.0",
		bsd3Text:   "BSD-3-Clause",
		bsd2Text:   "BSD-2-Clause",
		"                  GNU LESSER GENERAL PUBLIC LICENSE\n                       Version 2.1, February 1999": "LGPL-2.1",
		"Mozilla Public License Version 2.0\n==================================":                                 "MPL-2.0",
		"All rights reserved. Ask us.": "",
	} {
		if got := identifyLicense(text); got != want {
			t.Errorf("%.40q: %q, want %q", text, got, want)
		}
	}
	if got := escapeModulePath("github.com/BurntSushi/toml"); got != "github.com/!burnt!sushi/toml" {
		t.Errorf("escaped %q", got)
	}
}

// seedModCache writes each module's licence file at its place in a
// module cache: path@version, capitals escaped.
func seedModCache(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for at, text := range files {
		modVersion, name, _ := strings.Cut(at, "|")
		p := filepath.Join(dir, filepath.FromSlash(escapeModulePath(modVersion)))
		if err := os.MkdirAll(p, 0o750); err != nil {
			t.Fatal(err)
		}
		if name != "" {
			if err := os.WriteFile(filepath.Join(p, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

// TestEveryLinkedModuleHasAnAdmittedLicence: a binary linking an MIT
// module (its path with capitals, COPYING), a GPL one, one replaced by an
// Apache fork, and one shipping no licence. The bill of materials names
// each licence; the GPL module is outside the default list, the module
// without a file is said unread, and admitting GPL-3.0 removes the first.
func TestEveryLinkedModuleHasAnAdmittedLicence(t *testing.T) {
	cache := seedModCache(t, map[string]string{
		"github.com/BurntSushi/toml@v1.4.0|COPYING": mitText,
		"example.org/gpl@v1.0.0|LICENSE":            gplText,
		"example.org/fork@v1.0.1|LICENSE.md":        apacheText,
		"example.org/none@v0.1.0|":                  "",
	})
	target := &Target{BinaryPath: "app", ModCache: cache, Build: &debug.BuildInfo{
		GoVersion: "go1.26.0",
		Main:      debug.Module{Path: "example.org/app", Version: "(devel)"},
		Deps: []*debug.Module{
			{Path: "github.com/BurntSushi/toml", Version: "v1.4.0"},
			{Path: "example.org/gpl", Version: "v1.0.0"},
			{Path: "example.org/orig", Version: "v1.0.0", Replace: &debug.Module{Path: "example.org/fork", Version: "v1.0.1"}},
			{Path: "example.org/none", Version: "v0.1.0"},
			{Path: "example.org/local", Version: "v0.0.0", Replace: &debug.Module{Path: "../local"}},
		},
	}}
	licences := map[string]string{}
	for _, m := range SBOM(target) {
		licences[m.Path] = m.License
	}
	for path, want := range map[string]string{
		"stdlib": "BSD-3-Clause", "github.com/BurntSushi/toml": "MIT", "example.org/gpl": "GPL-3.0",
		"example.org/fork": "Apache-2.0", "example.org/none": "", "example.org/app": "",
	} {
		if licences[path] != want {
			t.Errorf("%s: licence %q in the bill of materials, want %q", path, licences[path], want)
		}
	}

	run := func(answers Answers) []Finding {
		t.Helper()
		findings, err := Run(Selection{Components: {"go"}, Goals: {"compliance"}}, answers, target)
		if err != nil {
			t.Fatal(err)
		}
		return findings
	}
	got := run(nil)
	if len(got) != 2 || !strings.Contains(got[0].Current, "example.org/gpl@v1.0.0 (GPL-3.0)") ||
		strings.Contains(got[0].Current, "toml") || strings.Contains(got[0].Current, "fork") ||
		!strings.Contains(got[1].Current, "example.org/none@v0.1.0") || strings.Contains(got[1].Current, "local") {
		t.Errorf("default list: %+v", got)
	}
	got = run(Answers{"licenses": "MIT,Apache-2.0,BSD-3-Clause,GPL-3.0"})
	if slices.ContainsFunc(got, func(f Finding) bool { return strings.Contains(f.Current, "outside") }) {
		t.Errorf("GPL-3.0 admitted, still reported: %+v", got)
	}

	target.ModCache = ""
	if got := run(nil); len(got) != 1 || !strings.Contains(got[0].Current, "no module cache was given") {
		t.Errorf("no cache: %+v", got)
	}
}

// TestALicenceFileNotReadIsUnknown: of two licence files, the one that
// cannot be read does not leave the module under the other alone.
func TestALicenceFileNotReadIsUnknown(t *testing.T) {
	cache := seedModCache(t, map[string]string{"example.org/two@v1.0.0|LICENSE": mitText})
	if err := os.Symlink("COPYING", filepath.Join(cache, "example.org", "two@v1.0.0", "COPYING")); err != nil {
		t.Fatal(err)
	}
	if got := moduleLicenses(cache, "example.org/two", "v1.0.0"); !slices.Equal(got, []string{"MIT", "unknown"}) {
		t.Errorf("licences %v, want MIT and unknown", got)
	}
}

// TestAFullLicenceTextIsNamedByItsTitle: the GPL's article 13 and the
// MPL's definition of a secondary licence quote the Affero licence, and
// the GPL's last page names the Lesser one. Each text is what its title says.
func TestAFullLicenceTextIsNamedByItsTitle(t *testing.T) {
	header := strings.Repeat("Project Name: a library for streams. Maintained by the Authors. ", 7) + "\n\n"
	const gplBody = "\n Copyright (C) 2007 Free Software Foundation, Inc. <https://fsf.org/>\n" +
		" Everyone is permitted to copy and distribute verbatim copies\n of this license document, but changing it is not allowed.\n\n Preamble\n\n" +
		"  The licenses for most software and other practical works are designed\nto take away your freedom to share and change the works.\n\n" +
		"  13. Use with the GNU Affero General Public License.\n\n" +
		"permission to link or combine any covered work with a work licensed\n" +
		"under version 3 of the GNU Affero General Public License into a single\n" +
		"combined work, and to convey the resulting work.\n" +
		"use the GNU Lesser General Public License instead of this License. But first, please read\n" +
		"<https://www.gnu.org/licenses/why-not-lgpl.html>.\n"
	const mplBody = "\n" +
		"1.1. \"Contributor\"\n    means each individual or legal entity that creates, contributes to\n    the creation of, or owns Covered Software.\n\n" +
		"1.2. \"Contributor Version\"\n    means the combination of the Contributions of others (if any) used\n    by a Contributor and that particular Contributor's Contribution.\n\n" +
		"1.12. \"Secondary License\"\n    means either the GNU General Public License, Version 2.0, the GNU\n" +
		"    Lesser General Public License, Version 2.1, the GNU Affero General\n    Public License, Version 3.0, or any later versions of those\n    licenses.\n"
	for want, text := range map[string]string{
		"GPL-3.0":  "                    GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007\n" + gplBody,
		"MPL-2.0":  "Mozilla Public License Version 2.0\n==================================\n" + mplBody,
		"AGPL-3.0": "                    GNU AFFERO GENERAL PUBLIC LICENSE\n                       Version 3, 19 November 2007\n" + gplBody,
		"LGPL-3.0": "                   GNU LESSER GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007\n" + gplBody,
	} {
		if got := identifyLicense(header + text); got != want {
			t.Errorf("a full %s text after a project header is named %q", want, got)
		}
		if got := identifyLicense(text); got != want {
			t.Errorf("a full %s text is named %q", want, got)
		}
	}
}

// TestALicenceFarFromTheStartOfTheFileIsStillNamed: a file that carries
// several licences, or a project's header ahead of a short notice, is read
// by the licence it quotes, not by the first one only.
func TestALicenceFarFromTheStartOfTheFileIsStillNamed(t *testing.T) {
	mit := strings.Repeat("Copyright (c) 2013 The Authors. All rights reserved. ", 8) + "\n" +
		"Permission is hereby granted, free of charge, to any person obtaining a copy of this software [...]\n" +
		"THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND [...]\n\n"
	header := strings.Repeat("Project Name: a library for streams. Maintained by the Authors. ", 6) + "\n\n"
	for name, c := range map[string]struct{ text, want string }{
		"MIT then GPL-3":                            {mit + gplText, "GPL-3.0"},
		"MIT then Apache-2.0":                       {mit + apacheText, "Apache-2.0"},
		"header then GPL-3 notice":                  {header + "This program is free software: you can redistribute it under the terms of the GNU General Public License, version 3 of the License.\n", "GPL-3.0"},
		"Apache-2.0 then GPL-2.0":                   {apacheText + "\n" + strings.Repeat("Some text of the project. ", 20) + "\n GNU GENERAL PUBLIC LICENSE\n Version 2, June 1991\n", "GPL-2.0"},
		"Apache-2.0 alone":                          {apacheText, "Apache-2.0"},
		"MIT alone":                                 {mit, "MIT"},
		"a GPL-3 text a notice of the MPL precedes": {"Contains files under the Mozilla Public License, version 2.0.\n\n" + gplTitle("3, 29 June 2007"), "GPL-3.0"},
		"a GPL-2 text that names a version 3":       {gplTitle("2, June 1991") + "Uses Foo, version 3.\n", "GPL-2.0"},
		"GPL-2 then GPL-3":                          {gplTitle("2, June 1991") + gplTitle("3, 29 June 2007"), "GPL-2.0"},
		"GPL-3 then GPL-2":                          {gplTitle("3, 29 June 2007") + gplTitle("2, June 1991"), "GPL-3.0"},
		"a notice of two licences, no title":        {"The client is under the Mozilla Public License, version 2.0; the server under the GNU Affero General Public License, version 3.\n", "AGPL-3.0"},
	} {
		if got := identifyLicense(c.text); got != c.want {
			t.Errorf("%s: named %q, want %q", name, got, c.want)
		}
	}
}

// gplTitle is the head of a GPL text of a version, as the text sets it.
func gplTitle(version string) string {
	return "                    GNU GENERAL PUBLIC LICENSE\n                       Version " + version + "\n\n Preamble\n"
}
