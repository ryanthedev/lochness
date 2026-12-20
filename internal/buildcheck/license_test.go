package buildcheck

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func overrides(t *testing.T) map[string]string {
	t.Helper()
	o, err := ReadOverrides("license_overrides.txt")
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// DW-1.6: every module the shipped packages depend on, on darwin and
// linux, arm64 and amd64, carries an allowed license.
func TestDW_1_6_LicensesRealTree(t *testing.T) {
	vs, err := CheckLicenses(repoRoot, overrides(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Error(v)
	}
}

// DW-1.6: an offline fixture whose dependency is replaced by a local
// directory carrying the GPL-3.0 text fails the check; an override with a
// reason accepts it.
func TestDW_1_6_LicenseGPLFixture(t *testing.T) {
	t.Setenv("GOPROXY", "off")
	dir := filepath.Join("testdata", "license", "gpl")
	vs, err := CheckLicenses(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantOne(t, vs, RuleLicense, "example.com/gpldep@v0.0.0")
	if !strings.Contains(vs[0].Msg, "LICENSE: license GPL-3.0 is not in the allowed set") {
		t.Fatalf("message = %q", vs[0].Msg)
	}
	vs, err = CheckLicenses(dir, map[string]string{"example.com/gpldep": "reviewed"})
	if err != nil || len(vs) != 0 {
		t.Fatalf("with override: %v, %v", vs, err)
	}
}

func TestCheckLicensesGoListFails(t *testing.T) {
	_, err := CheckLicenses(t.TempDir(), nil) // no go.mod: go list exits non-zero
	if err == nil || !strings.Contains(err.Error(), "go list (darwin/arm64)") {
		t.Fatalf("err = %v", err)
	}
}

func fakeGoList(t *testing.T, out string) {
	t.Helper()
	saved := goList
	goList = func(string, string, string, bool) ([]byte, error) { return []byte(out), nil }
	t.Cleanup(func() { goList = saved })
}

func TestCheckLicensesBadGoListOutput(t *testing.T) {
	fakeGoList(t, `{"Module": `)
	if _, err := CheckLicenses(".", nil); err == nil || !strings.Contains(err.Error(), "decode go list output") {
		t.Fatalf("err = %v", err)
	}
}

func TestCheckLicensesUnreadableModuleDir(t *testing.T) {
	dir := t.TempDir()
	chmod(t, dir, 0)
	fakeGoList(t, `{"Module": {"Path": "example.com/x", "Dir": "`+dir+`"}}`)
	if _, err := CheckLicenses(".", nil); err == nil {
		t.Fatal("no error for an unreadable module dir")
	}
}

func TestLicenseProblem(t *testing.T) {
	write := func(t *testing.T, files map[string]string) string {
		t.Helper()
		dir := t.TempDir()
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	cases := map[string]struct {
		files map[string]string
		want  string
	}{
		"mit":              {map[string]string{"LICENSE": mitText, "main.go": ""}, ""},
		"licence spelling": {map[string]string{"LICENCE.txt": mitText}, ""},
		"mit and copying":  {map[string]string{"LICENSE-MIT": mitText, "COPYING": mitText}, ""},
		"no license":       {map[string]string{"README": "hi", "license.go": "package x", "LICENSES_NOTES": "x"}, "no LICENSE or COPYING file"},
		"unclassified":     {map[string]string{"LICENSE": "You may do as you please, but only on Tuesdays."}, "LICENSE: unclassified license text"},
		"extra terms":      {map[string]string{"LICENSE": mitText + strings.Repeat("Additional custom restriction applies to all commercial use. ", 60)}, "LICENSE: only"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := licenseProblem(write(t, tc.files))
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Fatalf("licenseProblem = %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("license is a directory", func(t *testing.T) {
		dir := t.TempDir()
		os.Mkdir(filepath.Join(dir, "LICENSES"), 0o755)
		if got, _ := licenseProblem(dir); !strings.Contains(got, "no LICENSE") {
			t.Fatalf("licenseProblem = %q", got)
		}
	})
	t.Run("no source", func(t *testing.T) {
		if got, _ := licenseProblem(""); !strings.Contains(got, "not available") {
			t.Fatalf("licenseProblem = %q", got)
		}
	})
	t.Run("unreadable license", func(t *testing.T) {
		dir := write(t, map[string]string{"LICENSE": mitText})
		chmod(t, filepath.Join(dir, "LICENSE"), 0)
		if _, err := licenseProblem(dir); err == nil {
			t.Fatal("no error for an unreadable LICENSE")
		}
	})
}

func TestReadOverrides(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	os.WriteFile(good, []byte("# comment\n\nexample.com/a  reviewed: dual MIT/GPL, MIT chosen\n"), 0o644)
	o, err := ReadOverrides(good)
	if err != nil || len(o) != 1 || o["example.com/a"] != "reviewed: dual MIT/GPL, MIT chosen" {
		t.Fatalf("ReadOverrides = %v, %v", o, err)
	}
	bad := filepath.Join(dir, "bad")
	os.WriteFile(bad, []byte("# c\nexample.com/a\n"), 0o644)
	if _, err := ReadOverrides(bad); err == nil || !strings.Contains(err.Error(), "bad:2: override for example.com/a has no reason") {
		t.Fatalf("err = %v", err)
	}
	if _, err := ReadOverrides(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
}

const mitText = `MIT License

Copyright (c) 2026 Example

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`
