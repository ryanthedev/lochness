//go:build darwin && cgo && lochnesscabi

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// abi is the plan's C ABI table: name -> return type and parameter types.
var abi = map[string][]string{
	"lc_set_callbacks": {"int32_t", "const lc_callbacks*", "void*"},
	"lc_start":         {"int32_t", "const char*"},
	"lc_settings_done": {"int32_t", "int32_t", "int64_t", "int32_t", "const char*"},
	"lc_link_changed":  {"int32_t", "int32_t", "const char*"},
	"lc_sleep":         {"int32_t", "int32_t"},
	"lc_wake":          {"int32_t", "int32_t"},
	"lc_emit_event":    {"int32_t", "int32_t", "const char*"},
	"lc_update_prefs":  {"int32_t", "int32_t", "const char*"},
	"lc_status":        {"char*", "int32_t"},
	"lc_resolve":       {"char*", "int32_t", "const char*"},
	"lc_ping":          {"char*", "int32_t", "const char*", "int64_t"},
	"lc_stop":          {"int32_t", "int32_t"},
	"lc_version":       {"char*"},
	"lc_abi_version":   {"int32_t"},
	"lc_free":          {"void", "char*"},
}

var externRE = regexp.MustCompile(`(?m)^extern\s+(.+?)\s*\b(lc_\w+)\s*\((.*)\);`)

// decls parses the lc_* extern declarations of a header: name -> return
// type then parameter types (names dropped), spaces normalized.
func decls(t *testing.T, header string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, m := range externRE.FindAllStringSubmatch(header, -1) {
		sig := []string{normType(m[1])}
		if p := strings.TrimSpace(m[3]); p != "void" && p != "" {
			for _, param := range strings.Split(p, ",") {
				param = strings.TrimSpace(param)
				// Drop the parameter name: the last identifier.
				i := strings.LastIndexFunc(param, func(r rune) bool { return r == '*' || r == ' ' })
				sig = append(sig, normType(param[:i+1]))
			}
		}
		out[m[2]] = sig
	}
	return out
}

// normType writes "T *" and "T*" alike and maps cgo's Go typedefs.
func normType(s string) string {
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, "*", " * ")), " ")
	s = strings.ReplaceAll(s, " *", "*")
	return strings.NewReplacer("GoInt32", "int32_t", "GoInt64", "int64_t").Replace(s)
}

// noConst drops const from every type of sigs.
func noConst(sigs map[string][]string) map[string][]string {
	out := map[string][]string{}
	for name, sig := range sigs {
		for _, ty := range sig {
			out[name] = append(out[name], strings.TrimPrefix(ty, "const "))
		}
	}
	return out
}

// archive builds the darwin c-archive of this package into a temp dir and
// returns the .a and the cgo-generated header.
func archive(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	a := filepath.Join(dir, "liblochness.a")
	cmd := exec.Command("go", "build", "-buildmode=c-archive", "-trimpath", "-o", a, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=1", "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build -buildmode=c-archive: %v\n%s", err, out)
	}
	h, err := os.ReadFile(filepath.Join(dir, "liblochness.h"))
	if err != nil {
		t.Fatal(err)
	}
	return a, string(h)
}

func TestP4_DW_2_4_HeaderMatchesExports(t *testing.T) {
	_, generated := archive(t)
	hand, err := os.ReadFile("lochness.h")
	if err != nil {
		t.Fatal(err)
	}
	gen, mine := decls(t, generated), decls(t, string(hand))
	if len(mine) != len(abi) {
		t.Fatalf("lochness.h declares %d exports %v, the ABI table %d", len(mine), mine, len(abi))
	}
	for name, want := range abi {
		if !slices.Equal(mine[name], want) {
			t.Errorf("lochness.h %s: %q, ABI table %q", name, mine[name], want)
		}
	}
	if g, m := noConst(gen), noConst(mine); len(g) != len(m) {
		t.Errorf("exports: generated %v, lochness.h %v", g, m)
	} else {
		for name := range m {
			if !slices.Equal(g[name], m[name]) {
				t.Errorf("%s: generated %q, lochness.h %q (const ignored)", name, g[name], m[name])
			}
		}
	}
}

func TestHeaderParsing(t *testing.T) {
	got := decls(t, "extern GoInt32 lc_a(const  char *x, GoInt64 y);\nextern void lc_b(void);\nextern char* lc_c();\n")
	want := map[string][]string{"lc_a": {"int32_t", "const char*", "int64_t"}, "lc_b": {"void"}, "lc_c": {"char*"}}
	for name, w := range want {
		if !slices.Equal(got[name], w) {
			t.Errorf("%s: %q, want %q", name, got[name], w)
		}
	}
}

// linkFlags turns module.modulemap's link lines into linker flags.
func linkFlags(t *testing.T) []string {
	t.Helper()
	mm, err := os.ReadFile("module.modulemap")
	if err != nil {
		t.Fatal(err)
	}
	var flags []string
	for _, m := range regexp.MustCompile(`link\s+(framework\s+)?"([^"]+)"`).FindAllStringSubmatch(string(mm), -1) {
		if m[1] != "" {
			flags = append(flags, "-framework", m[2])
		} else {
			flags = append(flags, "-l"+m[2])
		}
	}
	return flags
}

func TestP4_DW_2_4_SmokeLink(t *testing.T) {
	a, _ := archive(t)
	flags := linkFlags(t)
	if want := []string{"-framework", "Security", "-framework", "CoreFoundation", "-lresolv"}; !slices.Equal(flags, want) {
		t.Fatalf("modulemap link set %q, want %q", flags, want)
	}
	bin := filepath.Join(t.TempDir(), "smoke")
	args := append([]string{"-Wall", "-Werror", "-I", ".", "-o", bin, "testdata/smoke.c", a}, flags...)
	if out, err := exec.Command("cc", args...).CombinedOutput(); err != nil {
		t.Fatalf("cc %q: %v\n%s", args, err, out)
	}
	out, err := exec.Command(bin).CombinedOutput()
	if err != nil {
		t.Fatalf("smoke: %v\n%s", err, out)
	}
	if !strings.HasPrefix(string(out), "version lochness ") || !strings.HasSuffix(string(out), "start -4\n") {
		t.Fatalf("smoke output %q", out)
	}
}
