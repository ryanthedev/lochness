package buildcheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/licensecheck"
)

// AllowedLicenses are the license IDs a dependency may carry.
var AllowedLicenses = []string{"MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC"}

// minCoverage is the share of a license file that must match known license
// text. Below it the file likely adds terms the classifier cannot see.
const minCoverage = 75.0

// platform is one build configuration whose dependency graph is listed.
type platform struct {
	goos, goarch string
	cgo          bool
}

// licensePlatforms are the platforms whose dependency graphs are unioned:
// everything we ship to. The desktop binaries are pure Go; the iOS
// framework is a cgo c-archive (plan 4).
var licensePlatforms = []platform{
	{"darwin", "arm64", false}, {"darwin", "amd64", false},
	{"linux", "arm64", false}, {"linux", "amd64", false},
	{"ios", "arm64", true},
}

// goList runs `go list -deps -json ./...` in dir for one platform (the
// license check in the module root, the iOS graph check in
// cmd/lochness-ios). Tests replace it to script its output.
var goList = func(dir, goos, goarch string, cgo bool) ([]byte, error) {
	return runGoList(dir, goos, goarch, cgo)
}

// goListTyped is goList with -export -compiled: each package's export
// data and the Go files it compiles (cgo output included), for
// CheckErrors. Tests replace it to script its output.
var goListTyped = func(dir, goos, goarch string, cgo bool) ([]byte, error) {
	return runGoList(dir, goos, goarch, cgo, "-export", "-compiled")
}

// runGoList runs goListCmd and returns its stdout; a failure carries the
// platform, the directory and go's stderr.
func runGoList(dir, goos, goarch string, cgo bool, flags ...string) ([]byte, error) {
	cmd := goListCmd(dir, goos, goarch, cgo, flags...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list %s(%s/%s) in %s, cgo %v: %w: %s", strings.Join(append(flags, ""), " "), goos, goarch, dir, cgo, err, stderr.Bytes())
	}
	return out, nil
}

// goListCmd is goList's command, with flags added after -deps -json.
func goListCmd(dir, goos, goarch string, cgo bool, flags ...string) *exec.Cmd {
	cgoEnv := "CGO_ENABLED=0"
	if cgo {
		cgoEnv = "CGO_ENABLED=1"
	}
	cmd := exec.Command("go", slices.Concat([]string{"list", "-deps", "-json"}, flags, []string{"./..."})...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, cgoEnv)
	return cmd
}

// module is the part of `go list -json` output the license check needs.
type module struct {
	Path, Version, Dir string
	Main               bool
}

// CheckLicenses classifies the license of every module that the packages of
// the module in dir depend on, on any shipped platform, and reports each
// whose license files are missing, unclassified, mostly unrecognised text,
// or not in AllowedLicenses. Modules listed in overrides (module path ->
// reason) are accepted as they are. The main module is not checked.
func CheckLicenses(dir string, overrides map[string]string) ([]Violation, error) {
	mods := map[string]module{}
	for _, p := range licensePlatforms {
		out, err := goList(dir, p.goos, p.goarch, p.cgo)
		if err != nil {
			return nil, fmt.Errorf("buildcheck: %w", err)
		}
		if err := collectModules(bytes.NewReader(out), mods); err != nil {
			return nil, err
		}
	}
	var vs []Violation
	for _, path := range slices.Sorted(maps.Keys(mods)) {
		m := mods[path]
		if _, ok := overrides[path]; ok {
			continue
		}
		problem, err := licenseProblem(m.Dir)
		if err != nil {
			return nil, err
		}
		if problem != "" {
			vs = append(vs, Violation{m.Path + "@" + m.Version, RuleLicense, problem})
		}
	}
	return vs, nil
}

// collectModules adds the non-main modules of a `go list -json` package
// stream to mods.
func collectModules(r io.Reader, mods map[string]module) error {
	dec := json.NewDecoder(r)
	for {
		var pkg struct{ Module *module }
		if err := dec.Decode(&pkg); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("buildcheck: decode go list output: %w", err)
		}
		if pkg.Module != nil && !pkg.Module.Main {
			mods[pkg.Module.Path] = *pkg.Module
		}
	}
}

// licenseProblem classifies the LICENSE*/LICENCE*/COPYING* files at the
// root of a module directory and explains what is wrong, or returns "".
func licenseProblem(dir string) (string, error) {
	if dir == "" {
		return "module source is not available to classify", nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("buildcheck: %w", err)
	}
	var problems []string
	found := false
	for _, e := range entries {
		if e.IsDir() || !isLicenseFile(e.Name()) {
			continue
		}
		found = true
		text, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return "", fmt.Errorf("buildcheck: %w", err)
		}
		if p := classifyLicense(text); p != "" {
			problems = append(problems, e.Name()+": "+p)
		}
	}
	if !found {
		return "no LICENSE or COPYING file at the module root", nil
	}
	return strings.Join(problems, "; "), nil
}

// isLicenseFile reports whether name is a license file: LICENSE, LICENCE or
// COPYING, optionally followed by an extension or a "-<variant>" suffix
// (LICENSE.md, LICENSE-MIT), but never Go source such as license.go.
func isLicenseFile(name string) bool {
	if strings.HasSuffix(name, ".go") {
		return false
	}
	upper := strings.ToUpper(name)
	for _, base := range []string{"LICENSE", "LICENCE", "COPYING"} {
		if rest, ok := strings.CutPrefix(upper, base); ok && (rest == "" || rest[0] == '.' || rest[0] == '-') {
			return true
		}
	}
	return false
}

// classifyLicense explains why a license text is not acceptable, or
// returns "".
func classifyLicense(text []byte) string {
	cov := licensecheck.Scan(text)
	if len(cov.Match) == 0 {
		return "unclassified license text"
	}
	var bad []string
	for _, m := range cov.Match {
		if !slices.Contains(AllowedLicenses, m.ID) && !slices.Contains(bad, m.ID) {
			bad = append(bad, m.ID)
		}
	}
	if bad != nil {
		return fmt.Sprintf("license %s is not in the allowed set %v", strings.Join(bad, ", "), AllowedLicenses)
	}
	if cov.Percent < minCoverage {
		return fmt.Sprintf("only %.0f%% of the text matches a known license; it may add terms", cov.Percent)
	}
	return ""
}

// ReadOverrides parses a license-overrides file: one "<module path>
// <reason>" per line; blank lines and lines starting with # are ignored. An
// override without a reason is an error.
func ReadOverrides(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("buildcheck: %w", err)
	}
	overrides := map[string]string{}
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		mod, reason, _ := strings.Cut(line, " ")
		if reason = strings.TrimSpace(reason); reason == "" {
			return nil, fmt.Errorf("buildcheck: %s:%d: override for %s has no reason", path, n, mod)
		}
		overrides[mod] = reason
	}
	return overrides, nil
}
