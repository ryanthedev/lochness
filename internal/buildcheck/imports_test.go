package buildcheck

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const repoRoot = "../.."

func fixture(kind, name string) string { return filepath.Join("testdata", kind, name) }

// assertFixtureDirs fails if testdata/<kind> holds a fixture no table
// names, so every fixture is checked for its own reason.
func assertFixtureDirs(t *testing.T, kind string, names map[string]bool) {
	t.Helper()
	es, err := os.ReadDir(filepath.Join("testdata", kind))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if !names[e.Name()] {
			t.Errorf("fixture %s/%s is not in the test table", kind, e.Name())
		}
	}
}

// wantOne checks that vs is exactly one violation of rule at file.
func wantOne(t *testing.T, vs []Violation, rule, file string) {
	t.Helper()
	if len(vs) != 1 {
		t.Fatalf("got %d violations, want exactly 1 [%s] in %s:\n%v", len(vs), rule, file, vs)
	}
	if vs[0].Rule != rule || !strings.HasPrefix(vs[0].Pos, file+":") && vs[0].Pos != file {
		t.Fatalf("got %v, want [%s] in %s", vs[0], rule, file)
	}
}

// The real tree passes the import rules and (plan 5 DW-1.5) the source
// rules of docs/errors-and-logging.md.
func TestDW_1_4_BoundaryRealTree(t *testing.T) {
	for _, check := range []func(string) ([]Violation, error){CheckBoundaries, CheckSource} {
		vs, err := check(repoRoot)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range vs {
			t.Error(v)
		}
	}
}

// DW-1.4: the ok fixture covers every row, a core test using synctest and
// time.Sleep, a storetest importing its core, and a nested module, a
// testdata tree and an _-prefixed directory full of forbidden imports.
func TestDW_1_4_BoundaryFixtureOK(t *testing.T) {
	vs, err := CheckBoundaries(fixture("boundary", "ok"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Error(v)
	}
}

func TestDW_1_4_BoundaryFixtures(t *testing.T) {
	cases := map[string]struct{ rule, file string }{
		// The DW-1.4 list, (a) to (k).
		"core-imports-net":                  {RuleImport, "internal/node/core/c.go"},
		"core-imports-adapter":              {RuleImport, "internal/server/core/c.go"},
		"core-calls-time-now":               {RuleWallClock, "internal/node/core/c.go"},
		"core-with-timeout":                 {RuleWallClock, "internal/server/core/c.go"},
		"node-adapter-imports-node-adapter": {RuleImport, "internal/node/adapters/control/c.go"},
		"node-imports-server":               {RuleImport, "internal/node/core/c.go"},
		"buildtag-linux-core-imports-os":    {RuleImport, "internal/kernel/keys/k_linux.go"},
		"core-test-imports-net":             {RuleImport, "internal/node/core/c_test.go"},
		"storetest-from-non-test":           {RuleTestOnly, "internal/server/adapters/sqlite/s.go"},
		"unmatched-path":                    {RuleUnmatched, "internal/foo/f.go"},
		"adapter-test-imports-adapter":      {RuleImport, "internal/server/adapters/httpapi/h_test.go"},
		// Wall-clock variants: a value reference, an alias, a dot-import.
		"core-time-now-value": {RuleWallClock, "internal/kernel/clock/c.go"},
		"core-time-alias":     {RuleWallClock, "internal/server/core/c.go"},
		"core-dot-time":       {RuleWallClock, "internal/node/core/c.go"},
		// The remaining rows of the table.
		"lab-imports-internal":         {RuleImport, "cmd/labstun/main.go"},
		"core-imports-testing":         {RuleImport, "internal/node/core/c.go"},
		"cli-imports-node":             {RuleImport, "internal/cli/c.go"},
		"platform-imports-core":        {RuleImport, "internal/platform/keyfile/k.go"},
		"buildcheck-imports-kernel":    {RuleImport, "internal/buildcheck/b.go"},
		"cmd-imports-other-deployable": {RuleImport, "cmd/lochnessd/main.go"},
		"cmd-cli-imports-node":         {RuleImport, "cmd/lochness/main.go"},
		"server-adapter-imports-node":  {RuleImport, "internal/server/adapters/httpapi/h.go"},
		"e2e-from-other-package":       {RuleImport, "internal/server/core/storetest/s.go"},
	}
	names := map[string]bool{"ok": true}
	for name := range p4BoundaryCases {
		names[name] = true // TestP4_DW_1_1_CgoAndBridgeFixtures runs them
	}
	for name, want := range cases {
		names[name] = true
		t.Run(name, func(t *testing.T) {
			vs, err := CheckBoundaries(fixture("boundary", name))
			if err != nil {
				t.Fatal(err)
			}
			wantOne(t, vs, want.rule, want.file)
		})
	}
	assertFixtureDirs(t, "boundary", names)
}

// p4BoundaryCases are plan 4's boundary fixtures (DW-1.1): cgo only in
// cmd/lochness-ios (the ok fixture's shim imports "C"); nebridge only from
// cmd/lochness-ios and e2e (both in the ok fixture), and it composes node
// packages only.
var p4BoundaryCases = map[string]struct{ rule, file string }{
	"cgo-in-node-adapter":               {RuleCgo, "internal/node/adapters/control/c.go"},
	"cgo-in-platform":                   {RuleCgo, "internal/platform/keyfile/k.go"},
	"cgo-in-lochnessd":                  {RuleCgo, "cmd/lochnessd/main.go"},
	"cgo-in-core":                       {RuleCgo, "internal/node/core/c.go"},
	"cgo-in-nebridge":                   {RuleCgo, "internal/node/nebridge/n.go"},
	"lochnessd-imports-nebridge":        {RuleImport, "cmd/lochnessd/main.go"},
	"node-adapter-imports-nebridge":     {RuleImport, "internal/node/adapters/control/c.go"},
	"lochness-ios-imports-node-adapter": {RuleImport, "cmd/lochness-ios/main.go"},
	"nebridge-imports-server":           {RuleImport, "internal/node/nebridge/n.go"},
}

// Plan 4 DW-1.1: each fixture fails with one violation; the ok fixture
// (cgo in cmd/lochness-ios, nebridge imported by it and by e2e) and the
// real tree pass.
func TestP4_DW_1_1_CgoAndBridgeFixtures(t *testing.T) {
	for _, root := range []string{fixture("boundary", "ok"), repoRoot} {
		vs, err := CheckBoundaries(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range vs {
			t.Errorf("%s: %v", root, v)
		}
	}
	for name, want := range p4BoundaryCases {
		t.Run(name, func(t *testing.T) {
			vs, err := CheckBoundaries(fixture("boundary", name))
			if err != nil {
				t.Fatal(err)
			}
			wantOne(t, vs, want.rule, want.file)
		})
	}
}

func TestDW_1_3_AllowlistRealTree(t *testing.T) {
	vs, err := CheckThirdParty(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Error(v)
	}
}

func TestDW_1_3_AllowlistFixtureOK(t *testing.T) {
	vs, err := CheckThirdParty(fixture("allowlist", "ok"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Error(v)
	}
}

func TestDW_1_3_AllowlistFixtures(t *testing.T) {
	cases := map[string]struct{ file, msg string }{
		// The DW-1.3 list, (a) to (d).
		"tailscale-other-package": {"internal/node/adapters/control/c.go", "tailscale.com/tailcfg, which is not on the third-party allowlist"},
		"tailscale-wireguard-go":  {"internal/node/adapters/wgdevice/w.go", "github.com/tailscale/wireguard-go/device, which is not on the third-party allowlist"},
		"derp-outside-connmgr":    {"internal/node/adapters/control/c.go", "tailscale.com/derp, which only internal/node/adapters/connmgr, internal/server/adapters/derprelay may import"},
		"unlisted-module":         {"internal/platform/x/x.go", "github.com/example/unlisted, which is not on the third-party allowlist"},
		// More of the table.
		"core-imports-third-party": {"internal/node/core/c.go", "internal/node/core follows the core rules and may not import the third-party package go4.org/mem"},
		// Pure helpers under node/adapters, support packages and core tests
		// get no third-party module, whatever the subtree rows allow.
		"pathsel-imports-derp":          {"internal/node/adapters/connmgr/pathsel/p.go", "internal/node/adapters/connmgr/pathsel follows the core rules and may not import the third-party package tailscale.com/derp"},
		"pathsel-imports-key":           {"internal/node/adapters/connmgr/pathsel/p.go", "the core rules and may not import the third-party package tailscale.com/types/key"},
		"pathsel-imports-sys":           {"internal/node/adapters/connmgr/pathsel/p.go", "the core rules and may not import the third-party package golang.org/x/sys/unix"},
		"match-imports-wireguard":       {"internal/node/adapters/packetfilter/match/m.go", "internal/node/adapters/packetfilter/match follows the core rules and may not import the third-party package golang.zx2c4.com/wireguard/tun"},
		"storetest-imports-third-party": {"internal/server/core/storetest/s.go", "internal/server/core/storetest follows the core rules and may not import the third-party package modernc.org/sqlite"},
		"core-test-imports-third-party": {"internal/node/core/c_test.go", "internal/node/core follows the core rules and may not import the third-party package go4.org/mem"},
		"cli-imports-key":               {"internal/cli/c.go", "tailscale.com/types/key, which only"},
		"crypto-outside-noise":          {"internal/platform/keyfile/k.go", "golang.org/x/crypto/curve25519, which only internal/platform/noise may import"},
		"crypto-unlisted-package":       {"internal/platform/noise/n.go", "golang.org/x/crypto/nacl/box, which is not on the third-party allowlist"},
		"derphttp":                      {"internal/node/adapters/connmgr/c.go", "tailscale.com/derp/derphttp, which is not on the third-party allowlist"},
		"flynn-in-main-module":          {"internal/platform/noise/n_test.go", "github.com/flynn/noise, which is not on the third-party allowlist"},
		// Plan 4: gvisor only in netstackdev (and e2e), so wgdevice and the
		// iOS bridge link none; nebridge gets wireguard-go and the key
		// types (the ok fixture), not connmgr's libraries.
		"gvisor-in-wgdevice": {"internal/node/adapters/wgdevice/w.go", "gvisor.dev/gvisor/pkg/tcpip, which only internal/node/adapters/wgdevice/netstackdev, internal/node/adapters/servicestack, internal/e2e may import"},
		"gvisor-in-nebridge": {"internal/node/nebridge/n.go", "gvisor.dev/gvisor/pkg/tcpip, which only"},
		"derp-in-nebridge":   {"internal/node/nebridge/n.go", "tailscale.com/derp, which only"},
	}
	names := map[string]bool{"ok": true}
	for name, want := range cases {
		names[name] = true
		t.Run(name, func(t *testing.T) {
			vs, err := CheckThirdParty(fixture("allowlist", name))
			if err != nil {
				t.Fatal(err)
			}
			wantOne(t, vs, RuleAllowlist, want.file)
			if !strings.Contains(vs[0].Msg, want.msg) {
				t.Fatalf("message %q does not contain %q", vs[0].Msg, want.msg)
			}
		})
	}
	assertFixtureDirs(t, "allowlist", names)
}

// DW-1.4: neither daemon links the other deployable's packages.
func TestDW_1_4_DeployablesDoNotCrossLink(t *testing.T) {
	for _, tc := range []struct{ cmd, banned string }{
		{"./cmd/lochness-server", "/internal/node/"},
		{"./cmd/lochnessd", "/internal/server/"},
		{"./cmd/lochness", "/internal/server/"},
		{"./cmd/lochness", "/internal/node/"},
	} {
		for _, goos := range []string{"darwin", "linux"} {
			for _, p := range crossLinks(t, repoRoot, tc.cmd, tc.banned, goos) {
				t.Errorf("GOOS=%s %s depends on %s", goos, tc.cmd, p)
			}
		}
	}
}

// Plan 4 DW-1.4: wgdevice links no gvisor, on the desktop or on iOS: the
// userspace netstack is wgdevice/netstackdev's.
func TestP4_DW_1_4_WgdeviceNoGvisor(t *testing.T) {
	for _, goos := range []string{"darwin", "ios"} {
		if goos == "ios" {
			t.Setenv("CGO_ENABLED", "1") // the iOS framework is a cgo build
		}
		for _, p := range crossLinks(t, repoRoot, "./internal/node/adapters/wgdevice", "gvisor.dev/", goos) {
			t.Errorf("GOOS=%s wgdevice depends on %s", goos, p)
		}
	}
	if got := crossLinks(t, repoRoot, "./internal/node/adapters/wgdevice/netstackdev", "gvisor.dev/", "darwin"); len(got) == 0 {
		t.Error("netstackdev links no gvisor: the check would not notice it in wgdevice either")
	}
}

// The cross-link check finds a real cross-link (the real tree's cmds wire
// no internal package yet in Phase 1, so its own test passes trivially).
func TestDW_1_4_CrossLinkDetected(t *testing.T) {
	root := filepath.Join("testdata", "crosslink", "lochnessd-links-server")
	got := crossLinks(t, root, "./cmd/lochnessd", "/internal/server/", "linux")
	if want := []string{"github.com/ryanthedev/lochness/internal/server/core"}; !slices.Equal(got, want) {
		t.Fatalf("crossLinks = %v, want %v", got, want)
	}
}

// crossLinks returns the packages in cmd's GOOS dependency graph, listed
// by `go list -deps` from root, whose path contains banned.
func crossLinks(t *testing.T, root, cmd, banned, goos string) []string {
	t.Helper()
	c := exec.Command("go", "list", "-deps", cmd)
	c.Dir = root
	c.Env = append(os.Environ(), "GOOS="+goos)
	out, err := c.Output()
	if err != nil {
		t.Fatalf("go list %s in %s: %v", cmd, root, err)
	}
	var found []string
	for _, p := range strings.Fields(string(out)) {
		if strings.Contains(p, banned) {
			found = append(found, p)
		}
	}
	return found
}

// Only listed support packages are test-only: a core subpackage whose name
// merely ends in "test" stays pure.
func TestClassifySupportPackages(t *testing.T) {
	for dir, want := range map[string]kind{
		"internal/server/core/storetest":      kindSupport,
		"internal/server/core/storetest/sub":  kindSupport,
		"internal/server/core/latest":         kindPure,
		"internal/node/core/footest":          kindPure,
		"internal/node/core":                  kindPure,
		"internal/server/core/storetestextra": kindPure,
		"internal/kernel/logtest":             kindSupport,
		"internal/kernel/logtest/sub":         kindSupport,
		"internal/kernel/logtestx":            kindPure,
		"internal/kernel/wire":                kindPure,
		"internal/node/nebridge":              kindNodeBridge,
		"internal/node/nebridge/sub":          kindNodeBridge,
		"cmd/lochness-ios":                    kindCmdIOS,
	} {
		c, ok := classify(dir)
		if !ok || c.kind != want {
			t.Errorf("classify(%s) = %v, %v; want kind %v", dir, c, ok, want)
		}
		if testOnly(dir) != (want == kindSupport) {
			t.Errorf("testOnly(%s) = %v", dir, testOnly(dir))
		}
	}
}

func TestViolationString(t *testing.T) {
	v := Violation{Pos: "a/b.go:3", Rule: RuleImport, Msg: "m"}
	if v.String() != "a/b.go:3: [import] m" {
		t.Fatalf("String = %q", v.String())
	}
}

// Error paths shared by both checks.
func TestCheckErrors(t *testing.T) {
	writeTree := func(t *testing.T, files map[string]string) string {
		t.Helper()
		root := t.TempDir()
		for rel, content := range files {
			p := filepath.Join(root, rel)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	const gomod = "module example.com/m\n"
	cases := map[string]func(t *testing.T) string{
		"no go.mod": func(t *testing.T) string { return t.TempDir() },
		"syntax": func(t *testing.T) string {
			return writeTree(t, map[string]string{"go.mod": gomod, "cmd/lochness/x.go": "package"})
		},
		"unreadable file": func(t *testing.T) string {
			root := writeTree(t, map[string]string{"go.mod": gomod, "cmd/lochness/x.go": "package main\n"})
			chmod(t, filepath.Join(root, "cmd/lochness/x.go"), 0)
			return root
		},
		// Searchable but unreadable: the go.mod Lstat finds nothing, then
		// listing the directory fails.
		"unlistable dir": func(t *testing.T) string {
			root := writeTree(t, map[string]string{"go.mod": gomod, "cmd/lochness/x.go": "package main\n"})
			chmod(t, filepath.Join(root, "cmd"), 0o300)
			return root
		},
		"unreadable dir": func(t *testing.T) string {
			root := writeTree(t, map[string]string{"go.mod": gomod, "cmd/lochness/x.go": "package main\n"})
			chmod(t, filepath.Join(root, "cmd"), 0)
			return root
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			root := setup(t)
			if _, err := CheckBoundaries(root); err == nil {
				t.Error("CheckBoundaries: no error")
			}
			if _, err := CheckThirdParty(root); err == nil {
				t.Error("CheckThirdParty: no error")
			}
		})
	}
}

// chmod changes a mode and restores it at cleanup so TempDir removal works.
func chmod(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores file modes; this case runs as a normal user (macOS profile)")
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(p, 0o755) })
}

// DW-1.6: kernel/logtest is a test-support package: every row that may
// import the kernel may import it from a _test.go file (and e2e from any
// file), no non-test file may, and logtest itself follows the support
// rules (the kernel only, pureStd plus testing, no wall clock).
func TestP5_DW_1_6_LogtestFixtures(t *testing.T) {
	vs, err := CheckBoundaries(fixture("logtest", "ok"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Error(v)
	}
	cases := map[string]struct{ rule, file string }{
		"adapter-non-test":         {RuleTestOnly, "internal/node/adapters/control/c.go"},
		"core-non-test":            {RuleTestOnly, "internal/node/core/c.go"},
		"kernel-non-test":          {RuleTestOnly, "internal/kernel/wire/w.go"},
		"logtest-imports-platform": {RuleImport, "internal/kernel/logtest/logtest.go"},
		"logtest-imports-core":     {RuleImport, "internal/kernel/logtest/logtest.go"},
		"logtest-imports-os":       {RuleImport, "internal/kernel/logtest/logtest.go"},
		"logtest-calls-time-now":   {RuleWallClock, "internal/kernel/logtest/logtest.go"},
		"lab-imports-logtest":      {RuleImport, "cmd/labnat/main_test.go"},
	}
	names := map[string]bool{"ok": true}
	for name, want := range cases {
		names[name] = true
		t.Run(name, func(t *testing.T) {
			vs, err := CheckBoundaries(fixture("logtest", name))
			if err != nil {
				t.Fatal(err)
			}
			wantOne(t, vs, want.rule, want.file)
		})
	}
	assertFixtureDirs(t, "logtest", names)
}

// p3p2 follow-up 5: platform/tlstest imports "testing" from non-test
// code, so it is test-support: _test.go files (and e2e) may import it,
// product code (an adapter, the CLI, another platform package) may not.
func TestTLSTestIsTestOnly(t *testing.T) {
	vs, err := CheckBoundaries(fixture("tlstest", "ok"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Error(v)
	}
	cases := map[string]string{
		"adapter-non-test":  "internal/server/adapters/httpapi/h.go",
		"cli-non-test":      "internal/cli/c.go",
		"platform-non-test": "internal/platform/tlsroots/t.go",
	}
	names := map[string]bool{"ok": true}
	for name, file := range cases {
		names[name] = true
		t.Run(name, func(t *testing.T) {
			vs, err := CheckBoundaries(fixture("tlstest", name))
			if err != nil {
				t.Fatal(err)
			}
			wantOne(t, vs, RuleTestOnly, file)
		})
	}
	assertFixtureDirs(t, "tlstest", names)
	if !testOnly("internal/platform/tlstest") || !testOnly("internal/platform/tlstest/sub") || testOnly("internal/platform/tlstestx") || testOnly("internal/platform/tlsroots") {
		t.Error("testOnly does not match exactly platform/tlstest and below")
	}
}

// DW-1.5: a go.mod Lstat failure other than not-exist stops the walk with
// the directory named, instead of being read as "no nested module".
func TestP5_DW_1_5_GoFilesLstatError(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "cmd")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	chmod(t, sub, 0o600) // readable entry, but no search permission: Lstat of cmd/go.mod is EACCES
	_, err := GoFiles(root)
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("GoFiles error = %v, want a permission error", err)
	}
	if want := "checking " + sub + " for go.mod"; !strings.Contains(err.Error(), want) {
		t.Fatalf("GoFiles error %q does not contain %q", err, want)
	}
}

func TestModulePath(t *testing.T) {
	for content, want := range map[string]string{
		"// c\nmodule example.com/a\n\ngo 1.22\n": "example.com/a",
		"module \"example.com/q\"\n":              "example.com/q",
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "go.mod"), []byte(content), 0o644)
		got, err := ModulePath(dir)
		if err != nil || got != want {
			t.Errorf("ModulePath(%q) = %q, %v", content, got, err)
		}
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("go 1.22\n"), 0o644)
	if _, err := ModulePath(dir); err == nil || !strings.Contains(err.Error(), "no module directive") {
		t.Errorf("ModulePath without module line: %v", err)
	}
}

func TestGoFilesSkips(t *testing.T) {
	files, err := GoFiles(fixture("boundary", "ok"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.Contains(f, "testdata/") || strings.Contains(f, "interop/") || strings.Contains(f, "_ignored/") {
			t.Errorf("GoFiles listed skipped file %s", f)
		}
	}
	if len(files) != 23 {
		t.Errorf("GoFiles listed %d files, want 23: %v", len(files), files)
	}
}

// Plan 8 DW-1.4: gVisor reaches lochnessd on both desktops through
// servicestack (the in-tunnel TCP services), and neither it nor
// servicestack reaches the iOS framework (TestIOSGraph checks the real
// iOS graph against iosBannedPkgs, which lists both).
func TestP8_DW_1_4_ServicestackDesktopOnly(t *testing.T) {
	const svc = "/internal/node/adapters/servicestack"
	for _, goos := range []string{"darwin", "linux"} {
		if got := crossLinks(t, repoRoot, "./cmd/lochnessd", svc, goos); len(got) != 1 {
			t.Errorf("GOOS=%s lochnessd links %v, want servicestack", goos, got)
		}
	}
	t.Setenv("CGO_ENABLED", "1") // the iOS framework is a cgo build
	for _, banned := range []string{svc, "gvisor.dev/"} {
		if got := crossLinks(t, repoRoot, "./cmd/lochness-ios", banned, "ios"); len(got) != 0 {
			t.Errorf("GOOS=ios cmd/lochness-ios links %v", got)
		}
	}
	var banned []string
	for _, b := range iosBannedPkgs {
		banned = append(banned, b.pkg)
	}
	for _, want := range []string{"gvisor.dev/gvisor", "internal/node/adapters/servicestack"} {
		if !slices.Contains(banned, want) {
			t.Errorf("iosBannedPkgs lacks %s", want)
		}
	}
}
