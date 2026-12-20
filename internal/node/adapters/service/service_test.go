package service

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the golden files")

var golden = map[string]string{"linux": "lochnessd.service", "darwin": "lochnessd.plist"}

// recorder records argv and fails the calls in fail (1-based).
type recorder struct {
	calls []string
	fail  map[int]bool
}

func (r *recorder) run(_ context.Context, argv []string) error {
	r.calls = append(r.calls, strings.Join(argv, " "))
	if r.fail[len(r.calls)] {
		return errors.New("exit status 1")
	}
	return nil
}

func opts(t *testing.T, goos string, rec *recorder) Options {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"etc/systemd/system", "Library/LaunchDaemons"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return Options{Binary: "/usr/local/bin/lochnessd", GOOS: goos, Root: root, Run: rec.run, Stat: rootOwned}
}

// DW-2.2: the generated systemd unit and launchd plist match the golden
// files (go test -update rewrites them).
func TestP3_DW_2_2_GoldenFiles(t *testing.T) {
	for goos, name := range golden {
		path, data, err := File(Options{Binary: "/usr/local/bin/lochnessd", GOOS: goos})
		if err != nil {
			t.Fatal(err)
		}
		if want := map[string]string{"linux": "/etc/systemd/system/lochnessd.service", "darwin": "/Library/LaunchDaemons/" + Label + ".plist"}[goos]; path != want {
			t.Errorf("%s: path %s, want %s", goos, path, want)
		}
		gp := filepath.Join("testdata", name)
		if *update {
			if err := os.WriteFile(gp, data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(gp)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, want) {
			t.Errorf("%s: generated\n%s\nwant (%s)\n%s", goos, data, gp, want)
		}
	}
}

// DW-2.2: systemd-analyze verify accepts the unit when the tool is there
// (a Linux host with systemd); elsewhere the check is skipped and says so.
func TestP3_DW_2_2_SystemdAnalyze(t *testing.T) {
	tool, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skipf("systemd-analyze not found (%v): unit not verified here; the golden file still is", err)
	}
	bin, err := os.Executable() // verify checks that ExecStart's binary exists
	if err != nil {
		t.Fatal(err)
	}
	_, data, err := File(Options{Binary: bin, GOOS: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	unit := filepath.Join(t.TempDir(), unitName)
	if err := os.WriteFile(unit, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(tool, "verify", unit).CombinedOutput(); err != nil {
		t.Fatalf("systemd-analyze verify: %v: %s", err, out)
	}
	t.Logf("systemd-analyze verify accepted the unit")
}

// Install writes the file and runs the service manager in order; the
// extra flags reach ExecStart and ProgramArguments.
func TestInstallAndUninstall(t *testing.T) {
	for goos, wantInstall := range map[string][]string{
		"linux":  {"systemctl daemon-reload", "systemctl enable lochnessd.service", "systemctl restart lochnessd.service"},
		"darwin": {"launchctl bootout system/" + Label, "launchctl bootstrap system <path>"},
	} {
		rec := &recorder{}
		o := opts(t, goos, rec)
		o.Args = []string{"--state", "/srv/lochness"}
		path, _, _ := File(o)
		if err := Install(context.Background(), o); err != nil {
			t.Fatal(err)
		}
		for i := range wantInstall {
			wantInstall[i] = strings.ReplaceAll(wantInstall[i], "<path>", path)
		}
		if !slices.Equal(rec.calls, wantInstall) {
			t.Errorf("%s: install ran %q, want %q", goos, rec.calls, wantInstall)
		}
		data, err := os.ReadFile(path)
		fi, _ := os.Stat(path)
		if err != nil || !bytes.Contains(data, []byte("/srv/lochness")) || fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s: file %s (%v): %s", goos, fi.Mode(), err, data)
		}
		rec.calls = nil
		if err := Uninstall(context.Background(), o); err != nil {
			t.Fatal(err)
		}
		wantUn := map[string][]string{"linux": {"systemctl disable --now lochnessd.service", "systemctl daemon-reload"}, "darwin": {"launchctl bootout system/" + Label}}[goos]
		if !slices.Equal(rec.calls, wantUn) {
			t.Errorf("%s: uninstall ran %q, want %q", goos, rec.calls, wantUn)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s: file left: %v", goos, err)
		}
	}
}

// Failures: a bootout of nothing loaded (install) and a stop of a stopped
// service (uninstall) are logged and the rest runs; a failed reload or
// enable fails; unsafe paths, relative paths and other OSes are refused.
func TestInstallFailures(t *testing.T) {
	var logs []string
	logf := func(f string, a ...any) { logs = append(logs, f) }
	rec := &recorder{fail: map[int]bool{1: true}}
	o := opts(t, "darwin", rec)
	o.Logf = logf
	if err := Install(context.Background(), o); err != nil || len(logs) != 1 {
		t.Fatalf("install with nothing loaded: %v, logs %q", err, logs)
	}
	rec.calls, rec.fail = nil, map[int]bool{1: true}
	if err := Uninstall(context.Background(), o); err != nil || len(logs) != 2 {
		t.Fatalf("uninstall of a stopped service: %v, logs %q", err, logs)
	}
	if err := Uninstall(context.Background(), o); err != nil { // missing file
		t.Fatalf("second uninstall: %v", err)
	}
	for n := 1; n <= 3; n++ {
		rec := &recorder{fail: map[int]bool{n: true}}
		if err := Install(context.Background(), opts(t, "linux", rec)); err == nil || !strings.HasPrefix(err.Error(), "service: ") {
			t.Errorf("linux install, call %d failing: %v", n, err)
		}
	}
	rec = &recorder{fail: map[int]bool{2: true}}
	if err := Uninstall(context.Background(), opts(t, "linux", rec)); err == nil {
		t.Error("a failed daemon-reload at uninstall passed")
	}
	for name, o := range map[string]Options{
		"relative": {Binary: "lochnessd", GOOS: "linux"},
		"space":    {Binary: "/opt/my dir/lochnessd", GOOS: "linux"},
		"arg":      {Binary: "/usr/local/bin/lochnessd", Args: []string{"--state", "a$b"}, GOOS: "darwin"},
		"windows":  {Binary: "/usr/local/bin/lochnessd", GOOS: "windows"},
	} {
		if err := Install(context.Background(), o); err == nil || !strings.HasPrefix(err.Error(), "service: ") {
			t.Errorf("%s: Install = %v", name, err)
		}
		if err := Uninstall(context.Background(), o); err == nil {
			t.Errorf("%s: Uninstall passed", name)
		}
	}
	// A root that cannot be written (no such directory), or a directory
	// where the file goes.
	bad := Options{Binary: "/usr/local/bin/lochnessd", GOOS: "linux", Root: filepath.Join(t.TempDir(), "none"), Run: (&recorder{}).run, Stat: rootOwned}
	if err := Install(context.Background(), bad); err == nil {
		t.Error("install under a missing root passed")
	}
	o = opts(t, "linux", &recorder{})
	path, _, _ := File(o)
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(context.Background(), o); err == nil {
		t.Error("uninstall over a directory passed")
	}
}

func TestDefaults(t *testing.T) {
	if (Options{}).goos() == "" {
		t.Fatal("no default GOOS")
	}
	if err := runCommand(context.Background(), []string{"true"}); err != nil {
		t.Fatal(err)
	}
	if err := runCommand(context.Background(), []string{"sh", "-c", "echo oops >&2; exit 2"}); err == nil || !strings.Contains(err.Error(), "oops") {
		t.Fatalf("runCommand = %v", err)
	}
	(Options{}).logf("discarded %d", 1)
	if err := (Options{}).run(context.Background(), "true"); err != nil {
		t.Fatal(err)
	}
}

// rootOwned is a Stat where every path is root's: 0755 dirs, the binary a
// 0755 regular file.
func rootOwned(p string) (uint32, fs.FileMode, error) {
	if p == "/usr/local/bin/lochnessd" {
		return 0, 0o755, nil
	}
	return 0, fs.ModeDir | 0o755, nil
}

// Security review 2026-11-24: install refuses a binary that a user other
// than root could replace (the binary or any directory above it not
// root's, or group/other writable, or a symlink), naming the path, and
// writes nothing; a stat failure is refused too.
func TestInstallRefusesReplaceableBinary(t *testing.T) {
	for name, c := range map[string]struct {
		bad  string
		uid  uint32
		mode fs.FileMode
		want string
	}{
		"user-owned binary": {"/usr/local/bin/lochnessd", 501, 0o755, "/usr/local/bin/lochnessd (owner uid 501"},
		"writable binary":   {"/usr/local/bin/lochnessd", 0, 0o775, "mode -rwxrwxr-x"},
		"symlink":           {"/usr/local/bin/lochnessd", 0, fs.ModeSymlink | 0o777, "is not a regular file"},
		// p3p2 follow-up 1: a root-owned 0755 symlink above the binary (as
		// macOS makes them) may point at a user's directory.
		"symlink dir":      {"/usr/local/bin", 0, fs.ModeSymlink | 0o755, "/usr/local/bin, above /usr/local/bin/lochnessd, is not a directory"},
		"file dir":         {"/usr/local", 0, 0o755, "/usr/local, above /usr/local/bin/lochnessd, is not a directory"},
		"user dir":         {"/usr/local/bin", 501, fs.ModeDir | 0o755, "/usr/local/bin (owner uid 501"},
		"world-writable /": {"/", 0, fs.ModeDir | 0o777, "/ (owner uid 0, mode -rwxrwxrwx)"},
	} {
		rec := &recorder{}
		o := opts(t, "linux", rec)
		o.Stat = func(p string) (uint32, fs.FileMode, error) {
			if p == c.bad {
				return c.uid, c.mode, nil
			}
			return rootOwned(p)
		}
		path, _, _ := File(o)
		err := Install(context.Background(), o)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "/usr/local/sbin") {
			t.Errorf("%s: Install = %v, want %q", name, err, c.want)
		}
		if _, serr := os.Stat(path); !os.IsNotExist(serr) || len(rec.calls) != 0 {
			t.Errorf("%s: a refused install wrote %s or ran %q", name, path, rec.calls)
		}
	}
	o := opts(t, "linux", &recorder{})
	o.Stat = func(string) (uint32, fs.FileMode, error) { return 0, 0, errors.New("permission denied") }
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "checking who can replace") {
		t.Errorf("stat failure: %v", err)
	}
}

// The real lstat: a root-owned system binary passes, a file in a temp
// dir (the test user's) does not, a missing path is an error.
func TestLstat(t *testing.T) {
	if uid, mode, err := lstat("/"); err != nil || !mode.IsDir() || uid != 0 {
		t.Fatalf("lstat(/) = %d %v %v", uid, mode, err)
	}
	if _, _, err := lstat(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Fatal("lstat of a missing path")
	}
	f := filepath.Join(t.TempDir(), "lochnessd")
	if err := os.WriteFile(f, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 {
		if err := (Options{Binary: f}).checkOwned(); err == nil {
			t.Fatal("a user's file passed the check")
		}
	}
}

// p3p2 follow-up 1: the check walks the cleaned path, the one the service
// file runs: a "..", which the kernel would resolve through a symlink, is
// cleaned away first in both.
func TestCheckOwnedCleansPath(t *testing.T) {
	var seen []string
	rec := &recorder{}
	o := opts(t, "linux", rec)
	o.Binary = "/usr/local/x/../bin//lochnessd"
	o.Stat = func(p string) (uint32, fs.FileMode, error) { seen = append(seen, p); return rootOwned(p) }
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if want := []string{"/usr/local/bin/lochnessd", "/usr/local/bin", "/usr/local", "/usr", "/"}; !slices.Equal(seen, want) {
		t.Errorf("checked %q, want %q", seen, want)
	}
	_, data, _ := File(o)
	if !bytes.Contains(data, []byte("ExecStart=/usr/local/bin/lochnessd --socket-group lochness\n")) {
		t.Errorf("unit does not run the cleaned path:\n%s", data)
	}
}

// p3p2 follow-up 1, with the real lstat: a directory reached through a
// symlink is refused as not a directory, naming the symlink.
func TestCheckOwnedRealSymlinkAncestor(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "lochnessd"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	// Report every path as root's, so only the kind check can refuse.
	o := Options{Binary: filepath.Join(link, "lochnessd"), Stat: func(p string) (uint32, fs.FileMode, error) {
		_, mode, err := lstat(p)
		return 0, mode, err
	}}
	if err := o.checkOwned(); err == nil || !strings.Contains(err.Error(), link+", above") {
		t.Fatalf("checkOwned through a symlink = %v", err)
	}
}

// p3p2 follow-up 2: a --socket-group in Args replaces the default (in
// either spelling), and an empty group is written --socket-group=, which
// needs no quoting.
func TestSocketGroupArg(t *testing.T) {
	for name, c := range map[string]struct{ args, want []string }{
		"default":  {nil, []string{"--socket-group", "lochness"}},
		"other":    {[]string{"--state", "/s"}, []string{"--socket-group", "lochness", "--state", "/s"}},
		"wheel":    {[]string{"--socket-group", "wheel"}, []string{"--socket-group", "wheel"}},
		"equals":   {[]string{"--socket-group=wheel"}, []string{"--socket-group=wheel"}},
		"one dash": {[]string{"-socket-group", "staff"}, []string{"-socket-group", "staff"}},
		"empty":    {[]string{"--tun", "utun9", "--socket-group="}, []string{"--tun", "utun9", "--socket-group="}},
		"not it":   {[]string{"--socket-groupx=a"}, []string{"--socket-group", "lochness", "--socket-groupx=a"}},
		// agy review: a flag's value is not a flag.
		"value": {[]string{"--state", "--socket-group"}, []string{"--socket-group", "lochness", "--state", "--socket-group"}},
	} {
		o := Options{Binary: "/usr/local/sbin/lochnessd", Args: c.args}
		argv, err := o.argv()
		if want := append([]string{o.Binary}, c.want...); err != nil || !slices.Equal(argv, want) {
			t.Errorf("%s: argv = %q, %v; want %q", name, argv, err, want)
		}
	}
	// agy review: what lochnessd's flag package would refuse at every
	// start is refused here.
	for _, args := range [][]string{{"---socket-group=wheel"}, {"wheel"}, {"--state"}, {"-"}, {"--"}, {"-=x"}} {
		if _, err := (Options{Binary: "/usr/local/sbin/lochnessd", Args: args}).argv(); err == nil || !strings.HasPrefix(err.Error(), "service: ") {
			t.Errorf("%q: argv error %v", args, err)
		}
	}
	for goos, want := range map[string]string{"linux": "ExecStart=/usr/local/sbin/lochnessd --socket-group=\n", "darwin": "<string>--socket-group=</string>"} {
		_, data, err := File(Options{Binary: "/usr/local/sbin/lochnessd", Args: []string{"--socket-group="}, GOOS: goos})
		if err != nil || !bytes.Contains(data, []byte(want)) || bytes.Contains(data, []byte("lochness</string>")) {
			t.Errorf("%s: %v\n%s", goos, err, data)
		}
	}
}

// An upgrade on macOS: the bootout of the earlier copy returns before
// launchd has unloaded it, so the bootstrap right after fails ("5:
// Input/output error") until it has; Install retries it, pausing
// between tries, up to bootstrapTries, and stops when ctx ends. With no
// earlier copy loaded there is one try.
func TestInstallBootstrapRetry(t *testing.T) {
	rec := &recorder{fail: map[int]bool{2: true, 3: true}} // bootout ok, two bootstraps fail
	o := opts(t, "darwin", rec)
	var pauses []time.Duration
	o.Pause = func(_ context.Context, d time.Duration) error { pauses = append(pauses, d); return nil }
	var logs []string
	o.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 4 || len(pauses) != 2 || pauses[0] != bootstrapPause || len(logs) != 2 || !strings.Contains(logs[0], "try 1 of 20") {
		t.Fatalf("calls %q pauses %v logs %q", rec.calls, pauses, logs)
	}

	all := map[int]bool{}
	for i := 2; i <= 1+bootstrapTries; i++ {
		all[i] = true
	}
	rec = &recorder{fail: all}
	o = opts(t, "darwin", rec)
	o.Pause = func(context.Context, time.Duration) error { return nil }
	if err := Install(context.Background(), o); err == nil || len(rec.calls) != 1+bootstrapTries {
		t.Fatalf("every try fails: %v after %d calls", err, len(rec.calls))
	}

	rec = &recorder{fail: map[int]bool{2: true}}
	o = opts(t, "darwin", rec)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Install(ctx, o); err == nil || !strings.Contains(err.Error(), "context canceled") || len(rec.calls) != 2 {
		t.Fatalf("cancelled: %v after %q", err, rec.calls)
	}

	rec = &recorder{fail: map[int]bool{1: true, 2: true}} // nothing to unload: one try
	o = opts(t, "darwin", rec)
	if err := Install(context.Background(), o); err == nil || len(rec.calls) != 2 {
		t.Fatalf("no earlier copy: %v after %q", err, rec.calls)
	}

	// The default pause waits on a timer.
	start := time.Now()
	if err := (Options{}).pause(context.Background(), 20*time.Millisecond); err != nil || time.Since(start) < 20*time.Millisecond {
		t.Fatalf("pause: %v after %v", err, time.Since(start))
	}
}
