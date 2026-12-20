package service

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/ryanthedev/lochness/internal/platform/atomicfs"
)

// Label is the launchd job label (and plist name) on macOS.
const Label = "com.github.ryanthedev.lochnessd"

// unitName is the systemd unit on Linux.
const unitName = "lochnessd.service"

// Options configure Install and Uninstall.
type Options struct {
	// Binary is lochnessd's absolute path, as ExecStart/ProgramArguments
	// run it.
	Binary string
	// Args are lochnessd's flags after the binary. --socket-group
	// lochness comes first unless Args set --socket-group themselves
	// ("--socket-group", "G" or "--socket-group=G"; an empty group, the
	// root-only 0600 socket, is written "--socket-group=").
	Args []string
	// GOOS picks the service manager: "linux" (systemd) or "darwin"
	// (launchd); "" = runtime.GOOS.
	GOOS string
	// Root prefixes every file path ("" = /); tests use a temp dir.
	Root string
	// Run runs one command (nil = os/exec, output in the error).
	Run  func(ctx context.Context, argv []string) error
	Logf func(format string, args ...any) // nil discards
	// Stat is lstat for the ownership check: the owner's uid and the
	// mode (nil = os.Lstat).
	Stat func(path string) (uid uint32, mode fs.FileMode, err error)
	// Pause waits d or until ctx ends, between launchd bootstrap tries
	// (nil = a timer).
	Pause func(ctx context.Context, d time.Duration) error
}

// bootstrapTries and bootstrapPause bound the retries of a bootstrap
// right after a bootout: launchd unloads the earlier copy
// asynchronously, and until it has, bootstrap fails with "5:
// Input/output error" (seen on macOS 26 upgrading lochnessd).
const (
	bootstrapTries = 20
	bootstrapPause = 500 * time.Millisecond
)

func (o Options) pause(ctx context.Context, d time.Duration) error {
	if o.Pause != nil {
		return o.Pause(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// lstat is os.Lstat as Options.Stat.
func lstat(path string) (uint32, fs.FileMode, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, 0, err
	}
	uid := ^uint32(0) // no owner information: not root, so refused
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		uid = st.Uid
	}
	return uid, fi.Mode(), nil
}

// checkOwned refuses a binary that a user other than root could replace:
// the binary (a regular file, not a symlink) and every directory above it
// up to / (each a real directory, not a symlink: a root-owned symlink can
// point at a user's directory) must be owned by root and not writable by
// group or others, or that user would get root at the next service start.
// The path is cleaned first, as argv writes it.
func (o Options) checkOwned() error {
	stat := o.Stat
	if stat == nil {
		stat = lstat
	}
	bin := filepath.Clean(o.Binary)
	for p := bin; ; p = filepath.Dir(p) {
		uid, mode, err := stat(p)
		if err != nil {
			return fmt.Errorf("service: checking who can replace %s: %w", bin, err)
		}
		switch {
		case p == bin && !mode.IsRegular():
			return fmt.Errorf("service: %s is not a regular file (mode %v); install the binary itself, e.g. sudo install -m 0755 lochnessd /usr/local/sbin/", p, mode)
		case p != bin && !mode.IsDir():
			return fmt.Errorf("service: %s, above %s, is not a directory (mode %v), so it may lead somewhere a user other than root can write; install the binary under real directories, e.g. sudo install -m 0755 lochnessd /usr/local/sbin/", p, bin, mode)
		case uid != 0 || mode.Perm()&0o022 != 0:
			return fmt.Errorf("service: %s (owner uid %d, mode %v) lets a user other than root replace %s, which the service runs as root; install it where only root can write, e.g. sudo install -m 0755 lochnessd /usr/local/sbin/", p, uid, mode.Perm(), bin)
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

// safeArg is what an argument may hold: no space, quote, backslash, %,
// $ or control character, so systemd's ExecStart needs no quoting and
// the plist no escaping beyond XML's.
var safeArg = regexp.MustCompile(`^[A-Za-z0-9/._:=@+,-]+$`)

func (o Options) goos() string {
	if o.GOOS == "" {
		return runtime.GOOS
	}
	return o.GOOS
}

func (o Options) argv() ([]string, error) {
	if !filepath.IsAbs(o.Binary) {
		return nil, fmt.Errorf("service: the lochnessd path %q is not absolute", o.Binary)
	}
	set, err := socketGroupSet(o.Args)
	if err != nil {
		return nil, err
	}
	argv := []string{filepath.Clean(o.Binary)}
	if !set {
		argv = append(argv, "--socket-group", "lochness")
	}
	argv = append(argv, o.Args...)
	for _, a := range argv {
		if !safeArg.MatchString(a) {
			return nil, fmt.Errorf("service: %q has characters a service file would need to quote; use a plain path or value", a)
		}
	}
	return argv, nil
}

// socketGroupSet reports whether args set --socket-group, reading them as
// lochnessd's flag package does (its service flags are all strings):
// "-name" or "--name" and then its value, or "-name=value" /
// "--name=value". A token that is no flag there (three dashes, a stray
// value, a flag missing its value) is an error, as it would stop the
// daemon at every start.
func socketGroupSet(args []string) (bool, error) {
	set := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		n, ok := strings.CutPrefix(a, "-")
		n = strings.TrimPrefix(n, "-")
		if !ok || n == "" || n[0] == '-' || n[0] == '=' {
			return false, fmt.Errorf("service: %q is not a -flag or --flag argument", a)
		}
		name, _, inline := strings.Cut(n, "=")
		if !inline {
			if i++; i == len(args) {
				return false, fmt.Errorf("service: flag %q has no value", a)
			}
		}
		set = set || name == "socket-group"
	}
	return set, nil
}

// File returns where the service file goes (under Root) and its
// contents, or an error for an OS without a service manager here.
func File(o Options) (path string, data []byte, err error) {
	argv, err := o.argv()
	if err != nil {
		return "", nil, err
	}
	switch o.goos() {
	case "linux":
		return filepath.Join(o.Root, "/etc/systemd/system", unitName), systemdUnit(argv), nil
	case "darwin":
		return filepath.Join(o.Root, "/Library/LaunchDaemons", Label+".plist"), launchdPlist(argv), nil
	}
	return "", nil, fmt.Errorf("service: no service manager for %s (systemd on Linux and launchd on macOS only)", o.goos())
}

func systemdUnit(argv []string) []byte {
	return []byte(`# Installed by lochnessd install-service; removed by uninstall-service.
[Unit]
Description=lochness node daemon
Documentation=https://github.com/ryanthedev/lochness
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=` + strings.Join(argv, " ") + `
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
`)
}

func launchdPlist(argv []string) []byte {
	var args bytes.Buffer
	for _, a := range argv {
		args.WriteString("\t\t<string>") // drop: a bytes.Buffer write never fails
		xml.EscapeText(&args, []byte(a)) // drop: writes to a bytes.Buffer, which never fails
		args.WriteString("</string>\n")  // drop: a bytes.Buffer write never fails
	}
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Installed by lochnessd install-service; removed by uninstall-service. -->
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + Label + `</string>
	<key>ProgramArguments</key>
	<array>
` + args.String() + `	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>/var/log/lochnessd.log</string>
	<key>StandardErrorPath</key>
	<string>/var/log/lochnessd.log</string>
</dict>
</plist>
`)
}

func runCommand(ctx context.Context, argv []string) error {
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(argv, " "), err, bytes.TrimSpace(out))
	}
	return nil
}

func (o Options) run(ctx context.Context, argv ...string) error {
	run := o.Run
	if run == nil {
		run = runCommand
	}
	if err := run(ctx, argv); err != nil {
		return fmt.Errorf("service: %w", err)
	}
	return nil
}

func (o Options) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// Install checks that only root can replace the binary (checkOwned),
// writes the service file (0644, replacing one from an earlier
// install) and starts the service now and at every boot, replacing a
// daemon still running from an earlier install (an upgrade): systemctl
// daemon-reload, enable, then restart; or launchctl bootout of a loaded
// earlier copy (a failure there only means none was loaded, and is
// logged), then bootstrap.
func Install(ctx context.Context, o Options) error {
	path, data, err := File(o)
	if err != nil {
		return err
	}
	if err := o.checkOwned(); err != nil {
		return err
	}
	if err := atomicfs.Replace(path, data, 0o644); err != nil { // 0644 whatever the umask or an earlier file's mode
		return fmt.Errorf("service: %w", err)
	}
	if o.goos() == "linux" {
		if err := o.run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
		if err := o.run(ctx, "systemctl", "enable", unitName); err != nil {
			return err
		}
		return o.run(ctx, "systemctl", "restart", unitName) // starts it, or replaces a daemon running from an earlier install
	}
	if err := o.run(ctx, "launchctl", "bootout", "system/"+Label); err != nil {
		o.logf("no earlier %s to unload (%v)", Label, err)
		return o.run(ctx, "launchctl", "bootstrap", "system", path)
	}
	// An earlier copy was unloaded: launchd may still be tearing it down.
	for try := 1; ; try++ {
		err := o.run(ctx, "launchctl", "bootstrap", "system", path)
		if err == nil || try == bootstrapTries {
			return err
		}
		o.logf("loading %s (try %d of %d, the earlier copy may still be unloading): %v", Label, try, bootstrapTries, err)
		if perr := o.pause(ctx, bootstrapPause); perr != nil {
			return fmt.Errorf("%w (then %v)", err, perr)
		}
	}
}

// Uninstall stops the service (lochnessd removes its routes and
// addresses on that stop), disables it and removes the service file. A
// stop that fails (the service was not running) is logged and the rest
// still runs; a missing file is no error.
func Uninstall(ctx context.Context, o Options) error {
	path, _, err := File(o)
	if err != nil {
		return err
	}
	stop := []string{"systemctl", "disable", "--now", unitName}
	if o.goos() == "darwin" {
		stop = []string{"launchctl", "bootout", "system/" + Label}
	}
	if err := o.run(ctx, stop...); err != nil {
		o.logf("stopping the service: %v (continuing)", err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("service: %w", err)
	}
	if o.goos() == "linux" {
		return o.run(ctx, "systemctl", "daemon-reload")
	}
	return nil
}
