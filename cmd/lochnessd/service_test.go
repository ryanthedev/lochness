//go:build !ios

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/node/adapters/service"
)

// fakeService replaces the service seams and records the options.
func fakeService(t *testing.T, err error) *[]service.Options {
	var got []service.Options
	si, su, se := installService, uninstallService, executable
	t.Cleanup(func() { installService, uninstallService, executable = si, su, se })
	record := func(_ context.Context, o service.Options) error { got = append(got, o); return err }
	installService, uninstallService = record, record
	return &got
}

// DW-2.2 at the wiring: install-service runs this binary with the flags
// given (symlinks resolved); uninstall-service likewise.
func TestInstallServiceWiring(t *testing.T) {
	got := fakeService(t, nil)
	self, err := os.Executable()
	if err == nil {
		self, err = filepath.EvalSymlinks(self)
	}
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCapture("install-service", "--state", "/srv/ln", "--tun", "lochness9")
	if code != 0 || !strings.Contains(out, "install-service: done") || errOut != "" {
		t.Fatalf("exit %d, %q, %q", code, out, errOut)
	}
	if code, _, _ := runCapture("uninstall-service"); code != 0 {
		t.Fatal(code)
	}
	if len(*got) != 2 || !slices.Equal((*got)[0].Args, []string{"--state", "/srv/ln", "--tun", "lochness9"}) || len((*got)[1].Args) != 0 {
		t.Fatalf("options %+v", *got)
	}
	if (*got)[0].Binary != self {
		t.Fatalf("binary %q, this test binary %q", (*got)[0].Binary, self)
	}
}

// Only --socket-group may be empty: an empty --state, --tun or --socket
// would not run, so the service package refuses it before writing.
func TestInstallServiceRefusesOtherEmptyFlags(t *testing.T) {
	executable = os.Executable
	si := installService
	t.Cleanup(func() { installService = si })
	installService = func(_ context.Context, o service.Options) error {
		o.GOOS = "linux"
		_, _, err := service.File(o)
		return err
	}
	for _, f := range []string{"--state", "--tun", "--socket"} {
		if code, _, errOut := runCapture("install-service", f, ""); code != 1 || !strings.Contains(errOut, "has characters a service file would need to quote") {
			t.Errorf("%s \"\": exit %d, %q", f, code, errOut)
		}
	}
}

func TestInstallServiceFailures(t *testing.T) {
	fakeService(t, fmt.Errorf("service: atomicfs: %w", fs.ErrPermission))
	code, _, errOut := runCapture("install-service")
	if code != 1 || !strings.Contains(errOut, "run sudo lochnessd install-service") {
		t.Fatalf("permission: exit %d, %q", code, errOut)
	}
	fakeService(t, errors.New("service: systemctl: exit status 1"))
	if code, _, errOut := runCapture("uninstall-service"); code != 1 || !strings.Contains(errOut, "uninstall-service: service: systemctl") {
		t.Fatalf("failure: exit %d, %q", code, errOut)
	}
	executable = func() (string, error) { return "", errors.New("no /proc") }
	if code, _, errOut := runCapture("install-service"); code != 1 || !strings.Contains(errOut, "finding this binary: no /proc") {
		t.Fatalf("executable: exit %d, %q", code, errOut)
	}
	if code, _, errOut := runCapture("install-service", "--print-node-key"); code != 2 || !strings.Contains(errOut, "takes only") {
		t.Fatalf("bad flag: exit %d, %q", code, errOut)
	}
}

// p3p2 follow-up 2: a --socket-group given to install-service replaces
// the default, and an empty one (the root-only 0600 socket) reaches the
// service file as --socket-group=, which lochnessd parses back as "".
func TestInstallServiceSocketGroup(t *testing.T) {
	for name, c := range map[string]struct {
		args, want []string
		group      string
	}{
		"wheel": {[]string{"--socket-group", "wheel"}, []string{"--socket-group", "wheel"}, "wheel"},
		"empty": {[]string{"--socket-group", ""}, []string{"--socket-group="}, ""},
	} {
		got := fakeService(t, nil)
		if code, out, errOut := runCapture(append([]string{"install-service"}, c.args...)...); code != 0 {
			t.Fatalf("%s: exit %d, %q, %q", name, code, out, errOut)
		}
		o := (*got)[0]
		if !slices.Equal(o.Args, c.want) {
			t.Fatalf("%s: args %q, want %q", name, o.Args, c.want)
		}
		o.GOOS = "linux"
		_, unit, err := service.File(o)
		if err != nil || bytes.Count(unit, []byte("socket-group")) != 1 {
			t.Fatalf("%s: unit %v\n%s", name, err, unit)
		}
		fs := flag.NewFlagSet("x", flag.ContinueOnError)
		g := fs.String("socket-group", "lochness", "")
		if err := fs.Parse(o.Args); err != nil || *g != c.group {
			t.Fatalf("%s: lochnessd would parse %q as group %q (%v), want %q", name, o.Args, *g, err, c.group)
		}
	}
}

// agy review: a flag set to its zero value is still set and would reach
// the unit (--print-node-key false: "unknown argument false" at every
// start), so any set flag other than the four the service passes on is
// refused, naming it.
func TestInstallServiceRefusesSetFlags(t *testing.T) {
	got := fakeService(t, nil)
	for _, args := range [][]string{{"--print-node-key=false"}, {"--static-peers", ""}, {"--state", "/s"}, {"--tun", "utun9", "--static-peers="}} {
		code, _, errOut := runCapture(append([]string{"uninstall-service"}, args...)...)
		wantRefused := len(args) != 2 || args[0] != "--state"
		if refused := code == 2 && strings.Contains(errOut, "takes only") && strings.Contains(errOut, ", not --"); refused != wantRefused {
			t.Errorf("%q: exit %d, %q", args, code, errOut)
		}
	}
	if len(*got) != 1 || !slices.Equal((*got)[0].Args, []string{"--state", "/s"}) {
		t.Fatalf("services reached: %+v", *got)
	}
}
