package sshserver

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

type fakeSyslog struct {
	lines  []string
	fail   bool
	closed int
}

func (f *fakeSyslog) Info(m string) error {
	if f.fail {
		return errors.New("socket gone")
	}
	f.lines = append(f.lines, m)
	return nil
}

func (f *fakeSyslog) Close() error {
	f.closed++
	return nil
}

// Syslog connects on first use and again after a failed write; a dial
// failure is the line's error.
func TestP8_SyslogReconnects(t *testing.T) {
	w := &fakeSyslog{}
	dials := 0
	var dialErr error
	s := &syslogLog{dial: func() (syslogWriter, error) {
		dials++
		return w, dialErr
	}}
	if err := s.Write("a"); err != nil || dials != 1 {
		t.Fatal(err, dials)
	}
	s.Write("b")
	w.fail = true
	if err := s.Write("c"); err == nil || w.closed != 1 {
		t.Fatal(err)
	}
	w.fail = false
	dialErr = errors.New("no /dev/log")
	if err := s.Write("d"); err == nil || !strings.Contains(err.Error(), "connecting to syslog") {
		t.Fatal(err)
	}
	dialErr = nil
	s.Write("e")
	if !slices.Equal(w.lines, []string{"a", "b", "e"}) || dials != 3 {
		t.Fatalf("%q %d", w.lines, dials)
	}
}

// On macOS the lines go through logger(1) with the auth facility and the
// lochnessd tag; a failing logger is the line's error.
func TestP8_LoggerLog(t *testing.T) {
	var got []string
	var fail error
	l := loggerLog{run: func(_ context.Context, args ...string) error {
		got = args
		return fail
	}}
	if err := l.Write("ssh: login x"); err != nil || !slices.Equal(got, []string{"-t", "lochnessd", "-p", "auth.notice", "--", "ssh: login x"}) {
		t.Fatalf("%v %q", err, got)
	}
	fail = errors.New("exit 1")
	if err := l.Write("x"); err == nil {
		t.Fatal("no error")
	}
	if _, ok := NewSystemLog("darwin").(loggerLog); !ok {
		t.Error("darwin")
	}
	s, ok := NewSystemLog("linux").(*syslogLog)
	if !ok {
		t.Fatal("linux")
	}
	if w, err := s.dial(); err == nil {
		w.Close()
	}
	if err := runLogger(context.Background(), "-Z-no-such-flag"); err == nil {
		t.Error("logger took a bad flag")
	}
}
