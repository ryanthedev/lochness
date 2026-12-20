package sshserver

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// failingLog is a system log that fails until ok.
type failingLog struct {
	ok  bool
	err error
	got []string
}

func (f *failingLog) Write(line string) error {
	if !f.ok {
		return f.err
	}
	f.got = append(f.got, line)
	return nil
}

// DW-4.5 (unit): every audit line reaches both the lochnessd log and the
// system log; a failing system log is reported once per error, and its
// recovery once; sessions go on either way.
func TestP8_DW_4_5_AuditBothSinks(t *testing.T) {
	var log lines
	sys := &failingLog{err: errors.New("no /dev/log")}
	now := &fakeNow{t: time.Unix(0, 0)}
	a := newAudit(log.logf, sys, now.Now, 10)
	a.log("accept %s", "x")
	a.log("accept %s", "y")
	sys.ok = true
	a.log("end %s", "z")
	a.refuse("deny %s", "w")
	want := []string{
		"ssh: accept x", "ssh: writing the audit line to the system log: no /dev/log",
		"ssh: accept y",
		"ssh: end z", "ssh: the system log takes audit lines again",
		"ssh: deny w",
	}
	if got := log.all(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("lochnessd log:\n%s", strings.Join(got, "\n"))
	}
	if strings.Join(sys.got, "|") != "ssh: end z|ssh: deny w" {
		t.Errorf("system log %q", sys.got)
	}
	newAudit(log.logf, nil, now.Now, 1).log("no system log")
}

// Refusals are rate limited per minute: at the limit logged, above it
// counted and summed up when the next minute's first refusal comes.
func TestP8_AuditRefusalRate(t *testing.T) {
	var log lines
	now := &fakeNow{t: time.Unix(1000, 0)}
	a := newAudit(log.logf, nil, now.Now, 2)
	for i := range 5 {
		a.refuse("deny %d", i)
	}
	if got := log.all(); fmt.Sprint(got) != "[ssh: deny 0 ssh: deny 1]" {
		t.Fatalf("%q", got)
	}
	now.add(59 * time.Second)
	a.refuse("deny late")
	if len(log.all()) != 2 {
		t.Fatalf("%q", log.all())
	}
	now.add(time.Second)
	a.refuse("deny next")
	got := log.all()
	if len(got) != 4 || got[2] != "ssh: refusals: 4 more in the last minute not logged (rate limit 2 a minute)" || got[3] != "ssh: deny next" {
		t.Fatalf("%q", got)
	}
	now.add(time.Minute)
	a.refuse("deny quiet minute")
	if got := log.all(); len(got) != 5 {
		t.Fatalf("%q", got)
	}
}
