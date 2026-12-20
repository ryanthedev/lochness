package sshserver

import (
	"fmt"
	"sync"
	"time"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
)

// audit writes the server's audit lines ("ssh: ..." with the peer's ID,
// name, short node key and source, the user, uid, pty, command, refused
// requests, exit, bytes and end reason) to the lochnessd log and the
// system log. Refusals, which any granted or ungranted peer can cause at
// will, are rate limited: at most per a minute, the rest counted and
// reported in one line when the next minute's first refusal comes.
type audit struct {
	logf    lf.Func
	sys     SystemLog // nil: none
	now     func() time.Time
	per     int
	sysFail lf.Changed

	mu      sync.Mutex
	window  time.Time // the current minute's start
	n       int       // refusals logged in it
	dropped int       // refusals not logged in it
}

func newAudit(logf lf.Func, sys SystemLog, now func() time.Time, per int) *audit {
	return &audit{logf: logf, sys: sys, now: now, per: per}
}

// log writes an audit line.
func (a *audit) log(format string, args ...any) { a.emit(fmt.Sprintf(format, args...)) }

// refuse writes a refusal's audit line, within the rate.
func (a *audit) refuse(format string, args ...any) {
	now := a.now()
	a.mu.Lock()
	var summary string
	if now.Sub(a.window) >= time.Minute {
		if a.dropped > 0 {
			summary = fmt.Sprintf("refusals: %d more in the last minute not logged (rate limit %d a minute)", a.dropped, a.per)
		}
		a.window, a.n, a.dropped = now, 0, 0
	}
	ok := a.n < a.per
	if ok {
		a.n++
	} else {
		a.dropped++
	}
	a.mu.Unlock()
	if summary != "" {
		a.emit(summary)
	}
	if ok {
		a.log(format, args...)
	}
}

// emit writes line to both logs; a system log that fails is reported in
// the lochnessd log when its error changes.
func (a *audit) emit(line string) {
	a.logf("ssh: %s", line)
	if a.sys == nil {
		return
	}
	if err := a.sys.Write("ssh: " + line); err != nil {
		if log, _ := a.sysFail.Fail(err); log {
			a.logf("ssh: writing the audit line to the system log: %v", err)
		}
		return
	}
	if a.sysFail.Recover() {
		a.logf("ssh: the system log takes audit lines again")
	}
}
