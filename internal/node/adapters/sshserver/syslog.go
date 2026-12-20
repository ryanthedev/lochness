package sshserver

import (
	"context"
	"fmt"
	"log/syslog"
	"os/exec"
	"sync"
	"time"
)

// SystemLog takes audit lines for the OS's own log.
type SystemLog interface {
	Write(line string) error
}

// NewSystemLog is the system log of goos: the unified log through
// /usr/bin/logger on macOS (process "logger", tag lochnessd, priority
// auth.notice: logger's info becomes an Info entry, which the unified
// log keeps only in memory and log show hides), else syslog (facility
// auth, tag lochnessd).
func NewSystemLog(goos string) SystemLog {
	if goos == "darwin" {
		return loggerLog{run: runLogger}
	}
	return &syslogLog{dial: func() (syslogWriter, error) { return syslog.New(syslog.LOG_AUTH|syslog.LOG_INFO, "lochnessd") }}
}

// syslogWriter is the part of *syslog.Writer used.
type syslogWriter interface {
	Info(m string) error
	Close() error
}

// syslogLog writes to syslog, connecting on first use and again after a
// failed write.
type syslogLog struct {
	dial func() (syslogWriter, error)
	mu   sync.Mutex
	w    syslogWriter
}

func (s *syslogLog) Write(line string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w == nil {
		w, err := s.dial()
		if err != nil {
			return fmt.Errorf("connecting to syslog: %w", err)
		}
		s.w = w
	}
	if err := s.w.Info(line); err != nil {
		s.w.Close() // drop: the write's error is the one returned; the next line reconnects
		s.w = nil
		return fmt.Errorf("writing to syslog: %w", err)
	}
	return nil
}

// loggerLog writes each line through logger(1).
type loggerLog struct {
	run func(ctx context.Context, args ...string) error
}

func (l loggerLog) Write(line string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := l.run(ctx, "-t", "lochnessd", "-p", "auth.notice", "--", line); err != nil {
		return fmt.Errorf("logger: %w", err)
	}
	return nil
}

func runLogger(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "/usr/bin/logger", args...)
	cmd.Env = []string{}
	return cmd.Run()
}
