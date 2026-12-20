// The client environment rules here (only TERM, LANG and LC_* from the
// client; no value holding '/' or starting with '-') follow Tailscale's
// tailssh (ssh/tailssh/incubator.go acceptEnvPair), re-written from
// reading:
//
// Copyright (c) 2020 Tailscale Inc & contributors.
// Use of this source code is governed by a BSD-3-Clause license that
// can be found in the NOTICE file at the root of this repository.

package sshserver

import (
	"net/netip"
	"strconv"
	"strings"
)

// envValueMax bounds a client variable's value and TERM.
const envValueMax = 256

// pathFor is the fixed PATH of a session on goos as uid: on macOS a
// person's also has Homebrew's, which a user owns, so root's has not.
func pathFor(goos string, uid uint32) string {
	if goos == "darwin" && uid == 0 {
		return "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin"
	}
	if goos == "darwin" {
		return "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin"
	}
	return "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
}

// sessionEnv is a session's whole environment, built from nothing (never
// the daemon's): the account's HOME, USER, LOGNAME and SHELL, a fixed
// PATH, SSH_CLIENT and SSH_CONNECTION, TERM (a PTY's, when checked) and
// the client's accepted LANG and LC_* variables. The runner adds SSH_TTY.
func sessionEnv(a Account, goos string, src, local netip.AddrPort, term string, client []string) []string {
	env := []string{
		"HOME=" + a.Home, "USER=" + a.Name, "LOGNAME=" + a.Name, "SHELL=" + a.Shell, "PATH=" + pathFor(goos, a.UID),
		"SSH_CLIENT=" + src.Addr().String() + " " + strconv.Itoa(int(src.Port())) + " " + strconv.Itoa(int(local.Port())),
		"SSH_CONNECTION=" + src.Addr().String() + " " + strconv.Itoa(int(src.Port())) + " " + local.Addr().String() + " " + strconv.Itoa(int(local.Port())),
	}
	if term != "" {
		env = append(env, "TERM="+term)
	}
	return append(env, client...)
}

// clientEnvOK reports whether a client's env request may set name to
// value: LANG or LC_<UPPER/_> only, the value 1 to envValueMax bytes of
// letters, digits and ".-_@", not starting with '-' (a locale name that
// glibc would read as a path or an option; '/' is never allowed).
func clientEnvOK(name, value string) bool {
	if name != "LANG" {
		rest, ok := strings.CutPrefix(name, "LC_")
		if !ok || rest == "" || len(rest) > 32 || strings.Trim(rest, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") != "" {
			return false
		}
	}
	return safeWord(value) && value[0] != '-'
}

// termOK reports whether a pty-req's terminal name is safe to pass on:
// 1 to 64 letters, digits and ".-_+".
func termOK(t string) bool { return len(t) <= 64 && safeWord(strings.ReplaceAll(t, "+", "_")) }

// safeWord reports whether s is 1 to envValueMax bytes of ASCII letters,
// digits and ".-_@".
func safeWord(s string) bool {
	if s == "" || len(s) > envValueMax {
		return false
	}
	for _, c := range []byte(s) {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c == '@'
		if !ok {
			return false
		}
	}
	return true
}
