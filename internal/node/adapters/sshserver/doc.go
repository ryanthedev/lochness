// Package sshserver is lochnessd's mesh SSH server (plan 8): SSH on the
// in-tunnel listener of mesh port 22 (servicestack), authenticated by
// mesh identity alone (the "none" method; no keys, no passwords) and
// authorized by the node core (core.SSHAuthorizer), each session started
// as the local user in a privilege-dropped child.
//
// A Server is the core's SSH service (core.SSHService: Start opens
// Deps.Listen and serves it, Stop closes it with every connection and
// session, Recheck closes what the authorizer no longer allows) and its
// host key provider (core.HostKeyProvider). Serve runs it on any
// listener (the tests' injected ones).
//
// A connection is decided at accept, before any SSH byte is read or
// written: a source that is no granted peer (AllowPeer), over its accept
// rate or over the connection caps is closed at once. A login is the
// user name checked (wire.CheckSSHUser), resolved (Users: dscl and id on
// macOS, getent or /etc/passwd, /etc/shadow and id on Linux; system
// accounts, nologin shells, shells not in /etc/shells, locked and expired
// accounts refused), authorized (Authorize) and resolved again (the two
// must agree), and every refusal looks the same to the client. Only
// session channels are served: shell and exec (with or without a PTY),
// window changes, LANG and LC_* from the client, and the sftp subsystem
// when Authorize allows it; forwarding of any kind, agent, X11 and
// unknown requests are refused and audited.
//
// Sessions run through Deps.Runner. The real one (HelperRunner)
// re-executes lochnessd as its session helper (Helper, dispatched by
// cmd/lochnessd before anything else): the helper, as root, reads the
// session's spec from an inherited pipe, marks every other descriptor
// close-on-exec, and either execs macOS's login -f (shell and exec on
// macOS) or drops privileges itself (setgroups, setgid, setuid, then
// checks the ids and that setuid(0) fails), changes to the home directory
// and execs the shell, the command or the system sftp-server. Nothing in
// the user's home is read before the drop. Its environment is built from
// an allowlist, never the daemon's.
//
// Audit lines (accepts, logins, refusals, refused requests, session start
// and end with exit, bytes and reason) go to Deps.Logf and the system log
// (Deps.SysLog: syslog on Linux, the unified log through logger on
// macOS); refusals are rate limited.
//
// Parts of the session setup follow Tailscale's tailssh (re-written from
// reading, not copied): see NOTICE and the headers of env.go and
// helper.go.
//
// Not in the iOS graph (buildcheck iosBannedPkgs).
//
// Layer: node adapter. Imports: stdlib, golang.org/x/crypto/ssh,
// github.com/creack/pty, golang.org/x/sys/unix, the node core and the
// kernel. Never another adapter: cmd/lochnessd composes it with
// servicestack and the core.
package sshserver
