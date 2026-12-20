package cli

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/cliflag"
	"github.com/ryanthedev/lochness/internal/platform/tlsroots"
)

// Deps are what cmd/lochness injects; zero fields mean the real thing.
type Deps struct {
	Connect func(socket string) Client // nil = NewClient
	Stdin   io.Reader                  // nil = os.Stdin (up --authkey -)
	// Exec replaces the process with the program at path, given argv and
	// env (lochness ssh runs the system ssh); nil = syscall.Exec. It
	// returns only on failure.
	Exec func(path string, argv, env []string) error
	// LookPath finds a program on PATH; nil = exec.LookPath.
	LookPath func(name string) (string, error)
	// Getenv reads an environment variable (HOME, XDG_CONFIG_HOME); nil =
	// os.Getenv.
	Getenv func(key string) string
}

// Timeouts of one command. up waits for the daemon's first attempt, which
// it bounds itself (2 min).
const (
	upTimeout    = 3 * time.Minute
	shortTimeout = 30 * time.Second
)

// prog prefixes the usage mistakes.
const prog = "lochness"

const topUsage = `usage: lochness [--socket PATH] <command> [flags]

The command-line client for lochnessd.

Commands:
  up       connect this node to a lochness server
  down     disconnect this node (it stays down across restarts)
  status   show the node's state and peers
  ip       print this node's overlay addresses
  ping     disco-ping a peer: its path (direct or DERP) and round trip
  ssh      log in to a peer with ssh, by mesh identity, its host key pinned
  ssh-config
           print ssh_config Host blocks so plain ssh and scp use the pins

"lochness <command> --help" shows its flags. Root and the members of
lochnessd's socket group (lochnessd --socket-group, default lochness) may
use the commands; anyone else needs sudo. Exit codes: 0 done, 1 error,
2 usage error.

Flags:
`

type runner struct {
	stdout, stderr io.Writer
	client         Client
	stdin          io.Reader
	args           []string // the positional arguments (commands with command.args only)
	exec           func(path string, argv, env []string) error
	lookPath       func(name string) (string, error)
	getenv         func(key string) string
	environ        func() []string
}

// Run runs the lochness command line and returns the exit code.
func Run(args []string, stdout, stderr io.Writer, deps Deps) int {
	if deps.Connect == nil {
		deps.Connect = NewClient
	}
	if deps.Stdin == nil {
		deps.Stdin = os.Stdin
	}
	if deps.Exec == nil {
		deps.Exec = syscall.Exec
	}
	if deps.LookPath == nil {
		deps.LookPath = exec.LookPath
	}
	if deps.Getenv == nil {
		deps.Getenv = os.Getenv
	}
	top := flag.NewFlagSet("lochness", flag.ContinueOnError)
	socket := top.String("socket", localapi.DefaultSocket, "lochnessd's local API socket `PATH`")
	if code, ok := cliflag.Parse(top, args, prog, topUsage, stdout, stderr); !ok {
		return code
	}
	rest := top.Args()
	if len(rest) == 0 {
		return cliflag.Fail(stderr, top, prog, topUsage, "missing command")
	}
	cmd, ok := commands[rest[0]]
	if !ok {
		return cliflag.Fail(stderr, top, prog, topUsage, fmt.Sprintf("unknown command %q", rest[0]))
	}
	fs := flag.NewFlagSet("lochness "+rest[0], flag.ContinueOnError)
	run := cmd.flags(fs)
	cmdUsage := strings.TrimSpace("usage: lochness "+rest[0]+" [flags] "+cmd.args) + "\n\n" + cmd.help + "\n\nFlags:\n"
	if code, ok := cliflag.Parse(fs, rest[1:], prog, cmdUsage, stdout, stderr); !ok {
		return code
	}
	if fs.NArg() > 0 && cmd.args == "" {
		return cliflag.Fail(stderr, fs, prog, cmdUsage, fmt.Sprintf("unknown argument %q", fs.Arg(0)))
	}
	r := &runner{stdout: stdout, stderr: stderr, client: deps.Connect(*socket), stdin: deps.Stdin, args: fs.Args(),
		exec: deps.Exec, lookPath: deps.LookPath, getenv: deps.Getenv, environ: os.Environ}
	err := run(r)
	var ue cliflag.UsageError
	if errors.As(err, &ue) {
		return cliflag.Fail(stderr, fs, prog, cmdUsage, ue.Msg)
	}
	if err != nil {
		cliflag.Say(stderr, "lochness %s: %v\n", rest[0], err)
	}
	return cliflag.ExitCode(err)
}

type command struct {
	help string
	// args is the synopsis of the positional arguments the command takes
	// after its flags ("" none: any is a usage error).
	args string
	// flags defines the command's flags and returns its body.
	flags func(fs *flag.FlagSet) func(r *runner) error
}

var commands = map[string]command{
	"up": {help: "Connect this node to a lochness server: on first contact the server's key is trusted\nand pinned (or pinned with --server-key); a new node needs a pre-auth key\n(lochness-server preauthkey create): --authkey-file PATH, or --authkey - to read it from stdin.", flags: func(fs *flag.FlagSet) func(*runner) error {
		server := fs.String("server", "", "server `URL` (http[s]://host[:port]); default: the server this node is registered with")
		authKey := fs.String("authkey", "", "pre-auth `KEY`, or - to read one line from stdin; a key given here is visible in ps and shell history")
		authKeyFile := fs.String("authkey-file", "", "read the pre-auth key from `PATH` (it must not be group or world accessible: chmod 600)")
		serverKey := fs.String("server-key", "", "pin the server's `KEY` (mkey:..., from lochness-server key) instead of trusting it on first use")
		hostname := fs.String("hostname", "", "the node's `NAME` on the server (default: the name it is registered under, else this host's name)")
		forceReauth := fs.Bool("force-reauth", false, "register again with a new node key and the pre-auth key (after the key expired); the node keeps its IP unless --server moves it")
		tlsCA := fs.String("tls-ca", "", "trust the CA certificates (PEM) in `FILE` for an https server and its DERP relay; kept with the registration (default: the stored CA, else the system roots); \""+tlsCASystem+"\" drops a stored CA for the system roots (a file named system: ./system)")
		advertise := fs.String("advertise-routes", "", "offer to forward to the subnet `PREFIXES` (10.0.1.0/24,...; \"\" for none) once an admin approves them (lochness-server routes approve); Linux only; default: the routes given before")
		accept := fs.Bool("accept-routes", false, "route the subnets other nodes serve through them; default: the choice given before (off)")
		snat := fs.Bool("snat-subnet-routes", true, "masquerade traffic this node forwards to its subnets as its own address there (else the subnet's hosts need a route back to the tailnet); default: the choice given before (on)")
		advExit := fs.Bool("advertise-exit-node", false, "offer this node as an exit node for the tailnet's internet traffic once an admin approves it (lochness-server routes approve ID 0.0.0.0/0,::/0); Linux only; default: the choice given before (off)")
		exitNode := fs.String("exit-node", "", "send all internet traffic and DNS through the peer `NAME` (or its overlay address); \"\" for none; if it goes away, internet traffic stops rather than leave directly; needs MagicDNS on the server; default: the choice given before (none)")
		allowLAN := fs.Bool("exit-node-allow-lan", false, "while using an exit node, let this host's resolvers on the LAN answer names directly; default: the choice given before (off)")
		sshOn := fs.Bool("ssh", false, "serve SSH on this node's mesh port 22 to the peers the server's policy grants (root only: sudo); Linux and macOS as root on an OS TUN; default: the choice given before (off)")
		sshUsers := fs.String("ssh-users", "", "the local `USERS` (alice,bob; \"\" for none) mesh SSH may log in as, whatever the policy grants (root only); default: the users given before (none)")
		sshRoot := fs.Bool("ssh-allow-root", false, "let mesh SSH log in as root when the policy grants it (root only); default: the choice given before (off)")
		sshSFTP := fs.Bool("ssh-allow-sftp", false, "let mesh SSH run sftp when the policy grants it (root only); default: the choice given before (off)")
		return func(r *runner) error {
			key, err := r.authKey(*authKey, *authKeyFile)
			if err != nil {
				return err
			}
			req := localapi.UpRequest{ServerURL: *server, AuthKey: key, Hostname: *hostname, ForceReauth: *forceReauth, TLSCASystem: *tlsCA == tlsCASystem}
			// Route choices are sent only when given, so an up without
			// them keeps the stored ones.
			fs.Visit(func(f *flag.Flag) {
				switch f.Name {
				case "advertise-routes":
					req.AdvertiseRoutes, err = parseAdvertised(*advertise)
				case "accept-routes":
					req.AcceptRoutes = accept
				case "snat-subnet-routes":
					req.SNATSubnetRoutes = snat
				case "advertise-exit-node":
					req.AdvertiseExitNode = advExit
				case "exit-node":
					req.ExitNode = exitNode
				case "exit-node-allow-lan":
					req.ExitNodeAllowLAN = allowLAN
				case "ssh":
					req.SSH = sshOn
				case "ssh-users":
					users, uerr := parseSSHUsers(*sshUsers)
					req.SSHUsers, err = users, cmp.Or(err, uerr) // keeps an earlier flag's error (Visit goes in name order)
				case "ssh-allow-root":
					req.SSHAllowRoot = sshRoot
				case "ssh-allow-sftp":
					req.SSHAllowSFTP = sshSFTP
				}
			})
			if err != nil {
				return err
			}
			if req.AdvertiseExitNode != nil && *req.AdvertiseExitNode && req.ExitNode != nil && *req.ExitNode != "" {
				return cliflag.UsageError{Msg: "--advertise-exit-node and --exit-node together: an exit node uses no exit node itself"}
			}
			if !req.TLSCASystem {
				if req.TLSCA, err = readCA(*tlsCA); err != nil {
					return err
				}
			}
			return r.up(req, *serverKey)
		}
	}},
	"down": {help: "Disconnect this node from its server: peers are removed and the poll stops.", flags: func(*flag.FlagSet) func(*runner) error {
		return (*runner).down
	}},
	"status": {help: "Show the node's state, its server and its peers (name, addresses, node key, age of the\nlast disco pong, its round trip, path, first endpoint).", flags: func(fs *flag.FlagSet) func(*runner) error {
		asJSON := fs.Bool("json", false, "print the status as JSON")
		return func(r *runner) error { return r.status(*asJSON) }
	}},
	"ip": {help: "Print this node's overlay addresses, one per line.", flags: func(fs *flag.FlagSet) func(*runner) error {
		v4 := fs.Bool("4", false, "only the IPv4 address")
		v6 := fs.Bool("6", false, "only the IPv6 address")
		return func(r *runner) error { return r.ip(*v4, *v6) }
	}},
	"ping": {help: pingHelp, args: "NAME", flags: func(fs *flag.FlagSet) func(*runner) error {
		count := fs.Int("count", 5, "send at most `N` pings")
		timeout := fs.Duration("timeout", localapi.DefaultPingTimeout, "wait at most `DUR` for each pong (at most 1m)")
		untilDirect := fs.Bool("until-direct", true, "stop at the first pong over a direct path, and fail when none came direct")
		return func(r *runner) error { return r.ping(*count, *timeout, *untilDirect) }
	}},
	"ssh": {help: sshHelp, args: "[user@]NAME [ssh options and command...]", flags: sshCommand},
	"ssh-config": {help: sshConfigHelp, flags: func(*flag.FlagSet) func(*runner) error {
		return (*runner).sshConfig
	}},
}

// parseSSHUsers reads --ssh-users: comma-separated local user names,
// each passing wire.CheckSSHUser, none twice, at most wire.MaxSSHUsers;
// "" is none.
func parseSSHUsers(arg string) ([]string, error) {
	users := []string{}
	if strings.TrimSpace(arg) == "" {
		return users, nil
	}
	for u := range strings.SplitSeq(arg, ",") {
		u = strings.TrimSpace(u)
		if err := wire.CheckSSHUser(u); err != nil {
			return nil, cliflag.UsageError{Msg: fmt.Sprintf("--ssh-users: %v", err)}
		}
		if slices.Contains(users, u) {
			return nil, cliflag.UsageError{Msg: fmt.Sprintf("--ssh-users: %q is listed twice", u)}
		}
		users = append(users, u)
	}
	if len(users) > wire.MaxSSHUsers {
		return nil, cliflag.UsageError{Msg: fmt.Sprintf("--ssh-users: %d users, at most %d allowed", len(users), wire.MaxSSHUsers)}
	}
	return users, nil
}

// parseAdvertised reads --advertise-routes: comma-separated prefixes,
// each passing the route rule's fixed lists (the daemon checks the
// overlay and DNS address once a netmap names them); "" is none.
func parseAdvertised(arg string) ([]netip.Prefix, error) {
	routes := []netip.Prefix{}
	if strings.TrimSpace(arg) == "" {
		return routes, nil
	}
	for s := range strings.SplitSeq(arg, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, cliflag.UsageError{Msg: fmt.Sprintf("--advertise-routes: %v", err)}
		}
		if err := netaddr.ValidateAdvertisedRoute(p, nil, netip.Addr{}); err != nil {
			return nil, cliflag.UsageError{Msg: fmt.Sprintf("--advertise-routes: %v", err)}
		}
		routes = append(routes, p)
	}
	if len(routes) > wire.MaxAdvertiseRoutes {
		return nil, cliflag.UsageError{Msg: fmt.Sprintf("--advertise-routes: %d routes, at most %d allowed", len(routes), wire.MaxAdvertiseRoutes)}
	}
	return routes, nil
}

func (r *runner) up(req localapi.UpRequest, serverKey string) error {
	if serverKey != "" {
		if err := req.ServerKey.UnmarshalText([]byte(serverKey)); err != nil {
			return cliflag.UsageError{Msg: fmt.Sprintf("--server-key %q: want mkey: and 64 hex digits (%v)", serverKey, err)}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), upTimeout)
	defer cancel()
	resp, err := r.client.Up(ctx, req)
	if err != nil {
		return err
	}
	switch {
	case resp.Error == "":
		cliflag.Say(r.stdout, "lochness: up: %s\n", summary(resp.Status))
		return nil
	case resp.ErrorKind == localapi.ErrorKindUsage: // e.g. --advertise-routes on a userspace TUN: exit 2, like the flag checks
		return cliflag.UsageError{Msg: resp.Error}
	}
	cliflag.Say(r.stderr, "lochness up: %s\n", resp.Error)
	switch resp.ErrorKind {
	case localapi.ErrorKindServerChanged:
		cliflag.Say(r.stderr, "lochness: to move this node, also pass --server-key with the new server's key (lochness-server key prints it) and --authkey\n")
	case localapi.ErrorKindNeedsAuthKey:
		cliflag.Say(r.stderr, "lochness: pass a pre-auth key (lochness-server preauthkey create): --authkey-file PATH or --authkey -\n")
	default:
		printHints(r.stderr, resp.Status)
		if resp.Status.BackendState == localapi.StateStarting {
			cliflag.Say(r.stderr, "lochness: lochnessd keeps retrying in the background; see lochness status\n")
		}
	}
	return errors.New("not up")
}

// tlsCASystem is the --tls-ca value that drops a stored CA and trusts the
// system roots again.
const tlsCASystem = "system"

// readCA reads --tls-ca's file ("" = none: nil) and checks it holds only
// certificates, so a wrong file is refused here, naming it.
func readCA(file string) ([]byte, error) {
	if file == "" {
		return nil, nil
	}
	data, _, err := tlsroots.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("--tls-ca %s: %w", file, err)
	}
	return data, nil
}

// authKeyMode is the permission bits an auth-key file may not have: like
// ssh's private keys, it must be the owner's alone.
const authKeyMode = 0o077

// authKey returns the pre-auth key from --authkey (a literal, or - for one
// line of stdin) or --authkey-file. The key itself never appears in an
// error or a message.
func (r *runner) authKey(flagVal, file string) (string, error) {
	switch {
	case flagVal != "" && file != "":
		return "", cliflag.UsageError{Msg: "--authkey and --authkey-file exclude each other"}
	case file != "":
		fi, err := os.Stat(file)
		if err != nil {
			return "", fmt.Errorf("--authkey-file: %w", err)
		}
		if fi.Mode().Perm()&authKeyMode != 0 {
			return "", fmt.Errorf("--authkey-file %s: mode %v lets other users read or change the key; run chmod 600 %[1]s", file, fi.Mode().Perm())
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("--authkey-file: %w", err)
		}
		return nonEmpty(string(data), "--authkey-file "+file)
	case flagVal == "-":
		sc := bufio.NewScanner(r.stdin)
		sc.Scan()
		if err := sc.Err(); err != nil {
			return "", fmt.Errorf("--authkey -: reading stdin: %w", err)
		}
		return nonEmpty(sc.Text(), "--authkey -: stdin")
	case flagVal != "":
		cliflag.Say(r.stderr, "lochness: warning: a key passed as --authkey KEY is visible to other users in ps and stays in your shell history; use --authkey-file PATH or --authkey - instead\n")
	}
	return flagVal, nil
}

// nonEmpty trims s and refuses an empty key, naming where it came from.
func nonEmpty(s, from string) (string, error) {
	if s = strings.TrimSpace(s); s == "" {
		return "", fmt.Errorf("%s holds no pre-auth key", from)
	}
	return s, nil
}

func (r *runner) down() error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()
	st, err := r.client.Down(ctx)
	if err != nil {
		return err
	}
	cliflag.Say(r.stdout, "lochness: down: %s\n", st.BackendState)
	return nil
}

func (r *runner) fetchStatus() (localapi.Status, error) {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()
	return r.client.Status(ctx)
}

func (r *runner) status(asJSON bool) error {
	st, err := r.fetchStatus()
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(r.stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}
	var w bytes.Buffer
	fmt.Fprintf(&w, "state:\t%s\n", st.BackendState)
	if st.ServerURL != "" {
		fmt.Fprintf(&w, "server:\t%s\t%s\n", st.ServerURL, keyText(st.ServerKey))
	}
	if !st.Self.NodeKey.IsZero() {
		fmt.Fprintf(&w, "self:\t%s\t%s\t%s\n", st.Self.Name, prefixes(st.Self.Addresses), st.Self.NodeKey)
		// Routes whose forwarding failed are not served: listed apart, so
		// the serving line never contradicts the warning.
		served := slices.DeleteFunc(slices.Clone(st.Self.PrimaryRoutes), func(p netip.Prefix) bool { return slices.Contains(st.NotServing, p) })
		if len(served) > 0 {
			fmt.Fprintf(&w, "serving:\t%s\n", prefixes(served))
		}
		if len(st.NotServing) > 0 {
			fmt.Fprintf(&w, "not serving:\t%s (see the warning)\n", prefixes(st.NotServing))
		}
	}
	for _, p := range st.Peers {
		ep := "-"
		if len(p.Endpoints) > 0 {
			ep = p.Endpoints[0].String()
		}
		fmt.Fprintf(&w, "peer:\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, prefixes(p.Addresses), p.NodeKey, pongText(p.Path, now()), "rtt="+msText(p.Path.LatencyMS), pathText(p.Path), ep)
	}
	for _, p := range st.Peers {
		if len(p.Routes) > 0 {
			fmt.Fprintf(&w, "routes:\t%s\t%s\n", p.Name, prefixes(p.Routes))
		}
	}
	if f := st.Filter; f != nil { // nil: a daemon that does not report them
		fmt.Fprintf(&w, "filter:\t%s\n", filterText(*f))
	}
	if st.SSHEnabled {
		fmt.Fprintf(&w, "ssh:\ton, users %s\n", sshUsersText(st.SSHUsers))
	}
	for _, x := range st.SSHWarnings {
		fmt.Fprintf(&w, "warning:\t%s\n", x)
	}
	if st.Warning != "" {
		fmt.Fprintf(&w, "warning:\t%s\n", st.Warning)
	}
	for _, x := range st.Warnings {
		fmt.Fprintf(&w, "warning:\t%s\n", x)
	}
	if st.LastError != "" {
		fmt.Fprintf(&w, "last error:\t%s\n", st.LastError)
	}
	if err := cliflag.WriteTable(r.stdout, w.Bytes()); err != nil {
		return fmt.Errorf("printing the status: %w", err)
	}
	printHints(r.stdout, st)
	return nil
}

// sshUsersText is the local users mesh SSH allows, or "none".
func sshUsersText(users []string) string {
	if len(users) == 0 {
		return "none"
	}
	return strings.Join(users, ",")
}

// filterText is the packet filter's counters on one line, the drops by
// reason.
func filterText(f localapi.FilterStats) string {
	if !f.Enforcing {
		return "not enforcing (every inbound packet passes)"
	}
	return fmt.Sprintf("allowed %d, dropped %d (denied %d, malformed %d, fragment %d), flows %d of %d (%d evicted)",
		f.Allowed, f.Dropped, f.DroppedDenied, f.DroppedMalformed, f.DroppedFragment, f.Flows, f.MaxFlows, f.FlowEvictions)
}

// now is the clock pongText measures against (a test seam).
var now = time.Now

// pongText is the age of the peer's last pong as one word, "pong=2.4s"
// (to the tenth of a second), or "pong=-" before any.
func pongText(p localapi.PeerPath, now time.Time) string {
	if p.LastPong.IsZero() {
		return "pong=-"
	}
	return "pong=" + max(now.Sub(p.LastPong), 0).Round(100*time.Millisecond).String()
}

// msText is a round trip of ms milliseconds (localapi.Millis: tenths) as
// a duration ("12.3ms", "100µs"), or "-" when unknown (0).
func msText(ms float64) string {
	if ms <= 0 {
		return "-"
	}
	return (time.Duration(math.Round(ms*10)) * 100 * time.Microsecond).String()
}

// pathText is a peer's path as one word: direct(addr), derp(region),
// none, or "-" when the daemon reports none.
func pathText(p localapi.PeerPath) string {
	switch {
	case p.Kind == localapi.PathDirect && p.Addr.IsValid():
		return "direct(" + p.Addr.String() + ")"
	case p.Kind == localapi.PathDERP:
		return fmt.Sprintf("derp(%d)", p.Region)
	case p.Kind != "":
		return p.Kind
	}
	return "-"
}

func (r *runner) ip(only4, only6 bool) error {
	if only4 && only6 {
		return cliflag.UsageError{Msg: "-4 and -6 exclude each other"}
	}
	st, err := r.fetchStatus()
	if err != nil {
		return err
	}
	n := 0
	for _, p := range st.Self.Addresses {
		if a := p.Addr(); !(only4 && !a.Is4() || only6 && !a.Is6()) {
			if _, err := fmt.Fprintln(r.stdout, a); err != nil {
				return fmt.Errorf("printing the address: %w", err)
			}
			n++
		}
	}
	if n == 0 {
		return fmt.Errorf("no such address (state %s)", st.BackendState)
	}
	return nil
}

// printHints says, in CLI terms, how to act on a status that needs the
// user. The node core's own wording is front-end neutral.
func printHints(w io.Writer, st localapi.Status) {
	if !st.OfferedServerKey.IsZero() {
		cliflag.Say(w, "lochness: WARNING: the server's key changed; this node keeps refusing it. If you trust the new key (check it with lochness-server key on the server), run:\n  lochness up --server-key %s\n", st.OfferedServerKey)
	}
	if st.BackendState == localapi.StateNeedsAuthKey {
		cliflag.Say(w, "lochness: run lochness up --authkey-file PATH (or --authkey - to read it from stdin) with a pre-auth key (lochness-server preauthkey create)\n")
	}
}

func summary(st localapi.Status) string {
	return fmt.Sprintf("%s as %s %s on %s", st.BackendState, st.Self.Name, prefixes(st.Self.Addresses), st.ServerURL)
}

func prefixes[T fmt.Stringer](ps []T) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ",")
}

func keyText(k keys.MachinePublic) string {
	if k.IsZero() {
		return "(no pinned key yet)"
	}
	return k.String()
}
