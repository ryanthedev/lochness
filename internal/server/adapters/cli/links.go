package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/cliflag"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// linkCommands are the link subcommands (plan 7). They write the --state
// database; a running serve picks the change up through the store
// generation. link accept also dials the inviting server itself
// (Deps.LinkAccept). "link invite list" and "link invite revoke" come
// before "link invite", which lookup would match first otherwise.
var linkCommands = []command{
	{path: "link invite list", help: "list link invites (IDs only; secrets are not stored)", run: (*runner).listInvites},
	{path: "link invite revoke", args: "ID", nargs: 1, help: "revoke a link invite: it can no longer be accepted", run: (*runner).revokeInvite},
	{path: "link invite", args: "NAME", nargs: 1, help: "invite another lochness server to link as NAME: prints a one-time code for its admin's link accept", flags: func(fs *flag.FlagSet, o *opts) {
		fs.StringVar(&o.peerURL, "url", "", "`URL` this server is reached at by the other server (http://HOST:PORT or https://HOST:PORT; required)")
		fs.DurationVar(&o.expiry, "expiry", core.DefaultLinkInviteExpiry, fmt.Sprintf("how long the code may be accepted, at most %v (on this server's clock)", core.MaxLinkInviteExpiry))
		fs.StringVar(&o.peerKey, "peer-key", "", "bind the code to the other server's key `mkey:...` (its lochness-server key): only it may accept, and the link is active here at once")
	}, run: (*runner).inviteLink},
	{path: "link accept", args: "CODE", nargs: 1, help: "accept another server's invite code: dials it (to the key in the code) and makes the link on both sides.\nCODE is - to read the code from stdin, or @PATH to read it from a file: a code given as the argument\nis visible to other users in ps and stays in your shell history", flags: func(fs *flag.FlagSet, o *opts) {
		fs.StringVar(&o.linkName, "name", "", "`NAME` of the link here (required; its nodes are named NODE.NAME)")
		fs.StringVar(&o.peerURL, "url", "", "`URL` this server is reached at by the inviting server (http://HOST:PORT or https://HOST:PORT; required)")
		fs.StringVar(&o.confirmKey, "confirm", "", "the inviting server's key `mkey:...` as its admin sent it to you: checked against the code, and the link is active here at once")
		fs.BoolVar(&o.allowPrivate, "allow-private-peer", false, "let the code's URL lead to a loopback, private, link-local or shared address (refused otherwise): for labs and LAN-only links")
	}, run: (*runner).acceptLink},
	{path: "link confirm", args: "NAME KEY", nargs: 2, help: "confirm a pending link: KEY is the other server's full key (mkey:...) as its admin sent it to you; only a match makes the link active", run: (*runner).confirmLink},
	{path: "link add-static", args: "NAME", nargs: 1, help: "link this server to another lochness server without an invite (run it on both sides; admin and test path): its server key, URL and overlay /48 (from its link list); the link is active at once", flags: func(fs *flag.FlagSet, o *opts) {
		fs.StringVar(&o.peerKey, "peer-key", "", "the other server's key `mkey:...` (its lochness-server key)")
		fs.StringVar(&o.peerURL, "url", "", "`URL` the other server is reached at (http://HOST:PORT or https://HOST:PORT, its --listen)")
		fs.StringVar(&o.peerPrefix, "prefix", "", "the other server's overlay IPv6 `PREFIX` (a /48 inside fd00::/8)")
	}, run: (*runner).addLink},
	{path: "link export", args: "NAME TAGS", nargs: 2, help: "set which nodes this server shares over the link: those with one of TAGS (tag:NAME,...; \"\" for none)", run: (*runner).exportLink},
	{path: "link allow", args: "NAME", nargs: 1, help: "allow traffic across the link: one of --src and --dst is link:NAME, the other local nodes (*, tag:NAME, node:ID); without a rule nothing crosses", flags: func(fs *flag.FlagSet, o *opts) {
		fs.StringVar(&o.linkSrc, "src", "", "sources: link:NAME, or local `SELECTORS` (comma-separated)")
		fs.StringVar(&o.linkDst, "dst", "", "destinations: link:NAME, or local `SELECTORS` (comma-separated)")
		fs.StringVar(&o.linkPorts, "ports", "", "`PORTS` (22,8000-8099,*; default every port); only with --src link:NAME, as filters are inbound only")
		fs.StringVar(&o.linkProto, "proto", "", "`PROTOS` (tcp,udp,sctp,icmp; default any, or tcp and udp with --ports); only with --src link:NAME")
	}, run: (*runner).allowLink},
	{path: "link relay-only", args: "NAME on|off", nargs: 2, help: "relay-only mode for the link: on, this server sends its exported nodes without endpoints, gives its nodes the\nlinked nodes without theirs and its relay passes no disco over the link, so no device learns, from a netmap or\nthrough the relays, an address on the other side and every packet between them goes through both servers'\nrelays; it keeps this side's endpoints from the other server only when on here, and cannot recall what was\nsent before (default off)", run: (*runner).relayOnly},
	{path: "link lan-endpoints", args: "NAME on|off", nargs: 2, help: "LAN endpoints for the link: on, loopback, link-local, private and shared endpoints are sent and accepted over it,\nfor two networks on one LAN (default off: they disclose your LAN's layout and point the other side's devices\nat local addresses)", run: (*runner).lanEndpoints},
	{path: "link list", help: "list this server's links: state, peer key, last contact, nodes imported and exported (with this server's own key and overlay /48)", run: (*runner).listLinks},
	{path: "link remove", args: "NAME", nargs: 1, help: "remove a link: its nodes leave every netmap and the other server is told", run: (*runner).removeLink},
}

// list splits a comma-separated flag value ("" = none).
func list(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// parseKey parses a server key flag or argument (a usage error).
func parseKey(what, s string) (keys.MachinePublic, error) {
	var k keys.MachinePublic
	if err := k.UnmarshalText([]byte(s)); err != nil {
		return k, cliflag.UsageError{Msg: fmt.Sprintf("%s %q: want the other server's key, mkey:<64 hex digits>", what, s)}
	}
	return k, nil
}

// withLinkService runs fn on a Service over the initialized state that
// refuses links to this server's own key, with that key.
func (r *runner) withLinkService(state string, fn func(*core.Service, key.MachinePrivate) error) error {
	if err := r.initialized(state); err != nil {
		return err
	}
	k, err := r.deps.LoadKey(filepath.Join(state, KeyFile))
	if err != nil {
		return err
	}
	d := core.Deps{ReservedKeys: [][32]byte{tskey.FromMachine(k.Public()).Raw32()}}
	return r.withService(state, d, func(s *core.Service) error { return fn(s, k) })
}

func (r *runner) addLink(o *opts) error {
	peer, err := parseKey("--peer-key", o.peerKey)
	if err != nil {
		return err
	}
	prefix, err := netip.ParsePrefix(o.peerPrefix)
	if err != nil {
		return cliflag.UsageError{Msg: fmt.Sprintf("--prefix %q: %v", o.peerPrefix, err)}
	}
	return r.withLinkService(o.state, func(s *core.Service, _ key.MachinePrivate) error {
		l, err := s.AddStaticLink(context.Background(), core.LinkOptions{Name: o.args[0], PeerKey: peer, URL: o.peerURL, Prefix: prefix})
		if err != nil {
			return err
		}
		return say(r, "added link %s to %s (%s); it exports nothing and allows nothing until link export and link allow\n", l.Name, l.URL, l.Prefix)
	})
}

func (r *runner) inviteLink(o *opts) error {
	var peer keys.MachinePublic
	if o.peerKey != "" {
		var err error
		if peer, err = parseKey("--peer-key", o.peerKey); err != nil {
			return err
		}
	}
	switch {
	case o.peerURL == "":
		return cliflag.UsageError{Msg: "--url is required: the URL the other server reaches this one at"}
	case o.expiry <= 0:
		return cliflag.UsageError{Msg: fmt.Sprintf("--expiry must be positive, got %v", o.expiry)}
	}
	return r.withLinkService(o.state, func(s *core.Service, k key.MachinePrivate) error {
		self := tskey.FromMachine(k.Public())
		code, inv, err := s.CreateLinkInvite(context.Background(), core.LinkInviteOptions{Name: o.args[0], URL: o.peerURL, Expiry: o.expiry, PeerKey: peer, ServerKey: self})
		if err != nil {
			return err
		}
		name := inv.Name
		var b strings.Builder
		fmt.Fprintf(&b, "invite %s for link %s (single use, expires %s):\n\n%s\n\n", inv.ID, name, stamp(inv.Expires), code)
		fmt.Fprintf(&b, "Send the code to the other server's admin, who runs:\n  lochness-server link accept CODE --name NAME --url THEIR_URL [--confirm THIS_SERVER'S_KEY]\n")
		fmt.Fprintf(&b, "This server's key is %s: send it by another channel than the code (a voice call, a signed message),\nso a swapped code cannot pass --confirm or link confirm.\n", self)
		if peer.IsZero() {
			fmt.Fprintf(&b, "Once accepted, the link is pending here until you compare their key with the one they send you:\n  lochness-server link confirm %s THEIR_KEY\n", name)
		} else {
			fmt.Fprintf(&b, "Only %s may accept it; the link is then active here at once.\n", peer)
		}
		return say(r, "%s", b.String())
	})
}

func (r *runner) listInvites(o *opts) error {
	return r.service(o.state, func(s *core.Service) error {
		is, err := s.ListLinkInvites(context.Background())
		if err != nil {
			return err
		}
		now := r.deps.Clock.Now()
		var w bytes.Buffer
		fmt.Fprintln(&w, "ID\tLINK\tUSED\tCREATED\tEXPIRES\tBOUND KEY")
		for _, i := range is {
			exp := stamp(i.Expires)
			if !now.Before(i.Expires) {
				exp += " (expired)"
			}
			bound := "-"
			if !i.PeerKey.IsZero() {
				bound = i.PeerKey.String()
			}
			fmt.Fprintf(&w, "%s\t%s\t%t\t%s\t%s\t%s\n", i.ID, i.Name, i.Used, stamp(i.Created), exp, bound)
		}
		return cliflag.WriteTable(r.stdout, w.Bytes())
	})
}

func (r *runner) revokeInvite(o *opts) error {
	return r.service(o.state, func(s *core.Service) error {
		if err := s.RevokeLinkInvite(context.Background(), o.args[0]); err != nil {
			return err
		}
		return say(r, "revoked link invite %s\n", o.args[0])
	})
}

// acceptTimeout bounds link accept's dial and exchange.
const acceptTimeout = 30 * time.Second

// readCode is link accept's code: arg itself (with a warning: it shows
// in ps and the shell history), one line of stdin for "-", or the
// content of PATH for "@PATH", trimmed.
func (r *runner) readCode(arg string) (string, error) {
	from := "stdin"
	switch path, file := strings.CutPrefix(arg, "@"); {
	case arg == "-":
		sc := bufio.NewScanner(r.deps.Stdin)
		sc.Scan()
		if err := sc.Err(); err != nil {
			return "", fmt.Errorf("reading stdin: %w", err)
		}
		arg = sc.Text()
	case file:
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		arg, from = string(data), path
	default:
		cliflag.Say(r.stderr, "%s: warning: a code passed as an argument is visible to other users in ps and stays in your shell history; pass - to read it from stdin, or @PATH to read it from a file\n", prog)
		return arg, nil
	}
	if arg = strings.TrimSpace(arg); arg == "" {
		return "", cliflag.UsageError{Msg: from + " holds no invite code"}
	}
	return arg, nil
}

func (r *runner) acceptLink(o *opts) error {
	text, err := r.readCode(o.args[0])
	if err != nil {
		return err
	}
	inv, err := wire.ParseLinkInvite(text)
	if err != nil {
		return cliflag.UsageError{Msg: err.Error()}
	}
	var confirm keys.MachinePublic
	if o.confirmKey != "" {
		if confirm, err = parseKey("--confirm", o.confirmKey); err != nil {
			return err
		}
	}
	switch {
	case o.linkName == "":
		return cliflag.UsageError{Msg: "--name is required: the link's name on this server"}
	case o.peerURL == "":
		return cliflag.UsageError{Msg: "--url is required: the URL the inviting server reaches this one at"}
	case !confirm.IsZero() && confirm != inv.ServerKey:
		return fmt.Errorf("--confirm %s is not the key in the code (%s): the code is not from the server you were told; nothing was done", confirm, inv.ServerKey)
	case r.deps.LinkAccept == nil:
		return errors.New("link accept is not available in this build")
	}
	return r.withLinkService(o.state, func(s *core.Service, k key.MachinePrivate) error {
		ctx, cancel := context.WithTimeout(context.Background(), acceptTimeout)
		defer cancel()
		prefix, err := s.CheckLinkAccept(ctx, o.linkName, inv.ServerKey, inv.URL)
		if err != nil {
			return err
		}
		resp, err := r.deps.LinkAccept(ctx, k, o.allowPrivate, inv, wire.LinkAcceptRequest{InviteID: inv.IDText(), Secret: inv.Secret[:], URL: o.peerURL, Prefix: prefix})
		if err != nil {
			return fmt.Errorf("accepting the invite at %s: %w", inv.URL, err)
		}
		active := !confirm.IsZero()
		l, err := s.AddAcceptedLink(ctx, core.LinkOptions{Name: o.linkName, PeerKey: inv.ServerKey, URL: inv.URL, Prefix: resp.Prefix}, resp.Incarnation, active)
		if err != nil {
			return fmt.Errorf("the inviting server made the link, but this server cannot store it (ask its admin to remove it): %w", err)
		}
		self := tskey.FromMachine(k.Public())
		var b strings.Builder
		state := "pending"
		if active {
			state = "active"
		}
		fmt.Fprintf(&b, "linked to %s at %s (prefix %s): %s here\nThe code names %s's key as %s.\n", l.Name, l.URL, l.Prefix, state, l.Name, l.PeerKey)
		if !active {
			// No ready-made confirm of the code's key: a swapped code
			// names the attacker's, and pasting it would make that link
			// active unchecked.
			fmt.Fprintf(&b, "Get %s's key from its admin by another channel than the code (a voice call, a signed message)\nand confirm it only if it is the same:\n  lochness-server link confirm %s THEIR_KEY\n", l.Name, l.Name)
		}
		if resp.Pending {
			fmt.Fprintf(&b, "This server's key is %s: send it to %s's admin, who confirms it there (link confirm).\n", self, l.Name)
		} else {
			fmt.Fprintf(&b, "This server's key is %s; %s's invite was bound to it, so the link is active there.\n", self, l.Name)
		}
		return say(r, "%s", b.String())
	})
}

func (r *runner) confirmLink(o *opts) error {
	k, err := parseKey("KEY", o.args[1])
	if err != nil {
		return err
	}
	return r.service(o.state, func(s *core.Service) error {
		if err := s.ConfirmLink(context.Background(), o.args[0], k); err != nil {
			return err
		}
		return say(r, "link %s is active: %s confirmed\n", o.args[0], k)
	})
}

func (r *runner) exportLink(o *opts) error {
	return r.service(o.state, func(s *core.Service) error {
		tags := parseTags(o.args[1])
		if err := s.SetLinkExports(context.Background(), o.args[0], tags); err != nil {
			return err
		}
		slices.Sort(tags) // as stored
		if err := say(r, "link %s exports %s\n", o.args[0], orNone(strings.Join(slices.Compact(tags), ","))); err != nil {
			return err
		}
		return r.linkWarnings(s, o.args[0])
	})
}

func (r *runner) allowLink(o *opts) error {
	rule := core.LinkRule{Src: list(o.linkSrc), Dst: list(o.linkDst), Ports: list(o.linkPorts), Proto: list(o.linkProto)}
	return r.service(o.state, func(s *core.Service) error {
		if err := s.AddLinkRule(context.Background(), o.args[0], rule); err != nil {
			return err
		}
		if err := say(r, "link %s allows %s\n", o.args[0], core.LinkRuleText(rule)); err != nil {
			return err
		}
		return r.linkWarnings(s, o.args[0])
	})
}

// onOff parses a switch argument.
func onOff(s string) (bool, error) {
	switch s {
	case "on":
		return true, nil
	case "off":
		return false, nil
	}
	return false, cliflag.UsageError{Msg: fmt.Sprintf("%q: want on or off", s)}
}

func (r *runner) relayOnly(o *opts) error {
	on, err := onOff(o.args[1])
	if err != nil {
		return err
	}
	return r.service(o.state, func(s *core.Service) error {
		if err := s.SetLinkRelayOnly(context.Background(), o.args[0], on); err != nil {
			return err
		}
		if on {
			return say(r, "link %s is relay-only: this server sends and gives out no endpoints over it and its relay passes no disco,\n"+
				"so its pairs meet through both relays (it cannot recall endpoints sent before, and a pair already on a\n"+
				"direct path keeps it while in use: turn this on before exporting; the other server sends this side its\n"+
				"endpoints unless it is relay-only there too)\n", o.args[0])
		}
		return say(r, "link %s is no longer relay-only: endpoints cross it, and pairs may go direct\n", o.args[0])
	})
}

func (r *runner) lanEndpoints(o *opts) error {
	on, err := onOff(o.args[1])
	if err != nil {
		return err
	}
	return r.service(o.state, func(s *core.Service) error {
		if err := s.SetLinkLANEndpoints(context.Background(), o.args[0], on); err != nil {
			return err
		}
		return say(r, "link %s LAN endpoints %s\n", o.args[0], o.args[1])
	})
}

// linkWarnings prints link name's warnings (every link's: ""), after
// the change they follow was made.
func (r *runner) linkWarnings(s *core.Service, name string) error {
	ws, err := s.LinkWarnings(context.Background(), name)
	if err != nil {
		return fmt.Errorf("(the change is made) %w", err)
	}
	for _, w := range ws {
		cliflag.Say(r.stderr, "%s: warning: %s\n", prog, w)
	}
	return nil
}

func (r *runner) removeLink(o *opts) error {
	return r.service(o.state, func(s *core.Service) error {
		if err := s.RemoveLink(context.Background(), o.args[0]); err != nil {
			return err
		}
		return say(r, "removed link %s\n", o.args[0])
	})
}

func (r *runner) listLinks(o *opts) error {
	return r.service(o.state, func(s *core.Service) error {
		k, err := r.deps.LoadKey(filepath.Join(o.state, KeyFile))
		if err != nil {
			return err
		}
		ctx := context.Background()
		pool, err := s.Init(ctx)
		if err != nil {
			return err
		}
		links, err := s.LinkStatuses(ctx)
		if err != nil {
			return err
		}
		var w bytes.Buffer
		fmt.Fprintf(&w, "this server: key %s, prefix %s\n", tskey.FromMachine(k.Public()), pool.IPv6)
		fmt.Fprintln(&w, "NAME\tSTATE\tPREFIX\tURL\tPEER KEY\tLAST CONTACT\tIMPORTED\tEXPORTED\tEXPORTS\tOPTIONS")
		for _, l := range links {
			state, contact := "active", "never"
			if l.Pending {
				state = "pending"
			}
			if !l.Contact.IsZero() {
				contact = stamp(l.Contact)
			}
			var opt []string
			if l.RelayOnly {
				opt = append(opt, "relay-only")
			}
			if l.LANEndpoints {
				opt = append(opt, "lan-endpoints")
			}
			fmt.Fprintf(&w, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\t%s\n", l.Name, state, l.Prefix, l.URL, l.PeerKey, contact, l.Imported, l.Exported,
				orNone(strings.Join(l.Exports, ",")), orNone(strings.Join(opt, ",")))
		}
		fmt.Fprintln(&w, "LINK\tRULE")
		for _, l := range links {
			for _, rule := range l.Rules {
				fmt.Fprintf(&w, "%s\t%s\n", l.Name, core.LinkRuleText(rule))
			}
		}
		if err := cliflag.WriteTable(r.stdout, w.Bytes()); err != nil {
			return err
		}
		return r.linkWarnings(s, "")
	})
}

func orNone(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// say prints a command's result.
func say(r *runner, format string, args ...any) error {
	if _, err := fmt.Fprintf(r.stdout, format, args...); err != nil {
		return fmt.Errorf("printing the result (the change is made): %w", err)
	}
	return nil
}
