package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/cliflag"
	"github.com/ryanthedev/lochness/internal/platform/httpx"
	"github.com/ryanthedev/lochness/internal/platform/tlsroots"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// AdminSocket is the admin API's default unix socket in the state
// directory (serve --admin-listen).
const AdminSocket = "admin.sock"

// adminTimeout bounds one admin API call.
const adminTimeout = 30 * time.Second

// admin is what the node and pre-auth key commands need: the core in this
// process (localAdmin, --state) or a running server's admin API
// (httpAdmin, --admin-url).
type admin interface {
	ListNodes(ctx context.Context) ([]wire.AdminNode, error)
	DeleteNode(ctx context.Context, id uint64) error
	ExpireNode(ctx context.Context, id uint64) error
	SetNodeExpiry(ctx context.Context, id uint64, at time.Time) error
	CreatePreAuthKey(ctx context.Context, o core.PreAuthKeyOptions) (string, wire.AdminPreAuthKey, error)
	ListPreAuthKeys(ctx context.Context) ([]wire.AdminPreAuthKey, error)
	policyAdmin    // policy.go
	routeAdmin     // routes.go
	telemetryAdmin // telemetry.go
}

// withAdmin runs fn on the admin API at --admin-url, or on the core of
// the initialized --state.
func (r *runner) withAdmin(o *opts, fn func(admin) error) error {
	if o.adminURL == "" {
		return r.service(o.state, func(s *core.Service) error { return fn(localAdmin{s}) })
	}
	a, err := r.httpAdmin(o)
	if err != nil {
		return err
	}
	defer a.client.CloseIdleConnections()
	return fn(a)
}

// localAdmin is the core in this process.
type localAdmin struct{ s *core.Service }

func (l localAdmin) ListNodes(ctx context.Context) ([]wire.AdminNode, error) {
	ns, err := l.s.ListNodes(ctx)
	out := make([]wire.AdminNode, len(ns))
	for i, n := range ns {
		out[i] = wire.AdminNode{ID: n.ID, Name: n.Name, Machine: n.Machine, NodeKey: n.NodeKey, Addresses: n.Addresses,
			Ephemeral: n.Ephemeral, Created: n.Created, LastSeen: n.LastSeen, KeyExpiry: n.KeyExpiry, NoExpiry: n.NoExpiry,
			Expired: l.s.Expired(n), Tags: n.Tags}
	}
	return out, err
}

func (l localAdmin) DeleteNode(ctx context.Context, id uint64) error { return l.s.DeleteNode(ctx, id) }
func (l localAdmin) ExpireNode(ctx context.Context, id uint64) error { return l.s.ExpireNode(ctx, id) }
func (l localAdmin) SetNodeExpiry(ctx context.Context, id uint64, at time.Time) error {
	return l.s.SetNodeExpiry(ctx, id, at)
}

func (l localAdmin) CreatePreAuthKey(ctx context.Context, o core.PreAuthKeyOptions) (string, wire.AdminPreAuthKey, error) {
	text, k, err := l.s.CreatePreAuthKey(ctx, o)
	return text, adminKey(k), err
}

func (l localAdmin) ListPreAuthKeys(ctx context.Context) ([]wire.AdminPreAuthKey, error) {
	ks, err := l.s.ListPreAuthKeys(ctx)
	out := make([]wire.AdminPreAuthKey, len(ks))
	for i, k := range ks {
		out[i] = adminKey(k)
	}
	return out, err
}

func adminKey(k core.PreAuthKey) wire.AdminPreAuthKey {
	return wire.AdminPreAuthKey{ID: k.ID, Reusable: k.Reusable, Ephemeral: k.Ephemeral, Used: k.Used, Created: k.Created, Expires: k.Expires, Tags: k.Tags}
}

// httpAdmin is a running server's admin API.
type httpAdmin struct {
	client *http.Client
	base   string // always "http://admin": the transport dials the validated address
	key    string // the bearer API key; never printed
}

// apiKeyMode is the permission bits an API key file may not have.
const apiKeyMode = 0o077

// httpAdmin checks --admin-url (unix:PATH, http://HOST:PORT with a
// loopback host: the key must not cross a network in clear, or
// https://HOST:PORT, verified against --tls-ca or the system roots) and
// reads the key from --api-key-file.
func (r *runner) httpAdmin(o *opts) (*httpAdmin, error) {
	if o.apiKeyFile == "" {
		return nil, cliflag.UsageError{Msg: "--admin-url needs --api-key-file PATH (lochness-server apikey create)"}
	}
	if rest, ok := strings.CutPrefix(o.adminURL, "https://"); ok {
		return r.httpsAdmin(o, rest)
	}
	if o.adminCA != "" {
		return nil, cliflag.UsageError{Msg: "--tls-ca goes with an https:// --admin-url"}
	}
	addr, ok := strings.CutPrefix(o.adminURL, "http://")
	if ok == strings.HasPrefix(addr, "unix:") { // neither form, or http://unix:PATH
		return nil, cliflag.UsageError{Msg: fmt.Sprintf("--admin-url %q: want unix:PATH or http://HOST:PORT", o.adminURL)}
	}
	if !ok {
		addr = o.adminURL
	}
	network, address, err := r.parseAdminAddr(addr, false)
	if err != nil {
		return nil, cliflag.UsageError{Msg: "--admin-url: " + err.Error()}
	}
	key, err := readAPIKey(o.apiKeyFile)
	if err != nil {
		return nil, err
	}
	// Every connection goes to the address validated above, whatever the
	// request URL says: the bearer key can only ever reach it (security
	// review 2026-11-24: "http://127.0.0.1:@evil.example" splits into a
	// loopback host and the port "@evil.example", which a URL built from
	// it would send to evil.example).
	tr := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}
	a := &httpAdmin{key: key, base: "http://admin", client: &http.Client{Transport: tr, Timeout: adminTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	return a, nil
}

// parseAdminAddr is Deps.ParseAdminAddr, or an error without one.
func (r *runner) parseAdminAddr(s string, withTLS bool) (network, address string, err error) {
	if r.deps.ParseAdminAddr == nil {
		return "", "", errors.New("this build has no admin API")
	}
	return r.deps.ParseAdminAddr(s, withTLS)
}

// adminHost is what an https --admin-url host may be: a DNS name or an IP
// (IPv6 in brackets, which SplitHostPort removes).
var adminHost = regexp.MustCompile(`^[A-Za-z0-9.:-]+$`)

// httpsAdmin is httpAdmin for https://HOST:PORT (rest): every connection
// dials that host and port and verifies the server's certificate for
// HOST against --tls-ca (or the system roots) before the key is sent.
func (r *runner) httpsAdmin(o *opts, rest string) (*httpAdmin, error) {
	host, port, err := net.SplitHostPort(rest)
	bad := func(why string) (*httpAdmin, error) {
		return nil, cliflag.UsageError{Msg: fmt.Sprintf("--admin-url https://%s: %s", rest, why)}
	}
	switch {
	case err != nil:
		return bad("want https://HOST:PORT")
	case !adminHost.MatchString(host):
		return bad("the host must be a name or an IP")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return bad("the port must be a number from 1 to 65535")
	}
	var roots *x509.CertPool
	if o.adminCA != "" {
		var err error
		if _, roots, err = tlsroots.ReadFile(o.adminCA); err != nil {
			return nil, fmt.Errorf("--tls-ca %s: %w", o.adminCA, err)
		}
	}
	key, err := readAPIKey(o.apiKeyFile)
	if err != nil {
		return nil, err
	}
	address := net.JoinHostPort(host, port)
	cfg := &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}
	tr := &http.Transport{Proxy: nil, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", address)
	}}
	return &httpAdmin{key: key, base: "https://admin", client: &http.Client{Transport: tr, Timeout: adminTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// readAPIKey reads the key file, which must be the owner's alone. The key
// never appears in an error.
func readAPIKey(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("--api-key-file: %w", err)
	}
	if fi.Mode().Perm()&apiKeyMode != 0 {
		return "", fmt.Errorf("--api-key-file %s: mode %v lets other users read or change the key; run chmod 600 %[1]s", path, fi.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("--api-key-file: %w", err)
	}
	key := strings.TrimSpace(string(data))
	if key == "" {
		return "", fmt.Errorf("--api-key-file %s is empty", path)
	}
	return key, nil
}

// call sends one request (body: JSON of in, unless nil), checks for want
// and decodes the answer into out (unless nil).
func (a *httpAdmin) call(ctx context.Context, method, path string, in any, want int, out any) error {
	var body io.Reader
	if in != nil {
		data, _ := json.Marshal(in) // drop: the admin request types hold only strings, bools and times, which always marshal
		body = bytes.NewReader(data)
	}
	req, _ := http.NewRequestWithContext(ctx, method, a.base+path, body) // drop: the methods are fixed and base is http:// plus a parsed host:port (or "admin")
	req.Header.Set("Authorization", "Bearer "+a.key)
	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("admin API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close() // drop: the body was read as far as needed; closing a response body only releases the connection
	if err := httpx.CheckStatus(resp, want); err != nil {
		return fmt.Errorf("admin API %s %s: %w", method, path, err)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out); err != nil {
		return fmt.Errorf("admin API %s %s: decoding the answer: %w", method, path, err)
	}
	return nil
}

func nodePath(id uint64, suffix string) string {
	return wire.AdminPathNodes + "/" + strconv.FormatUint(id, 10) + suffix
}

func (a *httpAdmin) ListNodes(ctx context.Context) (ns []wire.AdminNode, err error) {
	err = a.call(ctx, "GET", wire.AdminPathNodes, nil, http.StatusOK, &ns)
	return ns, err
}

func (a *httpAdmin) DeleteNode(ctx context.Context, id uint64) error {
	return a.call(ctx, "DELETE", nodePath(id, ""), nil, http.StatusNoContent, nil)
}

func (a *httpAdmin) ExpireNode(ctx context.Context, id uint64) error {
	return a.call(ctx, "POST", nodePath(id, "/expire"), nil, http.StatusNoContent, nil)
}

func (a *httpAdmin) SetNodeExpiry(ctx context.Context, id uint64, at time.Time) error {
	return a.call(ctx, "POST", nodePath(id, "/expiry"), wire.AdminSetExpiry{Expiry: at, Never: at.IsZero()}, http.StatusNoContent, nil)
}

func (a *httpAdmin) CreatePreAuthKey(ctx context.Context, o core.PreAuthKeyOptions) (string, wire.AdminPreAuthKey, error) {
	var out wire.AdminCreatedPreAuthKey
	err := a.call(ctx, "POST", wire.AdminPathPreAuthKeys,
		wire.AdminCreatePreAuthKey{Reusable: o.Reusable, Ephemeral: o.Ephemeral, Expiry: o.Expiry.String(), Tags: o.Tags}, http.StatusOK, &out)
	return out.Key, out.PreAuthKey, err
}

func (a *httpAdmin) ListPreAuthKeys(ctx context.Context) (ks []wire.AdminPreAuthKey, err error) {
	err = a.call(ctx, "GET", wire.AdminPathPreAuthKeys, nil, http.StatusOK, &ks)
	return ks, err
}

// adminCtx bounds a command's admin calls.
func adminCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), adminTimeout)
}
