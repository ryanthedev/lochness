package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/cliflag"
	"github.com/ryanthedev/lochness/internal/platform/httpx"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/policy"
)

// policyAdmin is the policy and tag part of admin.
type policyAdmin interface {
	// Policy returns the document as it was set; core.ErrNotFound when
	// none is.
	Policy(ctx context.Context) ([]byte, error)
	// SetPolicy reports whether the policy set allows nothing (every node
	// cut off from every other).
	SetPolicy(ctx context.Context, doc []byte) (allowsNothing bool, err error)
	SetNodeTags(ctx context.Context, id uint64, tags []string) error
}

func (l localAdmin) Policy(ctx context.Context) ([]byte, error) { return l.s.Policy(ctx) }
func (l localAdmin) SetPolicy(ctx context.Context, doc []byte) (bool, error) {
	set, err := l.s.SetPolicy(ctx, doc)
	return set.AllowsNothing, err
}
func (l localAdmin) SetNodeTags(ctx context.Context, id uint64, tags []string) error {
	return l.s.SetNodeTags(ctx, id, tags)
}

// raw sends one request with body as it is (nil: none) and returns the
// answer's body when its status is want.
func (a *httpAdmin) raw(ctx context.Context, method, path string, body []byte, want int) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, method, a.base+path, bytes.NewReader(body)) // drop: the methods are fixed and base is http:// plus a parsed host:port (or "admin")
	req.Header.Set("Authorization", "Bearer "+a.key)
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("admin API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close() // drop: the body was read as far as needed; closing a response body only releases the connection
	if err := httpx.CheckStatus(resp, want); err != nil {
		return nil, fmt.Errorf("admin API %s %s: %w", method, path, err)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, policy.MaxSize+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("admin API %s %s: reading the answer: %w", method, path, err)
	case len(data) > policy.MaxSize:
		return nil, fmt.Errorf("admin API %s %s: the answer is over %d bytes", method, path, policy.MaxSize)
	}
	return data, nil
}

func (a *httpAdmin) Policy(ctx context.Context) ([]byte, error) {
	doc, err := a.raw(ctx, "GET", wire.AdminPathPolicy, nil, http.StatusOK)
	if se := (*httpx.StatusError)(nil); errors.As(err, &se) && se.Code == http.StatusNoContent {
		return nil, core.ErrNotFound
	}
	return doc, err
}

func (a *httpAdmin) SetPolicy(ctx context.Context, doc []byte) (bool, error) {
	data, err := a.raw(ctx, "PUT", wire.AdminPathPolicy, doc, http.StatusOK)
	if err != nil {
		return false, err
	}
	var set wire.AdminPolicySet
	if err := json.Unmarshal(data, &set); err != nil {
		return false, fmt.Errorf("admin API PUT %s: decoding the answer: %w", wire.AdminPathPolicy, err)
	}
	return set.AllowsNothing, nil
}

func (a *httpAdmin) CheckPolicy(ctx context.Context, doc []byte) error {
	_, err := a.raw(ctx, "POST", wire.AdminPathPolicyCheck, doc, http.StatusNoContent)
	return err
}

func (a *httpAdmin) SetNodeTags(ctx context.Context, id uint64, tags []string) error {
	return a.call(ctx, "POST", nodePath(id, "/tags"), wire.AdminSetTags{Tags: tags}, http.StatusNoContent, nil)
}

// AllowAllPolicy is the one-line policy that lets every node reach every
// other (what no policy does), shown when a policy set allows nothing.
const AllowAllPolicy = `{"rules": [{"src": ["*"], "dst": ["*"]}]}`

// readPolicyFile reads a policy document of at most policy.MaxSize bytes.
func readPolicyFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close() // drop: read-only; everything needed was read
	doc, err := io.ReadAll(io.LimitReader(f, policy.MaxSize+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("reading %s: %w", path, err)
	case len(doc) > policy.MaxSize:
		return nil, fmt.Errorf("%s is over %d bytes, the largest policy allowed", path, policy.MaxSize)
	}
	return doc, nil
}

func (r *runner) getPolicy(o *opts) error {
	return r.withAdmin(o, func(a admin) error {
		ctx, cancel := adminCtx()
		defer cancel()
		doc, err := a.Policy(ctx)
		if errors.Is(err, core.ErrNotFound) {
			cliflag.Say(r.stderr, "%s: no policy is set: every node may reach every other\n", prog)
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := r.stdout.Write(doc); err != nil {
			return fmt.Errorf("printing the policy: %w", err)
		}
		return nil
	})
}

func (r *runner) setPolicy(o *opts) error {
	doc, err := readPolicyFile(o.args[0])
	if err != nil {
		return err
	}
	return r.withAdmin(o, func(a admin) error {
		ctx, cancel := adminCtx()
		defer cancel()
		nothing, err := a.SetPolicy(ctx, doc)
		if err != nil {
			return err
		}
		r.policyWarnings(doc)
		if la, ok := a.(localAdmin); ok {
			r.policyLinkWarnings(la.s, doc)
		}
		if nothing {
			cliflag.Say(r.stderr, "%s: warning: the policy from %s allows no traffic: every node is now cut off from every other.\n"+
				"To allow all traffic again, set this one-line policy:\n  %s\n", prog, o.args[0], AllowAllPolicy)
		}
		if _, err := fmt.Fprintf(r.stdout, "set the policy from %s\n", o.args[0]); err != nil {
			return fmt.Errorf("printing the result (the policy is set): %w", err)
		}
		return nil
	})
}

// checkPolicy checks a document here, needing no state directory, or
// through --admin-url.
func (r *runner) checkPolicy(o *opts) error {
	doc, err := readPolicyFile(o.args[0])
	if err != nil {
		return err
	}
	if o.adminURL == "" {
		err = core.CheckPolicy(doc)
	} else {
		var a *httpAdmin
		if a, err = r.httpAdmin(o); err == nil {
			defer a.client.CloseIdleConnections()
			ctx, cancel := adminCtx()
			defer cancel()
			err = a.CheckPolicy(ctx, doc)
		}
	}
	if err != nil {
		return err
	}
	r.policyWarnings(doc)
	// With --state given, the links there are checked too, the database
	// left as it is (no migration: it may be a live server's); a state
	// that cannot be opened is only said (the check needs none).
	if o.adminURL == "" && o.stateSet {
		if err := r.readService(o.state, func(s *core.Service) error { r.policyLinkWarnings(s, doc); return nil }); err != nil {
			cliflag.Say(r.stderr, "%s: warning: could not check the policy against the links: %v\n", prog, err)
		}
	}
	if _, err := fmt.Fprintf(r.stdout, "%s is a valid policy\n", o.args[0]); err != nil {
		return fmt.Errorf("printing the result (the policy is valid): %w", err)
	}
	return nil
}

// policyWarnings prints what the valid policy doc may not mean.
func (r *runner) policyWarnings(doc []byte) {
	for _, w := range core.PolicyWarnings(doc) {
		cliflag.Say(r.stderr, "%s: warning: %s\n", prog, w)
	}
}

// policyLinkWarnings prints what the valid policy doc may not mean next
// to s's links (a literal prefix overlapping a linked /48); one that
// cannot be read is said so, not an error (the policy is valid or set).
func (r *runner) policyLinkWarnings(s *core.Service, doc []byte) {
	ws, err := s.PolicyLinkWarnings(context.Background(), doc)
	if err != nil {
		cliflag.Say(r.stderr, "%s: warning: could not check the policy against the links: %v\n", prog, err)
	}
	for _, w := range ws {
		cliflag.Say(r.stderr, "%s: warning: %s\n", prog, w)
	}
}

// parseTags splits a comma-separated tag list ("" = none).
func parseTags(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func (r *runner) setTags(o *opts) error {
	tags := parseTags(o.args[1])
	return r.nodeCmd(o, func(ctx context.Context, a admin, id uint64) error { return a.SetNodeTags(ctx, id, tags) }, "set the tags of", "retagged")
}

// tagList is tags for a table cell ("-" for none, so columns stay put).
func tagList(tags []string) string {
	if len(tags) == 0 {
		return "-"
	}
	return strings.Join(tags, ",")
}
