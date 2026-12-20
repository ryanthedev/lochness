package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/cliflag"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// telemetryAdmin is the telemetry part of admin.
type telemetryAdmin interface {
	ListTelemetry(ctx context.Context, q core.TelemetryQuery) ([]wire.AdminTelemetryEvent, error)
}

func (l localAdmin) ListTelemetry(ctx context.Context, q core.TelemetryQuery) ([]wire.AdminTelemetryEvent, error) {
	return l.s.ListTelemetry(ctx, q)
}

func (a *httpAdmin) ListTelemetry(ctx context.Context, q core.TelemetryQuery) (ev []wire.AdminTelemetryEvent, err error) {
	path := wire.AdminPathTelemetry
	v := url.Values{}
	if q.Node != "" {
		v.Set("node", q.Node)
	}
	if q.Kind != "" {
		v.Set("kind", q.Kind)
	}
	if !q.Since.IsZero() {
		v.Set("since", q.Since.UTC().Format(time.RFC3339Nano))
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	if enc := v.Encode(); enc != "" {
		path += "?" + enc
	}
	err = a.call(ctx, "GET", path, nil, http.StatusOK, &ev)
	return ev, err
}

func (r *runner) listTelemetry(o *opts) error {
	if o.telLimit < 0 {
		return cliflag.UsageError{Msg: fmt.Sprintf("--limit must be >= 0, got %d", o.telLimit)}
	}
	var since time.Time
	if o.telSince != "" {
		var err error
		since, err = parseSinceFlag(o.telSince, r.deps.Clock.Now())
		if err != nil {
			return err
		}
	}
	q := core.TelemetryQuery{
		Node:  o.telNode,
		Kind:  o.telKind,
		Since: since,
		Limit: o.telLimit,
	}
	return r.withAdmin(o, func(a admin) error {
		ctx, cancel := adminCtx()
		defer cancel()
		events, err := a.ListTelemetry(ctx, q)
		if err != nil {
			return err
		}
		if o.asJSON {
			enc := json.NewEncoder(r.stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(events); err != nil {
				return fmt.Errorf("printing telemetry: %w", err)
			}
			return nil
		}
		var w bytes.Buffer
		fmt.Fprintln(&w, "AT\tNODE\tKIND\tINTERFACE\tDETAIL\tMETRICS")
		for _, e := range events {
			node := e.NodeName
			if node == "" {
				node = strconv.FormatUint(e.NodeID, 10)
			}
			fmt.Fprintf(&w, "%s\t%s\t%s\t%s\t%s\t%s\n",
				stamp(e.At), node, e.Kind, dashIfEmpty(e.Interface), dashIfEmpty(e.Detail), formatMetrics(e.Metrics))
		}
		return cliflag.WriteTable(r.stdout, w.Bytes())
	})
}

// parseSinceFlag parses --since as a positive Go duration before now or
// an RFC 3339 timestamp.
func parseSinceFlag(raw string, now time.Time) (time.Time, error) {
	if d, err := time.ParseDuration(raw); err == nil {
		if d <= 0 {
			return time.Time{}, cliflag.UsageError{Msg: fmt.Sprintf("--since %q is not a positive duration or RFC 3339 time", raw)}
		}
		return now.Add(-d), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, cliflag.UsageError{Msg: fmt.Sprintf("--since %q is not a positive duration or RFC 3339 time", raw)}
	}
	return t, nil
}

// dashIfEmpty returns s, or "-" when s is empty so table columns stay aligned.
func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// formatMetrics renders metrics in sorted key order as "k=v ...", or "-" when empty.
func formatMetrics(m map[string]int64) string {
	if len(m) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, " ")
}
