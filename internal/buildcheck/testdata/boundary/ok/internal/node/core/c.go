package core

import (
	"context"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"time"
)

// Cancel-based deadlines and time values are fine in a core.
func f(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc, keys.NodePublic) {
	ctx, cancel := context.WithCancel(ctx)
	_ = d.Seconds()
	return ctx, cancel, keys.NodePublic{}
}
