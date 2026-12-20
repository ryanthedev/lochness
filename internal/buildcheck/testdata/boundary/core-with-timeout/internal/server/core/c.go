package core

import (
	"context"
)

func f(ctx context.Context) { _, _ = context.WithTimeout(ctx, 1) }
