package core

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

func TestServerKeyChangedError(t *testing.T) {
	pinned, offered := keys.MachinePublicFromRaw32([32]byte{1}), keys.MachinePublicFromRaw32([32]byte{2})
	err := fmt.Errorf("up: %w", ServerKeyChangedError{Pinned: pinned, Offered: offered})
	if !errors.Is(err, ErrServerKeyChanged) || errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("errors.Is: %v", err)
	}
	var e ServerKeyChangedError
	if !errors.As(err, &e) || e.Pinned != pinned || e.Offered != offered {
		t.Fatalf("errors.As: %+v", e)
	}
	if msg := err.Error(); !strings.Contains(msg, pinned.String()) || !strings.Contains(msg, offered.String()) {
		t.Fatalf("message %q lacks a fingerprint", msg)
	}
}
