package core

import (
	"errors"
	"fmt"
)

var (
	// ErrNotAuthorized is the one answer Map gives to any caller it does
	// not serve: an unknown, deleted or never-authorized machine, or a
	// NodeKey the machine does not own. It tells the caller nothing more.
	ErrNotAuthorized = errors.New("not authorized")
	// ErrNotFound: no such node or pre-auth key (also returned by Tx).
	ErrNotFound = errors.New("not found")
	// ErrInvalidRequest: the request breaks the protocol's field limits.
	ErrInvalidRequest = errors.New("invalid request")
	// ErrPoolExhausted: no free overlay address is left.
	ErrPoolExhausted = errors.New("address pool exhausted")
	// ErrNoDiscoKey: a register or map request without a disco key. Every
	// lochness node has one; without it a node's direct paths could never
	// be verified by disco (plan 2 Phase 6). It matches ErrInvalidRequest.
	ErrNoDiscoKey = fmt.Errorf("%w: zero disco key", ErrInvalidRequest)
)
