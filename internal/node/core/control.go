package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

var (
	// ErrNotAuthorized: the server refused the call as not authorized (a
	// machine it does not serve, e.g. one deleted on the server). A new
	// registration with an auth key is needed.
	ErrNotAuthorized = errors.New("not authorized")
	// ErrServerKeyChanged is matched by every ServerKeyChangedError.
	ErrServerKeyChanged = errors.New("server key changed")
)

// ServerKeyChangedError: the handshake with the pinned server key failed
// and the server now offers a different, well-formed key at /key. The
// node must not re-pin it on its own. errors.Is(err, ErrServerKeyChanged)
// detects it; errors.As gives both keys.
type ServerKeyChangedError struct {
	Pinned, Offered keys.MachinePublic
}

func (e ServerKeyChangedError) Error() string {
	return fmt.Sprintf("server key changed: pinned %s, server now offers %s", e.Pinned, e.Offered)
}

// Is makes errors.Is(err, ErrServerKeyChanged) hold.
func (e ServerKeyChangedError) Is(target error) bool { return target == ErrServerKeyChanged }

// ControlConnector reaches coordination servers. It is a factory because
// the server URL and key are known only when the node is brought up.
type ControlConnector interface {
	// CanonicalURL returns the one spelling of a server URL that the node
	// stores and compares, or an error for a URL the connector cannot use.
	CanonicalURL(raw string) (string, error)
	// FetchServerKey fetches the key a server advertises. The answer is
	// not authenticated (trust on first use).
	FetchServerKey(ctx context.Context, serverURL string) (keys.MachinePublic, error)
	// SetTLSRoots sets the CA certificates (PEM) an https server must
	// chain to for every later call and client; nil = the system roots.
	// A PEM with no certificate is an error and changes nothing.
	SetTLSRoots(pem []byte) error
	// Client returns a client that talks to serverURL, authenticating the
	// server as serverKey.
	Client(serverURL string, serverKey keys.MachinePublic) ControlClient
}

// ControlClient makes control calls to one server. Errors other than
// ErrNotAuthorized and ErrServerKeyChanged are retryable (network, server
// failure, rate limiting). Cancelling ctx aborts a call.
type ControlClient interface {
	// Register registers this machine. A refusal is a response with
	// Authorized false and Error set, not an error.
	Register(ctx context.Context, req wire.RegisterRequest) (wire.RegisterResponse, error)
	// Map sends req and passes the netmap to onNetmap, whose error Map
	// returns. With req.Stream it holds the call open and calls onNetmap
	// for every envelope the server pushes, keepalives (KeepAlive set,
	// nothing else) included, until ctx ends, onNetmap fails or the stream
	// breaks; it then always returns an error. A stream refused because
	// the server holds its maximum of streams is a plain (retryable)
	// error.
	Map(ctx context.Context, req wire.MapRequest, onNetmap func(*wire.MapResponse) error) error
	// StreamLocalAddr is the local address of the open map stream's
	// connection; false while no stream is open (or its address is
	// unknown).
	StreamLocalAddr() (netip.AddrPort, bool)
}
