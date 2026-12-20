package ipc

import "golang.org/x/sys/unix"

// sockUID is the uid of the peer of the unix socket fd (SO_PEERCRED).
// GetsockoptUcred returns a non-nil Ucred even on error.
func sockUID(fd int) (uint32, error) {
	u, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	return u.Uid, err
}
