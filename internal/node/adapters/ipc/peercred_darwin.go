package ipc

import "golang.org/x/sys/unix"

// sockUID is the uid of the peer of the unix socket fd (LOCAL_PEERCRED).
// GetsockoptXucred returns a non-nil Xucred even on error.
func sockUID(fd int) (uint32, error) {
	x, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	return x.Uid, err
}
