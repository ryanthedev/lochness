package bypass

import (
	"fmt"

	"golang.org/x/sys/unix"
)

var setsockopt = unix.SetsockoptInt

// apply gives the socket lochness's mark.
func (h *Hook) apply(fd int, _, _ string) error {
	if err := h.o.Setsockopt(fd, unix.SOL_SOCKET, unix.SO_MARK, Mark); err != nil {
		return fmt.Errorf("bypass: setting the socket mark %#x: %w", Mark, err)
	}
	return nil
}
