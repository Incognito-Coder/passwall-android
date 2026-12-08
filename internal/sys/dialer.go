package sys

import (
	"net"
	"syscall"
	"time"

	"passwall-droid/internal/domain"
)

// DirectDialer returns a net.Dialer tagged with BypassMark so direct WAN requests bypass netfilter loops.
func DirectDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			_ = c.Control(func(fd uintptr) {
				sockErr = SetSocketMark(fd, domain.BypassMark)
			})
			return sockErr
		},
	}
}
