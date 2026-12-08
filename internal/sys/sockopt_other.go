//go:build !linux

package sys

import (
	"os"
	"os/exec"
	"os/signal"
)

// NotifySignals returns a buffered channel subscribed to standard interrupt signals on non-Linux hosts.
func NotifySignals() <-chan os.Signal {
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt)
	return sigCh
}

// SetSocketMark is a no-op outside Linux.
func SetSocketMark(fd uintptr, mark int) error {
	return nil
}

// RaiseFileLimits is a no-op outside Linux.
func RaiseFileLimits() {}

// ConfigureProcessCredentials is a no-op outside Linux.
func ConfigureProcessCredentials(cmd *exec.Cmd, uid, gid uint32) {}
