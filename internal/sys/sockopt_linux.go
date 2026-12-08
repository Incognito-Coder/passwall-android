//go:build linux

package sys

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

const soMarkOpt = 36 // Linux SOL_SOCKET SO_MARK

// NotifySignals returns a buffered channel subscribed to termination and reload signals.
func NotifySignals() <-chan os.Signal {
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR1)
	return sigCh
}

// SetSocketMark attaches an SO_MARK fwmark to a raw socket descriptor on Linux.
func SetSocketMark(fd uintptr, mark int) error {
	return syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soMarkOpt, mark)
}

// RaiseFileLimits raises the soft open-file descriptor limit up to the hard cap (or 65535).
func RaiseFileLimits() {
	var rLim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rLim); err == nil {
		if rLim.Cur < 65535 {
			rLim.Cur = rLim.Max
			if rLim.Cur > 65535 {
				rLim.Cur = 65535
			}
			_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rLim)
		}
	}
}

// ConfigureProcessCredentials runs cmd with the specified Unix UID and GID on Linux.
func ConfigureProcessCredentials(cmd *exec.Cmd, uid, gid uint32) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid: uid,
			Gid: gid,
		},
	}
}
