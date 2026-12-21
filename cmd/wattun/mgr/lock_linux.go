//go:build linux

package mgr

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

var lockHeld *os.File

// lockFile takes an exclusive non-blocking flock held until the process exits.
func lockFile(p string) bool {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return true
	}
	if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		f.Close()
		return false
	}
	lockHeld = f
	return true
}

// lockFileWait retries lockFile up to wait so a short-lived heal pass does not drop an explicit auto-ip call.
func lockFileWait(p string, wait time.Duration) bool {
	for end := time.Now().Add(wait); ; {
		if lockFile(p) {
			return true
		}
		if time.Now().After(end) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}
