//go:build linux

package mgr

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

var lockHeld *os.File

// flockFile takes an exclusive non-blocking flock, held until the file is closed (nil when it cannot be opened).
func flockFile(p string) (*os.File, bool) {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, true
	}
	if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		f.Close()
		return nil, false
	}
	return f, true
}

// lockFile is flockFile held until the process exits.
func lockFile(p string) bool {
	f, ok := flockFile(p)
	if f != nil {
		lockHeld = f
	}
	return ok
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
