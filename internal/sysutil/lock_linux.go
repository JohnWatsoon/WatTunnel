//go:build linux

package sysutil

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

var errWriteBusy = errors.New("another change is being saved, try again")

// LockDir returns the runtime directory used for lock files.
func LockDir(runOverride string) string {
	if runOverride != "" {
		return runOverride
	}
	if v := os.Getenv("WAT_RUN"); v != "" {
		return v
	}
	prefix := os.Getenv("WAT_PREFIX")
	if prefix == "" {
		prefix = "wattun"
	}
	return "/run/" + prefix
}

// WriteLock takes a blocking flock on <runDir>/write.lock (waiting up to 10s).
// Shared by the engine, daemon, console, and web panel so config writes never interleave.
func WriteLock(runOverride string) (func(), error) {
	dir := LockDir(runOverride)
	_ = os.MkdirAll(dir, 0o755)
	f, err := os.OpenFile(filepath.Join(dir, "write.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}, nil // no run dir (a test or read-only box): nothing else can write here either
	}
	for end := time.Now().Add(10 * time.Second); unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil; {
		if time.Now().After(end) {
			f.Close()
			return nil, errWriteBusy
		}
		time.Sleep(50 * time.Millisecond)
	}
	return func() { unix.Flock(int(f.Fd()), unix.LOCK_UN); f.Close() }, nil
}
