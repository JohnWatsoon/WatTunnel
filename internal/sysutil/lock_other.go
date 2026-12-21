//go:build !linux

package sysutil

import "os"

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

// WriteLock is a no-op off Linux.
func WriteLock(runOverride string) (func(), error) {
	return func() {}, nil
}
