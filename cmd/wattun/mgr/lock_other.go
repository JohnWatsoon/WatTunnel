//go:build !linux

package mgr

import "time"

func lockFile(string) bool                    { return true }
func lockFileWait(string, time.Duration) bool { return true }

// WriteLock is a no-op off Linux (no other writer can run there).
func WriteLock() (func(), error) { return func() {}, nil }
