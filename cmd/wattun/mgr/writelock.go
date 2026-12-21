package mgr

import "github.com/JohnWatsoon/WatTunnel/internal/sysutil"

// lockDir is $RUN without needing InitPaths (the engine's Kharej ops take the write lock too).
func lockDir() string {
	return sysutil.LockDir(P.Run)
}

// WriteLock is the one-writer lock shared by the engine, daemon, console, and web panel.
func WriteLock() (func(), error) {
	return sysutil.WriteLock(P.Run)
}

// withWriteLock runs fn under WriteLock.
func withWriteLock(fn func() error) error {
	unlock, err := WriteLock()
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}
