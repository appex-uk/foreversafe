//go:build !(darwin || linux || freebsd || openbsd || netbsd || dragonfly || windows)

package storage

// lock is not implemented on this platform; File.Update refuses to run
// rather than risk a lost update.
func lock(path string) (func(), error) { return nil, ErrLockUnsupported }
