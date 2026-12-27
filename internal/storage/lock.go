package storage

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// ErrDirInUse means that another process holds the lock of a data directory.
var ErrDirInUse = errors.New("in use by another NothingDNS process")

// LockDir makes this process the only user of the data directory at path,
// until the returned lock is closed or the process ends. Every process keeps
// the whole database in memory and rewrites the file on each change, so with
// two of them the later write drops what the other one stored.
//
// Only a lock held by someone else is an error. On a file system without
// locks, or a directory this process cannot lock, the lock is nil.
func LockDir(path string) (io.Closer, error) {
	if err := os.MkdirAll(path, 0o755); err != nil {
		return nil, err
	}
	f, err := lockDir(path)
	if errors.Is(err, ErrDirInUse) {
		return nil, fmt.Errorf("data directory %s: %w", path, err)
	}
	if err != nil {
		return nil, nil //nolint:nilerr // see above
	}
	return f, nil
}
