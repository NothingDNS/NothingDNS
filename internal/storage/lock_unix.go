//go:build unix && !solaris && !aix && !illumos

package storage

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// lockDir locks the directory itself, so it works in a read-only one and
// leaves no lock file behind.
func lockDir(path string) (*os.File, error) {
	d, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		d.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrDirInUse
		}
		return nil, err
	}
	return d, nil
}
