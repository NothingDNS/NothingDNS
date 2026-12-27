//go:build !windows && (!unix || solaris || aix || illumos)

package storage

import (
	"errors"
	"os"
)

func lockDir(string) (*os.File, error) { return nil, errors.ErrUnsupported }
