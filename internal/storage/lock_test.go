package storage

import (
	"errors"
	"path/filepath"
	"testing"
)

// Two processes on one data directory lost each other's zones (F992).
func TestLockDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	first, err := LockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first == nil {
		t.Skip("no directory locks here")
	}
	if _, err := LockDir(dir); !errors.Is(err, ErrDirInUse) {
		t.Errorf("second lock\n EXPECTED %v\n ACTUAL   %v", ErrDirInUse, err)
	}
	if other, err := LockDir(t.TempDir()); err != nil || other == nil {
		t.Errorf("another directory: %v %v", other, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := LockDir(dir)
	if err != nil {
		t.Fatalf("after the first one ended: %v", err)
	}
	if err := again.Close(); err != nil {
		t.Error(err)
	}
}
