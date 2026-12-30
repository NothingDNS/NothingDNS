package storage

import (
	"errors"
	"testing"
)

func TestWALSegmentMarkerLimit(t *testing.T) {
	w, err := OpenWAL(t.TempDir(), WALOptions{MaxSegmentSize: WALHeaderSize + 7})
	if err != nil {
		t.Fatal(err)
	}
	before := w.Stats()
	err = w.AppendBatch([]WALEntry{{Type: EntryTypePut, Data: []byte{1}}})
	if !errors.Is(err, ErrEntryTooLarge) || before != w.Stats() {
		t.Errorf("oversized begin marker must leave WAL unchanged, got %v", err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if err = w.Truncate(0); !errors.Is(err, ErrWALClosed) {
		t.Errorf("truncate after close: %v", err)
	}
}
