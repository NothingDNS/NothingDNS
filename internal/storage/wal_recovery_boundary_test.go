package storage

import (
	"errors"
	"os"
	"testing"
)

func TestCompactRejectsOversizedCheckpoint(t *testing.T) {
	w, err := OpenWAL(t.TempDir(), WALOptions{MaxSegmentSize: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	before := w.Stats()
	if err := w.Compact(make([]byte, 64-WALHeaderSize+1)); !errors.Is(err, ErrEntryTooLarge) || w.Stats() != before {
		t.Fatalf("oversized checkpoint: err=%v stats=%+v, want ErrEntryTooLarge and %+v", err, w.Stats(), before)
	}
}

func TestCompactClosedFullSegment(t *testing.T) {
	w, err := OpenWAL(t.TempDir(), WALOptions{MaxSegmentSize: 64})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Append(EntryTypePut, make([]byte, 64-WALHeaderSize)); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	before := w.Stats()
	if err = w.Compact(nil); !errors.Is(err, ErrWALClosed) || w.Stats() != before {
		t.Fatalf("closed checkpoint: err=%v stats=%+v, want ErrWALClosed and %+v", err, w.Stats(), before)
	}
}

func TestAppendAfterTornBatchCommit(t *testing.T) {
	for _, size := range []int64{64, 24, 17} {
		dir := t.TempDir()
		open := func() *WAL {
			w, err := OpenWAL(dir, WALOptions{MaxSegmentSize: size})
			if err != nil {
				t.Fatal(err)
			}
			return w
		}
		w := open()
		if err := w.AppendBatch([]WALEntry{{Type: EntryTypePut, Data: []byte("batch")}}); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		// Simulate a crash one byte before the commit marker was complete.
		if err := os.Truncate(w.active.Path, w.active.size-1); err != nil {
			t.Fatal(err)
		}
		w = open()
		if _, err := w.Append(EntryTypePut, []byte("later")); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		w = open()
		entries, err := w.ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || string(entries[0].Data) != "later" {
			t.Errorf("segment size %d: recovered %v, want only later", size, entries)
		}
	}
}

func TestWALReaderTruncateConsumedPrefix(t *testing.T) {
	w, err := OpenWAL(t.TempDir(), WALOptions{MaxSegmentSize: WALHeaderSize + 1})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	appendRecord := func(b byte) {
		t.Helper()
		if _, err := w.Append(EntryTypePut, []byte{b}); err != nil {
			t.Fatal(err)
		}
	}
	for _, b := range []byte("ABCD") {
		appendRecord(b)
	}
	r := w.NewReader()
	defer r.Close()
	read := func(want string) {
		t.Helper()
		entry, err := r.Next()
		if err != nil {
			t.Fatalf("reading %s: %v", want, err)
		}
		if string(entry.Data) != want {
			t.Fatalf("got %q, want %q", entry.Data, want)
		}
	}
	read("A")
	read("B")
	// Remove only A, which the reader has already closed.
	if err := w.Truncate(0); err != nil {
		t.Fatal(err)
	}
	read("C")
	appendRecord('E')
	read("D")
	read("E")
}
