package storage

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestIncompleteFrameIsNotCleanEOF(t *testing.T) {
	for _, b := range [][]byte{{1}, {1, 0, 0, 0, 1}} {
		if _, err := NewTLVDecoder(bytes.NewReader(b)).Decode(); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("%v: %v", b, err)
		}
	}
}

func TestDeletedBucketHandles(t *testing.T) {
	store, err := OpenKVStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	err = store.Update(func(tx *Tx) error {
		key := []byte("x")
		old, err := tx.CreateBucket(key)
		if err != nil {
			return err
		}
		child, err := old.CreateBucket(key)
		if err != nil {
			return err
		}
		if err = tx.DeleteBucket(key); err != nil {
			return err
		}
		fresh, err := tx.CreateBucket(key)
		if err != nil {
			return err
		}
		for _, stale := range []*KVBucket{old, child} {
			if err := stale.Put(key, key); !errors.Is(err, ErrBucketNotFound) {
				t.Errorf("stale handle accepted put: %v", err)
			}
		}
		return fresh.Put(key, key)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestZoneMetadataKeyReserved(t *testing.T) {
	zs, done := newTestZoneStore(t)
	defer done()
	m := ZoneMeta{Origin: "x.", DefaultTTL: 42}
	if err := zs.SaveZone("x.", m, nil); err != nil {
		t.Fatal(err)
	}
	if zs.SaveRecords("x.", "_meta", nil) == nil {
		t.Error("allowed deleting zone metadata")
	}
	if zs.SaveZone("x.", m, map[string][]StoredRecord{"_meta": {}}) == nil {
		t.Error("allowed overwriting zone metadata")
	}
	if got, _, err := zs.LoadZone("x."); err != nil || got != m {
		t.Errorf("metadata = %+v, %v", got, err)
	}
}
