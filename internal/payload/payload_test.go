package payload

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"authpq-redac/internal/protocol/wire"
)

// stores returns one store of each kind.
func stores(t *testing.T) map[string]Store {
	b, err := OpenBolt(filepath.Join(t.TempDir(), "payload.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := b.Err(); err != nil {
			t.Error(err)
		}
		b.Close()
	})
	return map[string]Store{"memory": NewMemory(), "bolt": b}
}

func TestStoreSemantics(t *testing.T) {
	old := Content{M: []byte("old content"), Rho: []byte("old ρ")}
	nw := Content{M: []byte("new content"), Rho: []byte("new ρ")}
	other := Content{M: []byte("other"), Rho: []byte("ρ")}
	var rid, rid2 wire.Digest
	rid[0], rid2[0] = 1, 2
	for name, s := range stores(t) {
		if err := s.Put("tx", old); err != nil {
			t.Fatal(err)
		}
		if c, ok := s.Get("tx"); !ok || !bytes.Equal(c.M, old.M) || !bytes.Equal(c.Rho, old.Rho) {
			t.Fatalf("%s: get after put", name)
		}
		if _, ok := s.Get("absent"); ok {
			t.Fatalf("%s: absent entry found", name)
		}
		if err := s.Replace("tx", rid, nw.Commit()); !errors.Is(err, ErrMissing) {
			t.Fatalf("%s: replace without staging: %v", name, err)
		}
		_ = s.Stage(rid, nw)
		if err := s.Replace("tx", rid, other.Commit()); !errors.Is(err, ErrMismatch) {
			t.Fatalf("%s: replace with the wrong commitment: %v", name, err)
		}
		if err := s.Replace("tx", rid, nw.Commit()); err != nil {
			t.Fatalf("%s: replace: %v", name, err)
		}
		if c, _ := s.Get("tx"); !bytes.Equal(c.M, nw.M) || !bytes.Equal(c.Rho, nw.Rho) {
			t.Fatalf("%s: not replaced", name)
		}
		if _, ok := s.Staged(rid); ok {
			t.Fatalf("%s: staged copy kept after replacement", name)
		}
		_ = s.Stage(rid2, other)
		s.Unstage(rid2)
		if _, ok := s.Staged(rid2); ok {
			t.Fatalf("%s: unstage did not delete", name)
		}
	}
}

func TestBoltPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "payload.db")
	b, err := OpenBolt(path)
	if err != nil {
		t.Fatal(err)
	}
	c := Content{M: []byte("kept across restarts"), Rho: []byte{}}
	if err := b.Put("tx", c); err != nil {
		t.Fatal(err)
	}
	b.Close()
	b, err = OpenBolt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if got, ok := b.Get("tx"); !ok || !bytes.Equal(got.M, c.M) {
		t.Fatal("content lost after reopening")
	}
}
