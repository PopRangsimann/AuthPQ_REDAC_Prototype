package payload

import (
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"authpq-redac/internal/protocol/wire"

	bolt "go.etcd.io/bbolt"
)

// Bolt is a Store on disk (bbolt), for the sidecar processes (M5). Every write is one bbolt
// transaction, synced to disk before it returns, as a validator's store would be.
//
// Deletion is logical: a replaced or unstaged entry can no longer be read through the store,
// but bbolt is copy-on-write and does not zero freed pages, so its old bytes may remain in the
// file until the page is reused. Physical erasure is outside this prototype's guarantee
// (plan §9.1, M5); the in-memory Store does overwrite old content.
type Bolt struct {
	db *bolt.DB

	mu  sync.Mutex
	err error // first internal error from a method without an error result
}

var (
	bucketCur    = []byte("current") // TID → m ‖ ρ
	bucketStaged = []byte("staged")  // RID → m ‖ ρ
)

// boltOpenTimeout bounds waiting for another process's lock on the file.
// Source: deployment choice; each sidecar owns its file, so the lock is never contended.
const boltOpenTimeout = time.Second

// filePerm is the file mode of a new store: owner read/write.
// Source: payloads are private to the node (POSIX mode 0600).
const filePerm = 0o600

// OpenBolt opens (or creates) the store at path.
func OpenBolt(path string) (*Bolt, error) {
	db, err := bolt.Open(path, filePerm, &bolt.Options{Timeout: boltOpenTimeout})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketCur, bucketStaged} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Bolt{db: db}, nil
}

// Close closes the file.
func (s *Bolt) Close() error { return s.db.Close() }

// Err returns the first internal error met by Get, Staged or Unstage, which have no error
// result in the Store interface.
func (s *Bolt) Err() error { s.mu.Lock(); defer s.mu.Unlock(); return s.err }

func (s *Bolt) keep(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		s.err = err
	}
}

// encode stores (m, ρ) as uvarint(len m) ‖ m ‖ ρ.
func encode(c Content) []byte {
	out := binary.AppendUvarint(nil, uint64(len(c.M)))
	out = append(out, c.M...)
	return append(out, c.Rho...)
}

func decode(b []byte) (Content, error) {
	n, k := binary.Uvarint(b)
	if k <= 0 || n > uint64(len(b)-k) {
		return Content{}, errCorrupt
	}
	rest := b[k:]
	return Content{M: append([]byte(nil), rest[:n]...), Rho: append([]byte(nil), rest[n:]...)}, nil
}

var errCorrupt = errors.New("payload: corrupt entry")

func (s *Bolt) put(bucket, key []byte, c Content) error {
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucket).Put(key, encode(c)) })
}

func (s *Bolt) get(bucket, key []byte) (Content, bool) {
	var c Content
	var found bool
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucket).Get(key)
		if v == nil {
			return nil
		}
		var err error
		c, err = decode(v) // copies: v is only valid inside the transaction
		found = err == nil
		return err
	})
	s.keep(err)
	return c, found
}

func (s *Bolt) Put(tid string, c Content) error { return s.put(bucketCur, []byte(tid), c) }

func (s *Bolt) PutAll(items []Item) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketCur)
		for _, it := range items {
			if err := b.Put([]byte(it.TID), encode(it.C)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Bolt) Get(tid string) (Content, bool) { return s.get(bucketCur, []byte(tid)) }

func (s *Bolt) Stage(rid wire.Digest, c Content) error { return s.put(bucketStaged, rid[:], c) }

func (s *Bolt) Staged(rid wire.Digest) (Content, bool) { return s.get(bucketStaged, rid[:]) }

func (s *Bolt) Unstage(rids ...wire.Digest) {
	if len(rids) == 0 {
		return
	}
	s.keep(s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketStaged)
		for _, rid := range rids {
			if err := b.Delete(rid[:]); err != nil {
				return err
			}
		}
		return nil
	}))
}

// Replace checks the staged content against dNew and, in one transaction, installs it as
// tid's content and deletes the staged copy.
func (s *Bolt) Replace(tid string, rid wire.Digest, dNew wire.Digest) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		staged := tx.Bucket(bucketStaged)
		v := staged.Get(rid[:])
		if v == nil {
			return ErrMissing
		}
		c, err := decode(v)
		if err != nil {
			return err
		}
		if c.Commit() != dNew {
			return ErrMismatch
		}
		if err := tx.Bucket(bucketCur).Put([]byte(tid), encode(c)); err != nil {
			return err
		}
		return staged.Delete(rid[:])
	})
}

var _ Store = (*Bolt)(nil)
