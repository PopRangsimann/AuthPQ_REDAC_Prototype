package payload

import (
	"errors"
	"sync"

	"authpq-redac/internal/protocol/wire"
)

// Content is an opening (m, ρ) of a content commitment D = H(m ‖ ρ).
type Content struct{ M, Rho []byte }

// Commit returns H(m ‖ ρ).
func (c Content) Commit() wire.Digest { return wire.ContentCommit(c.M, c.Rho) }

var (
	ErrMissing  = errors.New("payload: not found")
	ErrMismatch = errors.New("payload: content does not match its commitment")
)

// Store is one node's payload store: current content by TID and staged replacements by RID.
type Store interface {
	Put(tid string, c Content) error
	// PutAll stores many contents at once (one write, one disk sync): the data owner's
	// anchoring of a whole batch (Phase 1 Step 4), which is setup, not measured.
	PutAll(items []Item) error
	Get(tid string) (Content, bool)
	Stage(rid wire.Digest, c Content) error
	Staged(rid wire.Digest) (Content, bool)
	// Unstage deletes the staged copies of rids (requests sent back for revalidation), in one
	// write: one call per round, not one per request (plan §9.1 M8).
	Unstage(rids ...wire.Digest)
	// Replace installs the content staged under rid as the content of tid, after checking it
	// opens dNew, and deletes the old content and the staged copy (paper Phase 4 Step 4).
	Replace(tid string, rid wire.Digest, dNew wire.Digest) error
}

// Memory is an in-memory Store (M3). The bbolt store of M5 implements the same interface.
type Memory struct {
	mu     sync.Mutex
	cur    map[string]Content
	staged map[wire.Digest]Content
}

// NewMemory returns an empty store.
func NewMemory() *Memory {
	return &Memory{cur: map[string]Content{}, staged: map[wire.Digest]Content{}}
}

func clone(c Content) Content {
	return Content{M: append([]byte(nil), c.M...), Rho: append([]byte(nil), c.Rho...)}
}

// Item is one transaction's content, for PutAll.
type Item struct {
	TID string
	C   Content
}

func (s *Memory) PutAll(items []Item) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, it := range items {
		s.cur[it.TID] = clone(it.C)
	}
	return nil
}

func (s *Memory) Put(tid string, c Content) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cur[tid] = clone(c)
	return nil
}

func (s *Memory) Get(tid string) (Content, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cur[tid]
	return c, ok
}

func (s *Memory) Stage(rid wire.Digest, c Content) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.staged[rid] = clone(c)
	return nil
}

func (s *Memory) Staged(rid wire.Digest) (Content, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.staged[rid]
	return c, ok
}

func (s *Memory) Unstage(rids ...wire.Digest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rid := range rids {
		wipe(s.staged[rid])
		delete(s.staged, rid)
	}
}

func (s *Memory) Replace(tid string, rid wire.Digest, dNew wire.Digest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.staged[rid]
	if !ok {
		return ErrMissing
	}
	if c.Commit() != dNew {
		return ErrMismatch
	}
	wipe(s.cur[tid]) // delete the old content and randomness
	s.cur[tid] = c
	delete(s.staged, rid)
	return nil
}

// wipe overwrites a content's bytes before it is dropped.
func wipe(c Content) {
	clear(c.M)
	clear(c.Rho)
}
