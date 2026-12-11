package attacks

import (
	"errors"
	"sync"
	"testing"

	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/roles"
)

// countingPeer counts the share requests a member receives; a faulty one refuses them.
type countingPeer struct {
	roles.Peer
	mu     *sync.Mutex
	calls  map[uint64]int // member k -> Contribute calls
	k      uint64
	faulty bool
}

var errFaulty = errors.New("faulty member: no share")

func (p countingPeer) Contribute(out wire.AuthOutput, t wire.Transition) error {
	p.mu.Lock()
	p.calls[p.k]++
	p.mu.Unlock()
	if p.faulty {
		return errFaulty
	}
	return p.Peer.Contribute(out, t)
}

func counting(faulty uint64) (func([]roles.Peer) []roles.Peer, func() map[uint64]int) {
	var mu sync.Mutex
	calls := map[uint64]int{}
	wrap := func(ps []roles.Peer) []roles.Peer {
		out := make([]roles.Peer, len(ps))
		for i, p := range ps {
			k := uint64(i + 1)
			out[i] = countingPeer{Peer: p, mu: &mu, calls: calls, k: k, faulty: k == faulty}
		}
		return out
	}
	get := func() map[uint64]int {
		mu.Lock()
		defer mu.Unlock()
		c := map[uint64]int{}
		for k, v := range calls {
			c[k] = v
		}
		return c
	}
	return wrap, get
}

func total(c map[uint64]int) int {
	n := 0
	for _, v := range c {
		n += v
	}
	return n
}

// TestSharesStopAtT: with every member honest, the coordinator asks exactly t members for a
// share per transition (decision of 2026-12-11), starting with itself.
func TestSharesStopAtT(t *testing.T) {
	cfg := testCfg(4, 3, 0)
	wrap, calls := counting(0)
	f := newFixtureWith(t, cfg, 2, 8, wrap)
	f.submit(0, f.tids[0][1], "a")
	f.submit(0, f.tids[1][2], "b")
	res, err := f.c.Round()
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Executed) != 2 || res.Adaptations != 2 {
		t.Fatalf("executed %d, adaptations %d", len(res.Executed), res.Adaptations)
	}
	c := calls()
	if total(c) != cfg.T*res.Adaptations {
		t.Fatalf("%d share requests for %d transitions; want t = %d each (%v)", total(c), res.Adaptations, cfg.T, c)
	}
}

// TestFaultyMemberReplaced: a member that does not deliver its share is replaced by the next
// one, and the redaction still finalizes with t shares.
func TestFaultyMemberReplaced(t *testing.T) {
	cfg := testCfg(4, 3, 0)
	for faulty := uint64(1); faulty <= uint64(cfg.N); faulty++ {
		wrap, calls := counting(faulty)
		f := newFixtureWith(t, cfg, 1, 8, wrap)
		f.submit(0, f.tids[0][1], "a")
		res, err := f.c.Round()
		if err != nil {
			t.Fatalf("faulty member %d: %v", faulty, err)
		}
		if len(res.Executed) != 1 {
			t.Fatalf("faulty member %d: executed %d", faulty, len(res.Executed))
		}
		c := calls()
		want := cfg.T
		if c[faulty] > 0 { // the faulty member was among those asked first
			want++
		}
		if total(c) != want {
			t.Fatalf("faulty member %d: %d share requests, want %d (%v)", faulty, total(c), want, c)
		}
	}
}
