// Phase 2, Step 1 — Request Construction and Authentication.
//
// Paper: eq:new-content-commit, eq:req, eq:req-sign, eq:req-verify, eq:rid

package phase2

import (
	"errors"
	"io"
	"sync"
	"time"

	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase1"
	"authpq-redac/internal/protocol/wire"
)

var (
	ErrSignature = errors.New("phase2: request signature invalid")
	ErrEpoch     = errors.New("phase2: epoch is not current")
	ErrWindow    = errors.New("phase2: request timestamp outside [ts_cur − W_R, ts_cur + δ_clk]")
	ErrReplay    = errors.New("phase2: request nonce already seen")
	ErrPayload   = errors.New("phase2: payload does not open D'")
	ErrUnknownAU = errors.New("phase2: requester key not registered")
)

// NewContent picks fresh ρ' for new content m' (eq:new-content-commit: D' = H(m' ‖ ρ')).
func NewContent(m []byte, rnd io.Reader) (payload.Content, error) {
	rho, err := phase1.Fresh(rnd)
	if err != nil {
		return payload.Content{}, err
	}
	return payload.Content{M: m, Rho: rho}, nil
}

// BuildRequest is the requester side of eq:req and eq:req-sign.
func BuildRequest(au string, sk sig.PrivateKey, tid, op string, c payload.Content, e uint64, ts time.Time, rnd io.Reader) (wire.SignedRequest, error) {
	n, err := phase1.Fresh(rnd)
	if err != nil {
		return wire.SignedRequest{}, err
	}
	r := wire.Request{AU: au, TID: tid, Op: op, DNew: c.Commit(), E: e, TS: ts.UnixNano(), Nonce: n}
	h := r.Hash()
	sg, err := sig.Sign(sk, h[:])
	if err != nil {
		return wire.SignedRequest{}, err
	}
	return wire.SignedRequest{R: r, Sig: sg}, nil
}

// VerifyRequestSig is eq:req-verify.
func VerifyRequestSig(l ledger.Ledger, sr wire.SignedRequest) error {
	pk, ok := l.Key(sr.R.AU)
	if !ok {
		return ErrUnknownAU
	}
	h := sr.R.Hash()
	if !sig.Verify(pk, h[:], sr.Sig) {
		return ErrSignature
	}
	return nil
}

// NonceCache remembers request nonces for W_R + δ_clk, the longest time a request with that
// nonce can still pass the timestamp window. Entries expire in the order they were added
// (a queue), so each Add costs amortized constant time however many nonces are remembered.
type NonceCache struct {
	mu    sync.Mutex
	ttl   time.Duration
	seen  map[string]time.Time
	order []nonceEntry // seen's entries in the order they were added, from index head
	head  int
}

type nonceEntry struct {
	key string
	at  time.Time
}

// NewNonceCache returns a cache keeping nonces for W_R + δ_clk.
func NewNonceCache(cfg config.Protocol) *NonceCache {
	return &NonceCache{ttl: cfg.WR.D() + cfg.DeltaClk.D(), seen: map[string]time.Time{}}
}

// Add records (au, nonce) at time now; it reports false if the pair is still remembered.
func (c *NonceCache) Add(au string, nonce []byte, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.head < len(c.order) && now.Sub(c.order[c.head].at) > c.ttl {
		e := c.order[c.head]
		if t, ok := c.seen[e.key]; ok && t.Equal(e.at) {
			delete(c.seen, e.key)
		}
		c.order[c.head] = nonceEntry{}
		c.head++
	}
	if c.head > len(c.order)-c.head { // compact once the spent part outgrows the rest: amortized O(1)
		c.order = append(c.order[:0:0], c.order[c.head:]...)
		c.head = 0
	}
	k := au + "\x00" + string(nonce)
	if _, ok := c.seen[k]; ok {
		return false
	}
	c.seen[k] = now
	c.order = append(c.order, nonceEntry{k, now})
	return true
}

// Len is the number of nonces remembered.
func (c *NonceCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

// Authenticate is the VPS acceptance test of Step 1: signature, epoch, timestamp window and
// nonce freshness.
func Authenticate(l ledger.Ledger, sr wire.SignedRequest, now time.Time, cfg config.Protocol, nc *NonceCache) error {
	if err := VerifyRequestSig(l, sr); err != nil {
		return err
	}
	if sr.R.E != l.Epoch().E {
		return ErrEpoch
	}
	ts := time.Unix(0, sr.R.TS)
	if ts.Before(now.Add(-cfg.WR.D())) || ts.After(now.Add(cfg.DeltaClk.D())) {
		return ErrWindow
	}
	if !nc.Add(sr.R.AU, sr.R.Nonce, now) {
		return ErrReplay
	}
	return nil
}

// DeriveRID is eq:rid.
func DeriveRID(sr wire.SignedRequest) wire.Digest { return sr.R.RID() }

// StagePayload checks H(m' ‖ ρ') = D' and stages the payload under RID_i in every node's store.
func StagePayload(sr wire.SignedRequest, c payload.Content, stores []payload.Store) error {
	if c.Commit() != sr.R.DNew {
		return ErrPayload
	}
	rid := sr.R.RID()
	for _, s := range stores {
		if err := s.Stage(rid, c); err != nil {
			return err
		}
	}
	return nil
}
