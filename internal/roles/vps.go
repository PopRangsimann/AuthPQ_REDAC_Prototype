package roles

import (
	"time"

	"authpq-redac/internal/clock"
	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase2"
	"authpq-redac/internal/protocol/wire"
)

// VPS is the Validation and Policy Service (Phase 2).
type VPS struct {
	ID     string
	SK     sig.PrivateKey
	PK     sig.PublicKey
	L      ledger.Ledger
	Cfg    config.Protocol
	Pols   phase2.Policies
	Stores []payload.Store // every node's payload store, for staging
	Clk    clock.Clock
	nc     *phase2.NonceCache
}

// NewVPS returns a VPS with an empty nonce cache.
func NewVPS(id string, sk sig.PrivateKey, pk sig.PublicKey, l ledger.Ledger, cfg config.Protocol, pols phase2.Policies, stores []payload.Store, clk clock.Clock) *VPS {
	return &VPS{ID: id, SK: sk, PK: pk, L: l, Cfg: cfg, Pols: pols, Stores: stores, Clk: clk, nc: phase2.NewNonceCache(cfg)}
}

// Handle validates one request (Phase 2 Steps 1-3). The caller broadcasts (VR_i, VE_i) to
// every committee member (Step 4).
func (v *VPS) Handle(sr wire.SignedRequest, c payload.Content, cred wire.Credential) (wire.Validated, time.Duration, error) {
	start := time.Now()
	out, err := phase2.Validate(v.L, v.SK, sr, c, cred, v.Pols, v.Clk.Now(), v.Cfg, v.nc, v.Stores)
	return out, time.Since(start), err
}
