package sidecar

import (
	"authpq-redac/internal/baseline"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase4"
	"authpq-redac/internal/protocol/wire"
)

// Verifier implements ledger.Verifier with the protocol's own check functions, against this
// node's payload store. The in-memory ledger calls it directly (M3); in M4 each validator's
// sidecar runs it and signs an attestation.
type Verifier struct {
	S      *pqch.Scheme
	Staged payload.Store
	TxCH   *baseline.TxHashes // per-transaction chameleon hashes (baselines); nil computes them
}

func (v Verifier) CheckShare(ep ledger.Epoch, lk ledger.Lock, _ wire.BatchState, anc wire.Anchored, sh wire.Share) error {
	return phase4.CheckShare(v.S, ep, lk, anc, sh)
}

func (v Verifier) CheckFinalize(ep ledger.Epoch, lk ledger.Lock, st wire.BatchState, _ wire.Anchored, req ledger.FinalizeRequest) error {
	return phase4.CheckFinalize(v.S, ep, lk, st, req, v.Staged)
}

// CheckUpdate checks a baseline redaction (docs/baselines.md, rule 6).
func (v Verifier) CheckUpdate(us ledger.UpdateState, req ledger.UpdateRequest) error {
	return baseline.CheckUpdate(v.S, v.TxCH, us, req, v.Staged)
}

var (
	_ ledger.Verifier       = Verifier{}
	_ ledger.UpdateVerifier = Verifier{}
)
