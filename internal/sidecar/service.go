package sidecar

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"sync"

	"authpq-redac/internal/ledger"
	"authpq-redac/internal/ledger/besu"
	"authpq-redac/internal/protocol/phase4"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Service is one validator's verification sidecar on the Besu network (decision D6). It keeps
// its own replica of the chain and its own payload store, runs the checks the contract cannot,
// and signs attestations with its ECDSA key. It implements besu.Attestor.
type Service struct {
	Rep *besu.Replica
	V   Verifier // V.Staged is this node's payload store
	Key *ecdsa.PrivateKey

	mu      sync.Mutex
	payErrs []error
}

// NewService returns a sidecar over rep that replaces payloads in its store on finalization.
func NewService(rep *besu.Replica, v Verifier, key *ecdsa.PrivateKey) *Service {
	s := &Service{Rep: rep, V: v, Key: key}
	h := phase4.ReplacePayload(v.Staged)
	rep.Mem.Subscribe(func(f ledger.Finalized) {
		if err := h(f); err != nil {
			s.mu.Lock()
			s.payErrs = append(s.payErrs, err)
			s.mu.Unlock()
		}
	})
	return s
}

// PayloadErrors returns errors from payload replacement after finalization.
func (s *Service) PayloadErrors() []error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]error(nil), s.payErrs...)
}

// AttestFinalize checks a finalize request against this node's state and signs it: the
// lock, version, tuples and MR_b' (as the ledger does), then the BAC, C^T, PQCH correctness
// and staged payloads (phase4.CheckFinalize).
func (s *Service) AttestFinalize(ctx context.Context, data []byte) ([]byte, error) {
	if err := s.Rep.Sync(ctx); err != nil {
		return nil, err
	}
	req, err := besu.DecodeFinalize(s.V.S, data)
	if err != nil {
		return nil, err
	}
	t := req.T
	if err := s.Rep.Mem.CheckTransition(t); err != nil {
		return nil, err
	}
	st, anc, err := s.Rep.Mem.Batch(t.B)
	if err != nil {
		return nil, err
	}
	lk, ok := s.Rep.Mem.ActiveLock(t.B)
	if !ok {
		return nil, ledger.ErrNoLock
	}
	if err := s.V.CheckFinalize(s.Rep.Mem.Epoch(), lk, st, anc, req); err != nil {
		return nil, err
	}
	r, err := s.V.S.EncodeRandomness(req.RNew)
	if err != nil {
		return nil, err
	}
	d, err := besu.FinalizeDigest(s.Rep.R.ChainID, s.Rep.R.Addr, t.B, t.V, common.Hash(t.CT), common.Hash(t.MRNew), crypto.Keccak256Hash(r), data)
	if err != nil {
		return nil, err
	}
	return besu.Attest(s.Key, d)
}

// AttestExpire signs the release of batch b's lock if the chain's time is past its expiry and
// fewer than t valid shares are recorded.
func (s *Service) AttestExpire(ctx context.Context, b uint64) ([]byte, error) {
	if err := s.Rep.Sync(ctx); err != nil {
		return nil, err
	}
	lk, ok := s.Rep.Mem.ActiveLock(b)
	if !ok {
		return nil, ledger.ErrNoLock
	}
	if s.Rep.HeadTime().Before(lk.ExpiresAt) {
		return nil, ledger.ErrNotExpired
	}
	if len(s.Rep.Mem.Shares(b, lk.CT)) >= s.Rep.Mem.Epoch().T {
		return nil, ledger.ErrQuorumShares
	}
	d, err := besu.ExpireDigest(s.Rep.R.ChainID, s.Rep.R.Addr, b, lk.V, common.Hash(lk.CT))
	if err != nil {
		return nil, err
	}
	return besu.Attest(s.Key, d)
}

// AttestUpdate checks a baseline redaction against this node's state (as the ledger does)
// and with the verifier, and signs it (docs/baselines.md, rule 6).
func (s *Service) AttestUpdate(ctx context.Context, data []byte) ([]byte, error) {
	if err := s.Rep.Sync(ctx); err != nil {
		return nil, err
	}
	req, err := besu.DecodeUpdate(s.V.S, data)
	if err != nil {
		return nil, err
	}
	us, err := s.Rep.Mem.UpdateState(req)
	if err != nil {
		return nil, err
	}
	if err := s.V.CheckUpdate(us, req); err != nil {
		return nil, err
	}
	d, err := besu.UpdateDigest(s.V.S, s.Rep.R.ChainID, s.Rep.R.Addr, req, data)
	if err != nil {
		return nil, err
	}
	return besu.Attest(s.Key, d)
}

// Prepare computes every transaction's chameleon hash value for the per-transaction
// baselines (baseline.TxHashes), once the batches are anchored and before the measurement.
func (s *Service) Prepare(ctx context.Context) error {
	if err := s.Rep.Sync(ctx); err != nil {
		return err
	}
	if s.V.TxCH == nil {
		return errors.New("sidecar: no per-transaction hash cache")
	}
	return s.V.TxCH.Fill(s.V.S, s.Rep.Mem)
}

var _ besu.Attestor = (*Service)(nil)
