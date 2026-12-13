package ledger

import (
	"errors"
	"time"

	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/protocol/wire"
)

// Errors returned by every implementation, so callers can react the same way.
var (
	ErrUnknown      = errors.New("ledger: unknown entry")
	ErrExists       = errors.New("ledger: entry already exists")
	ErrVersion      = errors.New("ledger: version is not current")
	ErrLocked       = errors.New("ledger: batch has an active lock")
	ErrNoLock       = errors.New("ledger: no matching lock")
	ErrNotExpired   = errors.New("ledger: lock has not expired")
	ErrQuorumShares = errors.New("ledger: t verified shares recorded; finalize instead of expiring")
	ErrNotMember    = errors.New("ledger: not a current committee member")
	ErrDuplicate    = errors.New("ledger: duplicate share from member")
	ErrState        = errors.New("ledger: transition does not match the ledger state")
)

// Epoch is the committee of epoch E: member k (1..N) has signing key Members[k-1] and
// PQCH share-verification data VD[k-1]. PK is pk_CH, unchanged across epochs.
type Epoch struct {
	E       uint64
	N, T    int
	Members []sig.PublicKey
	VD      []pqch.VerifyData
	PK      pqch.PublicKey
}

// TxRecord is what the ledger holds for one transaction: its immutable fields, its
// position, and its current content commitment D_i.
type TxRecord struct {
	Ctx wire.TxContext
	B   uint64
	Pos uint64
	D   wire.Digest
}

// Lock is the record (b, v_b, C^T) of Phase 4 Step 4. It also carries MR_b', which the
// validator sidecars need to compute M_b' when verifying shares (C^T binds it, so it adds no
// freedom; prototype detail, plan §2.1).
type Lock struct {
	B         uint64
	V         uint64
	CT        wire.Digest
	MRNew     wire.Digest
	Holder    string
	ExpiresAt time.Time
}

// FinalizeRequest is what anyone submits to finalize a locked transition.
type FinalizeRequest struct {
	T    wire.Transition
	BAC  wire.BAC
	RNew pqch.Randomness // r_b'
}

// Finalized is emitted when a transition is finalized; nodes replace payloads on it.
type Finalized struct {
	B      uint64
	VNew   uint64
	CT     wire.Digest
	Tuples []wire.ChangeTuple
	TIDs   []string // TIDs[i] is the transaction at Tuples[i].Pos
}

// UpdateMode is how a baseline redaction changes a batch (docs/baselines.md, rule 6).
type UpdateMode uint8

const (
	// UpdateBatch: the chameleon hash is on the batch (B-Li, Scheme [1]); S_b becomes
	// (MR_b', r_b') at version v_b + 1, and v_b must be current.
	UpdateBatch UpdateMode = iota + 1
	// UpdateTx: the chameleon hash is on the transaction (B-Liu, Scheme [26]; B-Xue, Scheme
	// [32]); the Merkle leaf is that hash, so MR_b and r_b do not change. No version check.
	UpdateTx
)

// UpdateRequest is one baseline redaction: one change tuple in one ledger transaction, with
// no lock and no on-ledger shares.
type UpdateRequest struct {
	Mode  UpdateMode
	B     uint64
	V     uint64      // UpdateBatch: the version the update was built on
	MRNew wire.Digest // UpdateBatch: MR_b'
	Tuple wire.ChangeTuple
	RNew  pqch.Randomness     // UpdateBatch: r_b'; UpdateTx: the transaction's new randomness
	SR    *wire.SignedRequest // B-Liu: the initiator's signed request, checked by every validator
}

// UpdateState is what a validator checks a baseline redaction against: the epoch, the batch,
// its anchored opening, the transaction's record and its anchored content commitment D_i⁰.
type UpdateState struct {
	Ep  Epoch
	St  wire.BatchState
	Anc wire.Anchored
	Tx  TxRecord
	D0  wire.Digest
	// AUKey is the registered key of req.SR's requester, if the request carries one.
	AUKey   sig.PublicKey
	AUKnown bool
}

// UpdateVerifier runs the checks on a baseline redaction that a contract cannot (the
// chameleon-hash opening, the initiator's signature, the staged payload).
type UpdateVerifier interface {
	CheckUpdate(us UpdateState, req UpdateRequest) error
}

// Updater is a ledger that accepts baseline redactions.
type Updater interface {
	Update(req UpdateRequest) error
}

// Verifier runs the checks a smart contract cannot (ML-DSA, SHA3-256, C^T recomputation,
// PQCH share verification, eq:pqch-correct, staged payloads). In M4 the validator sidecars
// run it; the in-memory ledger calls it directly (plan §2.1, decision D6).
type Verifier interface {
	CheckShare(ep Epoch, lk Lock, st wire.BatchState, anc wire.Anchored, sh wire.Share) error
	CheckFinalize(ep Epoch, lk Lock, st wire.BatchState, anc wire.Anchored, req FinalizeRequest) error
}

// Ledger is the permissioned blockchain as the protocol sees it. Heights count finalized
// ledger writes; read methods taking a height answer as of that height.
type Ledger interface {
	// Registries (Phase 1).
	RegisterKey(id string, pk sig.PublicKey) error
	Key(id string) (sig.PublicKey, bool)
	RegisterPolicy(pid string, pv uint64, cp wire.Digest) error
	PolicyCommit(pid string, pv uint64) (wire.Digest, bool)
	RegisterEpoch(ep Epoch) error
	Epoch() Epoch
	Revoke(id string) error
	RevokedAt(id string, h uint64) bool

	// Batches (Phase 1 Step 4) and reads (Phases 2-4).
	Anchor(st wire.BatchState, anc wire.Anchored, txs []wire.TxContext, ds []wire.Digest) error
	Height() uint64
	BlockTime(h uint64) time.Time
	Batch(b uint64) (wire.BatchState, wire.Anchored, error)
	BatchAt(b, h uint64) (wire.BatchState, error)
	Tx(tid string) (TxRecord, error)
	TxAt(tid string, h uint64) (TxRecord, error)
	// Prove returns a multi-proof for positions idx (sorted) of batch b at height h, together
	// with the leaves at those positions.
	Prove(b uint64, idx []int, h uint64) (merkle.Proof, []wire.Digest, error)

	// Phase 4 Step 4.
	Lock(b, v uint64, ct, mrNew wire.Digest, holder string) (Lock, error)
	ActiveLock(b uint64) (Lock, bool)
	SubmitShare(b uint64, ct wire.Digest, sh wire.Share) error
	Shares(b uint64, ct wire.Digest) []wire.Share // accepted shares only
	Finalize(req FinalizeRequest) error
	Expire(b uint64) error

	// Subscribe registers a callback for finalized transitions.
	Subscribe(func(Finalized))
}
