package wire

import (
	"slices"
	"strings"

	"authpq-redac/internal/crypto/hash"
	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/crypto/pqch"
)

// Digest is a SHA3-256 value.
type Digest = hash.Digest

func s(v string) []byte  { return []byte(v) }
func u(v uint64) []byte  { return hash.U64(v) }
func i64(v int64) []byte { return hash.U64(uint64(v)) }

// ---------------------------------------------------------------- Phase 1

// Attr is one requester attribute or policy condition (key = value).
type Attr struct{ Key, Value string }

func attrsBytes(a []Attr) [][]byte {
	c := slices.Clone(a)
	slices.SortFunc(c, func(x, y Attr) int {
		if k := strings.Compare(x.Key, y.Key); k != 0 {
			return k
		}
		return strings.Compare(x.Value, y.Value)
	})
	out := make([][]byte, 0, len(c)<<1)
	for _, v := range c {
		out = append(out, s(v.Key), s(v.Value))
	}
	return out
}

// Policy is a redaction policy P_j: the requester conditions (every Require attribute must be
// held) and the permitted operations (paper Phase 1 Step 2).
type Policy struct {
	PID     string
	Version uint64
	Ops     []string
	Require []Attr
}

// Body is H(P_j), over a canonical (sorted) encoding.
func (p Policy) Body() Digest {
	ops := slices.Clone(p.Ops)
	slices.Sort(ops)
	parts := [][]byte{s(p.PID), u(p.Version), u(uint64(len(ops)))}
	for _, o := range ops {
		parts = append(parts, s(o))
	}
	return hash.H(append(parts, attrsBytes(p.Require)...)...)
}

// Commit is CP_j = H(PID_j ‖ pv_j ‖ H(P_j)) (paper eq:policy-commit).
func (p Policy) Commit() Digest {
	b := p.Body()
	return hash.H(s(p.PID), u(p.Version), b[:])
}

// Permits reports whether op is permitted and the attributes satisfy every condition.
func (p Policy) Permits(op string, attrs []Attr) bool {
	if !slices.Contains(p.Ops, op) {
		return false
	}
	for _, r := range p.Require {
		if !slices.Contains(attrs, r) {
			return false
		}
	}
	return true
}

// TxContext holds the immutable fields of transaction T_i (paper Phase 1 Step 3).
type TxContext struct {
	TID      string
	Owner    string // ID_DO
	DataType string
	PID      string
	PV       uint64
	CP       Digest
	TS       int64 // ts_i, Unix nanoseconds
	Tag      Digest
}

// TagOf is Tag_i = H(TID_i ‖ n_i ‖ ts_i) (paper eq:tag).
func TagOf(tid string, n []byte, ts int64) Digest { return hash.H(s(tid), n, i64(ts)) }

// I is I_i = H(TID ‖ ID_DO ‖ DT ‖ PID ‖ pv ‖ CP ‖ ts ‖ Tag) (paper eq:immutable).
func (c TxContext) I() Digest {
	return hash.H(s(c.TID), s(c.Owner), s(c.DataType), s(c.PID), u(c.PV), c.CP[:], i64(c.TS), c.Tag[:])
}

// ContentCommit is D = H(m ‖ ρ) (paper eq:content-commit, eq:new-content-commit).
func ContentCommit(m, rho []byte) Digest { return hash.H(m, rho) }

// Leaf is L_i = H(I_i ‖ D_i) (paper eq:radc, eq:newleaf).
func Leaf(i, d Digest) Digest { return hash.H(i[:], d[:]) }

// StateMessage is M_b = H(ST ‖ b ‖ MR_b ‖ v_b) (paper eq:pqch-commit).
func StateMessage(b uint64, mr Digest, v uint64) Digest {
	return hash.Tagged(hash.TagST, u(b), mr[:], u(v))
}

// TxStateMessage is the message of a per-transaction chameleon hash (baselines B-Liu and B-Xue,
// docs/baselines.md): H(TX-ST ‖ I_i ‖ D_i ‖ RID). The anchored message has RID = 0; a
// redaction's message names its request, so every redaction adapts to a distinct message.
func TxStateMessage(i, d, rid Digest) Digest { return hash.Tagged(hash.TagTxST, i[:], d[:], rid[:]) }

// BatchState is S_b = (b, MR_b, CH_b, r_b, v_b, e) (paper eq:batch-state).
type BatchState struct {
	B  uint64
	MR Digest
	CH pqch.Poly
	R  pqch.Randomness
	V  uint64
	E  uint64
}

// Anchored is the opening recorded at anchoring, from which every adaptation starts
// (prototype, plan §1.1): M_b⁰ and r_b⁰.
type Anchored struct {
	M0 Digest
	R0 pqch.Randomness
}

// ---------------------------------------------------------------- Phase 2

// Request is R_i = (ID_AU, TID_i, op_i, D_i', e, ts_i^R, n_i^R) (paper eq:req).
type Request struct {
	AU    string
	TID   string
	Op    string
	DNew  Digest
	E     uint64
	TS    int64 // ts_i^R, Unix nanoseconds
	Nonce []byte
}

// Hash is H(R_i).
func (r Request) Hash() Digest {
	return hash.H(s(r.AU), s(r.TID), s(r.Op), r.DNew[:], u(r.E), i64(r.TS), r.Nonce)
}

// RID is RID_i = H(ID_AU ‖ TID_i ‖ n_i^R ‖ H(R_i)) (paper eq:rid).
func (r Request) RID() Digest {
	h := r.Hash()
	return hash.H(s(r.AU), s(r.TID), r.Nonce, h[:])
}

// SignedRequest is (R_i, σ_i^R) (paper eq:req-sign).
type SignedRequest struct {
	R   Request
	Sig []byte
}

// Credential is cred_i: the requester's attribute certificate, signed by a registered issuer
// (paper eq:validation-evidence).
type Credential struct {
	Subject string
	Attrs   []Attr
	Issuer  string
	Sig     []byte
}

// Digest is the signed content of the credential.
func (c Credential) Digest() Digest {
	return hash.H(append([][]byte{s(c.Subject), s(c.Issuer)}, attrsBytes(c.Attrs)...)...)
}

// NoPQZK is h^PQ for policies evaluated directly (decision D2): H(NO-PQZK).
func NoPQZK() Digest { return hash.Tagged(hash.TagNoPQZK) }

// AVCInput lists every field bound by AVC_i (paper eq:avc).
type AVCInput struct {
	RID, HR, I, D, DNew Digest
	PID                 string
	PV                  uint64
	CP                  Digest
	B                   uint64
	Pos                 uint64
	MR                  Digest
	V, Ei, E            uint64
	HPQ                 Digest
}

// AVC is AVC_i (paper eq:avc).
func (a AVCInput) AVC() Digest {
	return hash.H(a.RID[:], a.HR[:], a.I[:], a.D[:], a.DNew[:], s(a.PID), u(a.PV), a.CP[:],
		u(a.B), u(a.Pos), a.MR[:], u(a.V), u(a.Ei), u(a.E), a.HPQ[:])
}

// AttestationMessage is H(RID_i ‖ AVC_i ‖ e), signed by the VPS (paper eq:avc-attestation).
func AttestationMessage(rid, avc Digest, e uint64) Digest { return hash.H(rid[:], avc[:], u(e)) }

// VR is the validated request VR_i (paper eq:validated-request).
type VR struct {
	RID   Digest
	AVC   Digest
	B     uint64
	Pos   uint64
	MR    Digest
	V     uint64
	Ei    uint64
	E     uint64
	Alpha []byte
}

// VE is the validation evidence VE_i (paper eq:validation-evidence). π^PQ is H(NO-PQZK) (D2).
type VE struct {
	SR    SignedRequest
	I     Digest
	D     Digest
	PID   string
	PV    uint64
	HPQ   Digest
	Cred  Credential
	AVC   Digest
	Alpha []byte
}

// Validated is a request as every committee member holds it after Phase 2.
type Validated struct {
	VR VR
	VE VE
}

// ---------------------------------------------------------------- Phase 3

// Snapshot is the coordinator's proposal B_r at height h_r (paper eq:authsnapshot).
type Snapshot struct {
	E     uint64
	Round uint64
	H     uint64 // h_r
	Items []VR   // ordered by RID
}

// BatchLeaf is η_i = H(AUTH ‖ RID_i ‖ AVC_i ‖ α_i) (paper eq:batchleaf).
func BatchLeaf(v VR) Digest { return hash.Tagged(hash.TagAuth, v.RID[:], v.AVC[:], v.Alpha) }

// BIDOf is BID_r = H(BID ‖ e ‖ r ‖ h_r ‖ m_r ‖ R_r^A) (paper eq:bid).
func BIDOf(e, r, h, m uint64, ra Digest) Digest {
	return hash.Tagged(hash.TagBID, u(e), u(r), u(h), u(m), ra[:])
}

// AuthCommit is C_r^A = H(BATCH-AUTH ‖ BID_r ‖ e ‖ m_r ‖ R_r^A) (paper eq:batchcommit).
func AuthCommit(bid Digest, e, m uint64, ra Digest) Digest {
	return hash.Tagged(hash.TagBatchAuth, bid[:], u(e), u(m), ra[:])
}

// Approval is one member's σ_{r,k}^A (paper eq:committee-sign).
type Approval struct {
	K   uint64 // member index, 1..n
	Sig []byte
}

// BAC is BAC_r = (BID_r, e, m_r, R_r^A, {σ_{r,k}^A}) (paper eq:bac).
type BAC struct {
	BID  Digest
	E    uint64
	M    uint64
	RA   Digest
	Sigs []Approval
}

// AuthOutput is A_r = (B_r, BAC_r, {μ_{i,r}^A}) (paper eq:auth-output).
type AuthOutput struct {
	Snapshot Snapshot
	BAC      BAC
	Proofs   []merkle.Proof // Proofs[i] proves Snapshot.Items[i] under BAC.RA
}

// ---------------------------------------------------------------- Phase 4

// ChangeTuple is (RID_i ‖ pos_i ‖ D_i ‖ D_i') (paper eq:changeset).
type ChangeTuple struct {
	RID  Digest
	Pos  uint64
	D    Digest
	DNew Digest
}

// ChangeSet is Δ_{r,b} = H(CHG ‖ BID_r ‖ b ‖ tuples ordered by pos) (paper eq:changeset).
// The caller passes tuples already ordered by Pos.
func ChangeSet(bid Digest, b uint64, tuples []ChangeTuple) Digest {
	parts := [][]byte{bid[:], u(b)}
	for _, t := range tuples {
		parts = append(parts, t.RID[:], u(t.Pos), t.D[:], t.DNew[:])
	}
	return hash.Tagged(hash.TagCHG, parts...)
}

// TransitionCommit is C^T = H(TRANS ‖ BID ‖ b ‖ v_b ‖ MR_b ‖ MR_b' ‖ R^A ‖ Δ)
// (paper eq:transition-commit).
func TransitionCommit(bid Digest, b, v uint64, mr, mrNew, ra, delta Digest) Digest {
	return hash.Tagged(hash.TagTrans, bid[:], u(b), u(v), mr[:], mrNew[:], ra[:], delta[:])
}

// Transition is the executor's proposal for one batch b in round r.
type Transition struct {
	BID    Digest
	RA     Digest
	B      uint64
	V      uint64
	MR     Digest
	MRNew  Digest
	Tuples []ChangeTuple // ordered by Pos
	Delta  Digest
	CT     Digest
}

// ShareMessage is H(SHARE ‖ C^T ‖ δ), signed as τ (paper eq:share-sign).
func ShareMessage(ct Digest, partial []byte) Digest {
	return hash.Tagged(hash.TagShare, ct[:], partial)
}

// Share is (δ_{r,b,k}, τ_{r,b,k}) as submitted to the ledger.
type Share struct {
	K       uint64
	Partial pqch.Partial
	Tau     []byte
}

// ExecutionBinding is EB_i = H(RID ‖ AVC ‖ BID ‖ C^T ‖ v_b ‖ v_b + 1)
// (paper eq:execution-binding).
func ExecutionBinding(rid, avc, bid, ct Digest, v uint64) Digest {
	return hash.H(rid[:], avc[:], bid[:], ct[:], u(v), u(v+1))
}
