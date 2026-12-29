// Phase 3, Step 2 — Freshness-Gated Authorization Snapshot.
//
// Paper: eq:phase3-avc-check, eq:avc, eq:freshness-gate, eq:authsnapshot

package phase3

import (
	"bytes"
	"errors"
	"slices"

	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/protocol/phase2"
	"authpq-redac/internal/protocol/wire"
)

var (
	ErrAttestation = errors.New("phase3: VPS attestation invalid")
	ErrAVC         = errors.New("phase3: AVC does not recompute")
	ErrStale       = errors.New("phase3: target leaf changed (freshness gate)")
	// ErrAhead: the request was validated against a later batch version than this member's
	// view at h (its ledger replica is behind the VPS's). It is not stale: it stays queued
	// until the replica catches up (finding 49).
	ErrAhead    = errors.New("phase3: request validated against a later state than this view")
	ErrEpoch    = errors.New("phase3: epoch is not current")
	ErrRevoked  = errors.New("phase3: requester revoked")
	ErrSnapshot = errors.New("phase3: malformed snapshot")
)

// CheckCandidate is the per-request check every member runs at height h:
// the attestation (eq:phase3-avc-check), AVC_i recomputed with CP_i from the registry
// (eq:avc), leaf freshness (eq:freshness-gate), e = e_cur and ID_AU ∉ RL.
func CheckCandidate(l ledger.Ledger, vpsPK sig.PublicKey, v wire.Validated, h uint64) error {
	if !phase2.VerifyAttestation(vpsPK, v.VR) {
		return ErrAttestation
	}
	cp, ok := l.PolicyCommit(v.VE.PID, v.VE.PV)
	if !ok || phase2.AVCOf(v, cp) != v.VR.AVC || v.VR.RID != v.VE.SR.R.RID() {
		return ErrAVC
	}
	if err := Fresh(l, v, h); err != nil {
		return err
	}
	if v.VR.E != l.Epoch().E {
		return ErrEpoch
	}
	if l.RevokedAt(v.VE.SR.R.AU, h) {
		return ErrRevoked
	}
	return nil
}

// Fresh is the leaf freshness gate (eq:freshness-gate):
// Merkle.Verify(MR_b^cur, H(I_i ‖ D_i), pos_i, MP_i^cur) = 1 at height h.
func Fresh(l ledger.Ledger, v wire.Validated, h uint64) error {
	st, err := l.BatchAt(v.VR.B, h)
	if err != nil {
		return err
	}
	if v.VR.V > st.V {
		return ErrAhead
	}
	p, _, err := l.Prove(v.VR.B, []int{int(v.VR.Pos)}, h)
	if err != nil {
		return err
	}
	if !merkle.Verify(st.MR, p, []wire.Digest{wire.Leaf(v.VE.I, v.VE.D)}) {
		return ErrStale
	}
	return nil
}

func older(a, b wire.Validated) int {
	if c := cmpInt(a.VE.SR.R.TS, b.VE.SR.R.TS); c != 0 {
		return c
	}
	return bytes.Compare(a.VR.RID[:], b.VR.RID[:])
}

func cmpInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Select applies the selection rule: one request per TID (earliest ts_i^R, ties by RID), the
// m oldest of those, ordered by RID (eq:authsnapshot). The rest stay queued.
func Select(eligible []wire.Validated, m int) []wire.Validated {
	c := slices.Clone(eligible)
	slices.SortFunc(c, older)
	seen := map[string]bool{}
	var out []wire.Validated
	for _, v := range c {
		if len(out) == m {
			break
		}
		if tid := v.VE.SR.R.TID; !seen[tid] {
			seen[tid] = true
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b wire.Validated) int { return bytes.Compare(a.VR.RID[:], b.VR.RID[:]) })
	return out
}

// ProposeSnapshot is the coordinator's proposal at height h: it keeps the candidates that pass
// CheckCandidate, applies Select and returns B_r. Failing candidates are returned separately.
func ProposeSnapshot(l ledger.Ledger, vpsPK sig.PublicKey, e, r, h uint64, pending []wire.Validated, m int) (wire.Snapshot, []wire.Validated, []wire.Digest) {
	var ok []wire.Validated
	var bad []wire.Digest
	for _, v := range pending {
		switch err := CheckCandidate(l, vpsPK, v, h); {
		case err == nil:
			ok = append(ok, v)
		case errors.Is(err, ErrAhead): // not yet visible here: neither proposed nor sent back
		default:
			bad = append(bad, v.VR.RID)
		}
	}
	sel := Select(ok, m)
	snap := wire.Snapshot{E: e, Round: r, H: h, Items: make([]wire.VR, len(sel))}
	for i, v := range sel {
		snap.Items[i] = v.VR
	}
	return snap, sel, bad
}

// CheckSnapshot is a member's check of a proposal: it must hold every request (VR_i and VE_i
// from Phase 2), the snapshot must be ordered by RID with one request per TID, and every
// request must pass CheckCandidate at h_r.
func CheckSnapshot(l ledger.Ledger, vpsPK sig.PublicKey, snap wire.Snapshot, held func(wire.Digest) (wire.Validated, bool)) ([]wire.Validated, error) {
	if snap.E != l.Epoch().E {
		return nil, ErrEpoch
	}
	if len(snap.Items) == 0 || snap.H > l.Height() {
		return nil, ErrSnapshot
	}
	tids := map[string]bool{}
	out := make([]wire.Validated, len(snap.Items))
	for i, vr := range snap.Items {
		if i > 0 && bytes.Compare(snap.Items[i-1].RID[:], vr.RID[:]) >= 0 {
			return nil, ErrSnapshot
		}
		v, ok := held(vr.RID)
		if !ok || !sameVR(v.VR, vr) {
			return nil, ErrSnapshot
		}
		if tid := v.VE.SR.R.TID; tids[tid] {
			return nil, ErrSnapshot
		} else {
			tids[tid] = true
		}
		if err := CheckCandidate(l, vpsPK, v, snap.H); err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func sameVR(a, b wire.VR) bool {
	return a.RID == b.RID && a.AVC == b.AVC && a.B == b.B && a.Pos == b.Pos && a.MR == b.MR &&
		a.V == b.V && a.Ei == b.Ei && a.E == b.E && bytes.Equal(a.Alpha, b.Alpha)
}
