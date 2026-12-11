// Phase 2, Step 4 — Admission to Batch Authorization (evidence and spot checks).
//
// Paper: eq:validation-evidence

package phase2

import (
	"errors"
	"io"
	"time"

	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/wire"
)

var ErrAVC = errors.New("phase2: AVC or attestation does not match the evidence")

// Validate runs Steps 1-3 at the VPS for one request and returns (VR_i, VE_i). The payload is
// staged in every node's store only if all checks pass.
func Validate(l ledger.Ledger, vpsSK sig.PrivateKey, sr wire.SignedRequest, c payload.Content, cred wire.Credential,
	pols Policies, now time.Time, cfg config.Protocol, nc *NonceCache, stores []payload.Store) (wire.Validated, error) {
	if err := Authenticate(l, sr, now, cfg, nc); err != nil {
		return wire.Validated{}, err
	}
	if c.Commit() != sr.R.DNew {
		return wire.Validated{}, ErrPayload
	}
	ts, err := ResolveState(l, sr.R.TID, l.Height())
	if err != nil {
		return wire.Validated{}, err
	}
	cp, err := CheckPolicy(l, ts.Rec.Ctx, ts.I, pols, sr.R, cred)
	if err != nil {
		return wire.Validated{}, err
	}
	v, err := IssueAVC(vpsSK, sr, ts, cp, cred, l.Epoch().E)
	if err != nil {
		return wire.Validated{}, err
	}
	return v, StagePayload(sr, c, stores)
}

// SpotCheck is a member's re-check of one request from its evidence VE_i: request signature,
// the recorded transaction fields, policy and credential, the AVC recomputed with CP_i from
// the registry, and the VPS attestation. (Leaf freshness and revocation are checked for every
// request in Phase 3.) A failure is evidence of VPS misbehaviour, attributable through α_i.
func SpotCheck(l ledger.Ledger, vpsPK sig.PublicKey, pols Policies, v wire.Validated, h uint64) error {
	if err := VerifyRequestSig(l, v.VE.SR); err != nil {
		return err
	}
	r := v.VE.SR.R
	rec, err := l.TxAt(r.TID, h)
	if err != nil {
		return err
	}
	if rec.B != v.VR.B || rec.Pos != v.VR.Pos || v.VR.RID != r.RID() || v.VR.E != r.E {
		return ErrAVC
	}
	cp, err := CheckPolicy(l, rec.Ctx, v.VE.I, pols, r, v.VE.Cred)
	if err != nil {
		return err
	}
	if v.VE.PID != rec.Ctx.PID || v.VE.PV != rec.Ctx.PV || v.VE.HPQ != wire.NoPQZK() {
		return ErrAVC
	}
	if a := AVCOf(v, cp); a != v.VR.AVC || a != v.VE.AVC || !VerifyAttestation(vpsPK, v.VR) {
		return ErrAVC
	}
	return nil
}

// Sample picks each of m items independently with probability p, using the member's private
// randomness (drawn after the snapshot is fixed).
func Sample(m int, p float64, rnd io.Reader) ([]int, error) {
	var out []int
	buf := make([]byte, sampleBytes)
	for i := range m {
		if _, err := io.ReadFull(rnd, buf); err != nil {
			return nil, err
		}
		if uniform01(buf) < p {
			out = append(out, i)
		}
	}
	return out, nil
}
