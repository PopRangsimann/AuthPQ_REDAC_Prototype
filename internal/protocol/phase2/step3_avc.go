// Phase 2, Step 3 — Authenticated Validation Commitment.
//
// Paper: eq:avc, eq:avc-attestation, eq:validated-request

package phase2

import (
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/protocol/wire"
)

// AVCOf recomputes AVC_i (eq:avc) from VR_i and VE_i with CP_i taken from the registry.
func AVCOf(v wire.Validated, cp wire.Digest) wire.Digest {
	r := v.VE.SR.R
	return wire.AVCInput{RID: r.RID(), HR: r.Hash(), I: v.VE.I, D: v.VE.D, DNew: r.DNew,
		PID: v.VE.PID, PV: v.VE.PV, CP: cp, B: v.VR.B, Pos: v.VR.Pos, MR: v.VR.MR, V: v.VR.V,
		Ei: v.VR.Ei, E: v.VR.E, HPQ: v.VE.HPQ}.AVC()
}

// IssueAVC computes AVC_i, the VPS attestation α_i (eq:avc-attestation), VR_i
// (eq:validated-request) and VE_i (eq:validation-evidence).
func IssueAVC(vpsSK sig.PrivateKey, sr wire.SignedRequest, ts TxState, cp wire.Digest, cred wire.Credential, e uint64) (wire.Validated, error) {
	v := wire.Validated{
		VR: wire.VR{RID: sr.R.RID(), B: ts.Rec.B, Pos: ts.Rec.Pos, MR: ts.St.MR, V: ts.St.V, Ei: ts.St.E, E: e},
		VE: wire.VE{SR: sr, I: ts.I, D: ts.Rec.D, PID: ts.Rec.Ctx.PID, PV: ts.Rec.Ctx.PV, HPQ: wire.NoPQZK(), Cred: cred},
	}
	avc := AVCOf(v, cp)
	m := wire.AttestationMessage(v.VR.RID, avc, e)
	alpha, err := sig.Sign(vpsSK, m[:])
	if err != nil {
		return wire.Validated{}, err
	}
	v.VR.AVC, v.VR.Alpha = avc, alpha
	v.VE.AVC, v.VE.Alpha = avc, alpha
	return v, nil
}

// VerifyAttestation checks α_i (eq:phase3-avc-check uses the same test).
func VerifyAttestation(vpsPK sig.PublicKey, vr wire.VR) bool {
	m := wire.AttestationMessage(vr.RID, vr.AVC, vr.E)
	return sig.Verify(vpsPK, m[:], vr.Alpha)
}
