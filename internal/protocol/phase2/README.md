# Phase 2 — Authenticated Request Validation

Validates **each** redaction request on its own before it may join a batch. A request that
passes is represented by an Authenticated Validation Commitment (AVC), which binds the
request, the proposed change, the policy and the finalized state it was checked against.

| | |
|---|---|
| Who runs it | Requester `AU` (Step 1), the VPS (Steps 1–4), committee members (spot checks in Step 4) |
| Input | Request for transaction `T_i`, replacement content `(m_i', ρ_i')`, latest finalized PBN state |
| Output | Validated request `VR_i` and evidence `VE_i`, held by every committee member |

## Step 1 — Request construction and authentication (`step1_request.go`)
1. `AU` picks fresh `ρ_i'` and computes `D_i' = H(m_i' ‖ ρ_i')` (`eq:new-content-commit`).
2. Request `R_i = (ID_AU, TID_i, op_i, D_i', e, ts_i^R, n_i^R)` (`eq:req`), signed as
   `σ_i^R = Sign_{sk_AU}(H(R_i))` (`eq:req-sign`).
3. The VPS accepts only if:
   - the signature verifies (`eq:req-verify`);
   - epoch `e` is valid;
   - `ts_cur − W_R ≤ ts_i^R ≤ ts_cur + δ_clk`;
   - the nonce `n_i^R` is new (nonces are kept for `W_R + δ_clk`).
4. Request id: `RID_i = H(ID_AU ‖ TID_i ‖ n_i^R ‖ H(R_i))` (`eq:rid`).
5. `AU` sends `(m_i', ρ_i')` over a confidential channel; the VPS rejects unless
   `H(m_i' ‖ ρ_i') = D_i'`, then stages the payload under `RID_i` until the request is
   finalized or rejected.

## Step 2 — Authenticated state and policy validation (`step2_validation.go`)
1. Resolve `TID_i` against the latest finalized state:
   `S_i = (I_i, D_i, b, pos_i, MR_b, v_b, e_i)` (`eq:tx-state`).
2. Rebuild `L_i = H(I_i ‖ D_i)` and check `Merkle.Verify(MR_b, L_i, pos_i, MP_i) = 1`
   (`eq:state-check`); confirm `(MR_b, CH_b, r_b, v_b, e_i)` is the latest finalized state of `b`.
3. Check the recorded fields hash to `I_i`, fetch policy `(PID_i, pv_i)`, and check
   `CP_i = H(PID_i ‖ pv_i ‖ H(P_i))` (`eq:policy-check`) and that `op_i` is permitted.
4. Private-attribute policies would use a PQZK proof (`eq:zk-statement`, `eq:zk-verify`).
   *Prototype (D2):* all policies are evaluated directly, so `h_i^PQ = H(NO-PQZK)`.

## Step 3 — Authenticated Validation Commitment (`step3_avc.go`)
1. `AVC_i = H(RID_i ‖ H(R_i) ‖ I_i ‖ D_i ‖ D_i' ‖ PID_i ‖ pv_i ‖ CP_i ‖ b ‖ pos_i ‖ MR_b ‖ v_b ‖ e_i ‖ e ‖ h_i^PQ)`
   (`eq:avc`).
2. VPS attestation: `α_i = Sign_{sk_V}(H(RID_i ‖ AVC_i ‖ e))` (`eq:avc-attestation`).
3. Validated request: `VR_i = (RID_i, AVC_i, b, pos_i, MR_b, v_b, e_i, e, α_i)`
   (`eq:validated-request`).

## Step 4 — Admission to batch authorization (`step4_admission.go`)
1. Only validated requests enter the queue `Q_e`.
2. The VPS records evidence `VE_i = (R_i, σ_i^R, I_i, D_i, PID_i, pv_i, π_i^PQ, cred_i, AVC_i, α_i)`
   (`eq:validation-evidence`) and sends `VR_i` and `VE_i` to **every** committee member.
3. **Spot checks** (run during Phase 3):
   - After a snapshot is proposed, each member samples a fraction `p` of its requests using
     its own private randomness.
   - For each sampled request, the member repeats all Phase 2 checks from `VE_i`.
   - On any failure it refuses to sign and broadcasts `VE_i` as evidence of VPS misbehaviour.
   - Members approve only after the spot-check window `Δ_S` (Phase 3 Step 4).
   - An invalid request is blocked with probability at least `1 − (1 − p)^{n_h}`, and is
     otherwise attributable to the VPS through `α_i`.
