# Phase 3 — Authenticated Adaptive Batch Authorization

Turns individually validated requests into **one** committee decision over an exact,
canonically ordered set. Batch membership never replaces a request's own eligibility.

| | |
|---|---|
| Who runs it | The round's coordinator `C_{(r mod n)+1}` (rotating) and every committee member |
| Input | `VR_i` and `VE_i` at every member (from Phase 2) |
| Output | `A_r = (B_r, BAC_r, {μ_{i,r}})` to Phase 4 |

## Step 1 — Workload-adaptive batch formation (`step1_batch_formation.go`)
1. Round `r` is coordinated by `C_{(r mod n)+1}`; every member keeps its own copy of the queue.
2. A request is **overdue** at height `h_r` if `ts(h_r) − ts_i^R > T_max`; every member forwards
   overdue requests it holds to the current coordinator (`Member.ForwardOverdue`: it offers
   the RIDs and sends only the requests the coordinator lacks).
3. **Anti-censorship rule.** A member refuses a snapshot that:
   - includes a non-overdue request while omitting an overdue eligible request the member
     forwarded at least `δ_net` before the proposal; or
   - holds fewer than `min(B_max, o_r)` requests while `o_r` such requests are eligible.

   Every member applies it in `Member.Review`, to the requests it forwarded itself. "Before the
   proposal" is measured from `ts(h_r)`, which the proposal cannot precede, and a request on a
   batch in flight counts only from when that batch is free again.
4. Batch size, from the arrival-rate estimate `λ̂_r` over window `W_λ` and queue length `q_r`:
   - `m̂_r = min{B_max, max(B_min, ⌈λ̂_r · T_max⌉)}` (`eq:batchtarget`);
   - if `q_r ≥ B_min`: `m_r = min{q_r, m̂_r}` (`eq:batchsize`), raised to at least
     `min(B_max, o_r)` when overdue requests exist;
   - if `q_r < B_min`: wait for more requests, or until the oldest reaches `T_max`.

## Step 2 — Freshness-gated authorization snapshot (`step2_snapshot.go`)
1. The coordinator fixes `h_r` (latest finalized height) and proposes the snapshot with it.
   Every member checks against the state at `h_r`, so honest members decide identically. A
   member refuses an `h_r` that a later height replaced more than `T_max` ago
   (`CheckReference`; prototype rule, not in the paper).
2. Each member, for each candidate:
   - verifies the VPS attestation `α_i` (`eq:phase3-avc-check`);
   - recomputes `AVC_i` from `VR_i` and `VE_i`, taking `CP_i` from the PBN registry (`eq:avc`);
   - checks **leaf freshness**:
     `Merkle.Verify(MR_b^cur, H(I_i ‖ D_i), pos_i, MP_i^cur) = 1` (`eq:freshness-gate`). Other
     leaves of the batch may have changed; only this leaf must not have;
   - checks `e = e_cur` and `ID_AU ∉ RL`.
3. Selection:
   - one request per `TID_i`, the earliest `ts_i^R` (ties by `RID_i`); the rest stay queued;
   - if more than `m_r` remain, take the `m_r` oldest;
   - order the selection by `RID_i` → `B_r = (VR_1, …, VR_{m_r})` (`eq:authsnapshot`).

## Step 3 — Exact-membership batch commitment (`step3_commitment.go`)
1. Leaf per request: `η_i = H(AUTH ‖ RID_i ‖ AVC_i ‖ α_i)` (`eq:batchleaf`).
2. `R_r^A = Merkle.Root(η_1, …, η_{m_r})` (`eq:authroot`).
3. `BID_r = H(BID ‖ e ‖ r ‖ h_r ‖ m_r ‖ R_r^A)` (`eq:bid`).
4. `C_r^A = H(BATCH-AUTH ‖ BID_r ‖ e ‖ m_r ‖ R_r^A)` (`eq:batchcommit`).

## Step 4 — t-of-n batch authorization (`step4_bac.go`)
1. A member signs `σ_{r,k}^A = Sign_{sk_Ck}(C_r^A)` (`eq:committee-sign`) only if all its
   checks passed **and** the spot-check window `Δ_S` has closed without valid evidence.
2. Authorization needs at least `t` distinct valid signatures (`eq:threshold-condition`):
   `BAC_r = (BID_r, e, m_r, R_r^A, {σ_{r,k}^A})` (`eq:bac`). These are individual ML-DSA
   signatures, not a threshold signature.
3. Each request gets a membership proof `μ_{i,r}^A` under `R_r^A` (`eq:batch-membership`).
4. If evidence against a request arrives, the snapshot cannot reach `t` approvals; the next
   coordinator drops that request and re-proposes the rest.

## Step 5 — Authorization-to-execution handoff (`step5_handoff.go`)
1. Output `A_r = (B_r, BAC_r, {μ_{i,r}^A})` (`eq:auth-output`).
2. A BAC does not by itself make a request executable: Phase 4 re-checks the leaf, the epoch
   and revocation, because the ledger may have changed since authorization.
