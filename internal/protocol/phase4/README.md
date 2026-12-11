# Phase 4 — BAC-Bound Coalesced Post-Quantum Redaction

Executes the authorized requests, combining all changes to the same transaction batch into
**one** Merkle-root transition and **one** distributed PQCH adaptation.

| | |
|---|---|
| Who runs it | An executor (any committee member, e.g. the round coordinator — not trusted for correctness), every committee member (verification and shares), the PBN and its sidecars (lock, finalization), every node (payload replacement) |
| Input | `A_r` from Phase 3, latest finalized batch states |
| Output | New states `S_b'` for every affected batch, execution bindings `EB_i`, replaced payloads |

## Step 1 — Execution admission (`step1_admission.go`)
For every `VR_i` in `B_r`, the executor:
1. verifies `BAC_r` and the membership proof (`eq:batch-membership`);
2. re-checks leaf freshness (`eq:freshness-gate`), `e = e_cur` and `ID_AU ∉ RL` against the
   **latest** finalized state of the target batch;
3. checks the staged payload: `H(m_i' ‖ ρ_i') = D_i'`.

A request whose target leaf changed is rejected and must be revalidated; requests on other
leaves of an updated batch stay executable. The result is the executable set `X_r`.

## Step 2 — Target-local coalescing (`step2_coalescing.go`)
1. Partition by batch: `X_{r,b} = {VR_i ∈ X_r : b_i = b}`, for `b ∈ Ω_r` (`eq:partition`).
2. New leaves: `L_i' = H(I_i ‖ D_i')`, with `I_i` unchanged (`eq:newleaf`).
3. One multi-leaf update per batch: `MR_b' = Merkle.Update(MR_b, L_b, L_b', MP_b^multi)`
   (`eq:coalesced`).
4. Change set: `Δ_{r,b} = H(CHG ‖ BID_r ‖ b ‖ (RID_i ‖ pos_i ‖ D_i ‖ D_i') ordered by pos_i)`
   (`eq:changeset`).

## Step 3 — BAC-bound PQCH adaptation (`step3_adaptation.go`)
1. Transition commitment:
   `C_{r,b}^T = H(TRANS ‖ BID_r ‖ b ‖ v_b ‖ MR_b ‖ MR_b' ‖ R_r^A ‖ Δ_{r,b})`
   (`eq:transition-commit`). The lock of Step 4 is taken before any share is requested.
2. Before contributing, each member checks independently:
   1. `BAC_r` is valid;
   2. every tuple in `Δ_{r,b}` belongs to a request with a valid membership proof, matches its
      recomputed `AVC_i`, and passes the Step 1 checks;
   3. recomputing the Merkle update from those tuples gives exactly `MR_b'`.
3. Share, for `M_b' = H(ST ‖ b ‖ MR_b' ‖ v_b + 1)`:
   `δ_{r,b,k} = PQCH.PartAdapt(td_{e,k}, M_b, r_b, M_b')` (`eq:partadapt`), signed as
   `τ_{r,b,k} = Sign_{sk_Ck}(H(SHARE ‖ C^T ‖ δ))` (`eq:share-sign`), and submitted to the PBN
   under the lock.
4. A share is accepted only if it passes share verification (property iv) and its `τ` is valid
   from a distinct current member. A bad share is kept, with its `τ`, as evidence.
5. Any party with `t` accepted shares computes `r_b' = PQCH.Combine(…)` (`eq:combine`) and
   accepts only if `Hash(M_b, r_b) = Hash(M_b', r_b') = CH_b` (`eq:pqch-correct`).

## Step 4 — Locked atomic finalization (`step4_finalization.go`)
1. **Lock.** The executor records `(b, v_b, C_{r,b}^T)` on the PBN; it is accepted only if
   `v_b = v_b^cur` and batch `b` has no active lock. Members share only for the locked `C^T`.
2. **Rebase.** If the lock is taken or the version has moved on:
   - re-check freshness, epoch and revocation against the latest state;
   - recompute `MR_b'`, `Δ_{r,b}` and `C^T`;
   - no new BAC is needed;
   - requests whose own leaf changed go back for revalidation.
3. **Finalize** (anyone may submit). The PBN checks:
   - the lock is held for `(b, v_b)`;
   - `BAC_r` is valid;
   - `C^T` recomputes correctly;
   - `eq:pqch-correct` holds;
   - every staged payload matches;
   - `v_b = v_b^cur`.

   It then writes `S_b' = (b, MR_b', CH_b, r_b', v_b + 1, e)` (`eq:new-batch-state`).
4. **Expiry.** A lock expires after its timeout only if fewer than `t` verified shares were
   recorded; otherwise anyone can finish finalization.
5. Binding per request: `EB_i = H(RID_i ‖ AVC_i ‖ BID_r ‖ C^T ‖ v_b ‖ v_b + 1)`
   (`eq:execution-binding`).
6. Every node replaces `(m_i, ρ_i)` by `(m_i', ρ_i')` in its payload store and deletes the old
   content and randomness.
7. Result: `N_PQCH = |Ω_r| ≤ m_r^exec` adaptations per round (`eq:adapt-count`); distinct
   batches can be processed in parallel.

*Prototype:* the checks the EVM cannot run (ML-DSA, SHA3-256, `C^T`, share verification,
`eq:pqch-correct`, payloads) are done by the validator sidecars, and the contract accepts
`finalize`/`expire` only with quorum attestations (plan §2.1, decision D6).
