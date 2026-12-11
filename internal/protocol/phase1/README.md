# Phase 1 — System and Commitment Initialization

Sets up the cryptographic parameters, the committee's trapdoor shares, the redaction
policies, and the authenticated transaction state that Phases 2–4 work on.

| | |
|---|---|
| Who runs it | Consortium (setup, policies), one-time dealer (`cmd/dealer`), data owners, PBN |
| Input | Security parameter λ, committee `C_e = {C_1, …, C_n}`, threshold `t`, epoch `e`, policies, transactions |
| Output | `pk_CH` and shares `td_{e,k}`; registered policies `(PID, pv, CP)`; anchored batch states `S_b` |

## Step 1 — Global and committee setup (`step1_setup.go`)
1. Public parameters `PP = (λ, H, PQSIG, PQZK, PQCH, Merkle)` (`eq:pp`).
2. Every entity that signs (requesters, VPS, committee members) gets an ML-DSA-65 key pair
   (`eq:pqsig-keygen`); public keys are registered on the PBN.
3. PQZK setup (`eq:pqzk-setup`) — **not used in the prototype** (decision D2: policies are
   evaluated directly).
4. `DistSetup(1^λ, n, t, e)` → `pk_CH` and one trapdoor share `td_{e,k}` per member
   (`eq:pqch-setup`). Run **once** by a trusted dealer, which delivers each share only to its
   member and then erases the full trapdoor and its randomness. Share-verification data
   `V_k` is published (plan §1.1).
5. **Epoch change** `e → e+1`: a set `K_e` of at least `t` current members reshares to the new
   committee (`eq:pqch-reshare`, `eq:reshare-quorum`). `pk_CH` is unchanged, so existing
   commitments stay adaptable; old shares are erased and cannot be combined with new ones.

## Step 2 — Redaction-policy registration (`step2_policy.go`)
1. Each policy `P_j` gets an identifier `PID_j` and version `pv_j`.
2. `CP_j = H(PID_j ‖ pv_j ‖ H(P_j))` (`eq:policy-commit`).
3. The PBN records `(PID_j, pv_j, CP_j)`, so later validation is bound to one exact policy
   version.

## Step 3 — Redaction-aware transaction commitment (`step3_transaction.go`)
For transaction `T_i` (id `TID_i`, owner `DO_i`, content `m_i`, data type `DT_i`, policy
`PID_i`, timestamp `ts_i`):
1. The owner picks fresh `ρ_i` and `n_i`; `Tag_i = H(TID_i ‖ n_i ‖ ts_i)` (`eq:tag`) lets the
   owner later prove ownership by revealing `n_i`.
2. Immutable context: `I_i = H(TID_i ‖ ID_DO ‖ DT_i ‖ PID_i ‖ pv_i ‖ CP_i ‖ ts_i ‖ Tag_i)`
   (`eq:immutable`).
3. Redactable content commitment: `D_i = H(m_i ‖ ρ_i)` (`eq:content-commit`).
4. Leaf: `L_i = H(I_i ‖ D_i)` (`eq:radc`).
5. The payload `(m_i, ρ_i)` goes to every node's payload store, keyed by `TID_i`; only `D_i`
   enters the leaf. A redaction later replaces `D_i` but never `I_i`.

## Step 4 — Batch commitment and blockchain anchoring (`step4_batch.go`)
1. Batch `b` with leaves `L_1 … L_N`: `MR_b = Merkle.Root(L_1, …, L_N)` (`eq:merkle-root`).
2. With fresh `r_b` and version `v_b = 0`:
   `M_b = H(ST ‖ b ‖ MR_b ‖ v_b)`, `CH_b = PQCH.Hash(pk_CH, M_b, r_b)` (`eq:pqch-commit`).
3. State `S_b = (b, MR_b, CH_b, r_b, v_b, e)` (`eq:batch-state`) is finalized by the PBN.
4. Blocks are hash-linked through `CH_b`, not `MR_b`; `(MR_b, r_b, v_b)` is the batch's mutable
   state. Anyone checks consistency with `PQCH.Hash(pk_CH, M_b, r_b) = CH_b`.
5. The PBN keeps the index `TID_i → (b, pos_i)`.
6. *Prototype:* the anchored opening `(M_b⁰, r_b⁰)` is recorded, because adaptations start
   from it (plan §1.1).
