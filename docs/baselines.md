# Baseline models (decision D5)

How each comparison scheme is rebuilt for the experiments. Each step cites the section and
printed page of the scheme's paper (`papers/`). The authors approved these models, including
every **[choice]**, on 2026-12-13; they are implemented in `internal/baseline` (see
"Implementation" at the end).

## Rules applied to every baseline

1. **Same tools.** Every baseline uses the prototype's ML-DSA-65, SHA3-256, Merkle tree, lattice
   PQCH (plan §1.1), Besu network, validator sidecars, payload stores and workload. None of
   the three papers is post-quantum, so each baseline is a post-quantum re-instantiation of its
   scheme's *procedure*, not of its algebra. The paper must say this (plan §11, item 3).
2. **The paper's own procedure.** Who talks to whom, how many parties take part, what each party
   checks, and what goes on the chain follow the scheme's paper.
3. **When a paper is silent, or a step has no post-quantum equivalent, the cheaper option is
   chosen for the baseline.** A modelling choice can then only make a baseline look faster than
   it is, never slower, so any advantage measured for AuthPQ-REDAC is a lower bound. Each such
   choice is marked **[choice]** below.
4. **Excluded from measurement, for every scheme alike:** key generation and periodic key or
   share refresh (our epoch reshare, [26]'s KeyUpt, [32]'s TimeUpdate), and anchoring the
   ledger content before a run.
5. **Same request.** Every scheme receives the same workload request: one requester, one
   transaction, new content, signed with ML-DSA-65. In every scheme the new payload is staged
   at every node's store, as in ours.
6. **Same ledger path.** Each baseline redaction is one ledger transaction (`update`), accepted
   by the contract only with the sidecar quorum's attestations (decision D6), as our finalize
   is. Baselines have no lock and no on-chain shares, because none of the three papers has them.

## B-Li: Scheme [1], Li et al., IEEE TC 2025

**What it is.** [1] fixes a flaw in Jia et al.'s decentralized chameleon hash (DCH) and keeps
Jia et al.'s redactable blockchain (§III-C, pp. 1913–1914; improved DCH §V-B, p. 1917). The
chameleon hash is on the **block header**, over (prev_hash, last_hash, m_root, acc). A
redaction replaces transactions inside one block, so the block's Merkle root changes and the
header's randomness is adapted.

**Correction to our paper.** Our Related Work (lines 162–163 of the `.md`) lists [1] among
"transaction-level" schemes. [1] is block-level: one request redacts transactions in one
block, and each block can be redacted only once (§III-C.3, p. 1914).

Per redaction request:

| # | Step in [1] | Source | Post-quantum model |
|---|---|---|---|
| 1 | A full node P receives the request, checks the signatures of tx and tx′, and checks through the RSA accumulator that the block was not redacted before | §III-C.3 step 1, p. 1914 | The requester submits to a node P (round-robin over the n nodes). P verifies the request's ML-DSA signature. **[choice]** The original transaction's signature is not re-verified, because our workload's transactions carry no owner signature. The accumulator check becomes a ledger lookup with no cryptography: RSA accumulators are not post-quantum, and this is the cheaper option |
| 2 | P computes the block's new Merkle root m_root′ and last_hash′, builds req and sends it to all other full nodes | §III-C.3 step 2 | One Merkle path update and one header hash at P; req sent to n − 1 nodes |
| 3 | Every other full node finds the block, checks it was not redacted, verifies the signatures, and returns its identity to P if it approves | §III-C.3 step 3 | Each of the n − 1 nodes verifies the request's ML-DSA signature and the ledger lookup, then answers P. **[choice]** Answers are not signed: the paper returns identities only |
| 4 | P and the t′ ≥ t approving nodes run DCH.Collision. Each computes its share η_i and **sends it to every other participant**; each participant combines all shares into r′. No participant checks the shares | §III-C.3 step 3; §V-B Collision, p. 1917 | **[choice]** The smallest set the paper allows: P plus the first t approvers, i.e. t + 1 participants. Each runs one `PartAdapt` and sends its partial to the other t participants (all-to-all), and each runs `Combine`. Shares are not checked (`CheckShare` is not called). Adaptation from the block's original opening, as in [1] (header_0, r_0) and in ours |
| 5 | P packages (addr, hash(tx′), m_root′, last_hash′, r′) into one transaction tx_req and broadcasts it. Nodes verify it with DCH.Verify, a block includes it, and every node rewrites the header | §III-C.3 steps 4–5 | One ledger `update` carrying the new root, header hash and r′. Each sidecar checks that the new opening hashes to the block's chameleon hash before attesting |

Per request, then: 1 + (n − 1) signature verifications, 1 Merkle path update, t + 1 `PartAdapt`,
t + 1 `Combine`, (t + 1)·t partial messages, 1 ledger transaction. No batching, no coalescing,
no authorization certificate.

**Q1, decided 2026-12-11: the rule is not enforced.** [1] allows **one** redaction per block,
but our workload redacts the same batch repeatedly (E3). Every request is processed in full, so
B-Li does the same work per redaction as it would on a fresh block. Enforcing the rule would
make B-Li refuse most E3 requests and do far less work, so throughput and cost could not be
compared. The paper's setup should state this.

## B-Liu: Scheme [26], Liu et al., IEEE TDSC 2026

**What it is.** An enhanced threshold chameleon hash (ETCH) with periodic share refresh. The
chameleon hash is **per transaction**: it replaces the bottom hash of the Merkle tree (§VI,
p. 3246). A redaction therefore never changes the Merkle root.

**Corrections to plan §3 (v2.1).**
- "Robust" in [26]'s title means stronger collision resistance plus periodic share refresh
  (Abstract; §V-B; §VIII). [26]'s aggregator **does not** check shares: it multiplies the
  commitments and sums the shares (§V-C Adapt steps 2 and 4, p. 3244).
- Redactors **do not** sign approvals.
- No Merkle update.

The plan's B-Liu row assumed all three and has been corrected.

Per redaction request:

| # | Step in [26] | Source | Post-quantum model |
|---|---|---|---|
| 1 | A redactor sees that TX must change and invites other redactors; at least t "reach a consensus" on TX′ | §VI Transaction Redaction, p. 3246 | In [26] a redactor starts the redaction itself and there is no requester; under rule 5 the workload's signed request goes to a redactor (round-robin). **[choice]** The paper does not specify how consensus is reached. Model: each of the t participants verifies the request's ML-DSA signature once, and the agreement messages are not signed |
| 2 | Adapt with t participants and a semi-trusted CA: round 1, each sends a commitment K_i = g^{k_i} and the CA returns K = ∏K_i and m′; round 2, each sends w_i and the CA sums them. Shares are not checked. [26] also allows running without a CA, each participant broadcasting once | §V-C Adapt steps 1–4, p. 3244 | t participants each run one `PartAdapt` and send the partial to the CA, which runs one `Combine`. **[choice]** The CA is the node of the redactor that received the request, one of the t participants; [26] describes it as a separate semi-trusted entity, and the CA-free variant needs all-to-all messages, so this is the cheapest of the three. **[choice]** The commitment round belongs to [26]'s discrete-log construction and our lattice PQCH has no such round, so it is dropped, and with it one message round trip between the participants and the CA. No `CheckShare` |
| 3 | The redacted TX′ carries (r′, w′) and keeps the initiator's signature σ_TX on h. Every node runs ETCH.Hash and DS.Verify, then replaces TX with TX′ | §VI Transaction Redaction, p. 3246 | One ledger `update` carrying the transaction's new randomness. Each validator sidecar checks the transaction's chameleon hash opening and verifies the initiator's ML-DSA signature on h before attesting |
| 4 | No Merkle update: the leaf is the chameleon hash, which does not change | §VI, p. 3246 (Fig. 3; item (3)) | None |

Per request, then: t signature verifications for agreement + 1 per validator sidecar at the
ledger, t `PartAdapt`, 1 `Combine`, t partial messages, 1 ledger transaction, no Merkle update.

Consequence for anchoring (not measured). Every transaction has its own chameleon hash value
(3,584 B) and randomness (53,248 B), anchored with the transaction. This is the price of a
per-transaction chameleon hash once it is post-quantum. It enlarges B-Liu's ledger content,
not its per-redaction work.

## B-Xue: Scheme [32], Xue et al., IEEE IoT-J 2025

**What it is.** Attribute-based, policy-hiding redaction with a chameleon hash **with an
ephemeral trapdoor**, one per transaction (§V-B CHash, p. 29575). A single transaction
redactor (TR) whose attributes satisfy the policy recovers that trapdoor by attribute-based
decryption and adapts the hash **alone** (§V-C ChCld, p. 29576). There is no redaction
committee: the attribute verification nodes (AVNs) issue attribute keys once and validate
redacted transactions as consensus nodes.

Per redaction request:

| # | Step in [32] | Source | Post-quantum model |
|---|---|---|---|
| 1 | The TR checks its attributes against the policy, recovers the ephemeral trapdoor through policy-hiding ABE decryption (pairings over the policy rows) and checks h_Trap | §V-C ChCld step 1, p. 29576 | **[choice]** No post-quantum policy-hiding ABE exists in the shared toolset. The step is modelled as a direct policy check of the TR's signed credential (one ML-DSA verification plus policy evaluation), the same simplification as decision D2(a) for our scheme. This is a **lower bound** on [32]'s cost, and the paper must say so |
| 2 | The TR computes the new randomness r̃ from its long-term chameleon hash key k_TR = (p, q) and the recovered ephemeral trapdoor (p̃, q̃) | §V-C ChCld steps 2–3, p. 29576 | One adaptation by a single holder: the lattice PQCH with t = 1 (`PartAdapt` with the whole key, then `Combine` of one partial). **[choice]** One key held by the modelled TR stands in for both k_TR and the per-transaction ephemeral trapdoor, since the ephemeral trapdoor matters only to the step-1 ABE layer that is not modelled |
| 3 | The TR runs ChVer, then broadcasts the updated tuple and TX′ to the AVNs, which run ChVer and reach consensus | §V-C ChCld step 4; §V-B ChVer, p. 29575 | One chameleon hash verification at the TR, then one ledger `update`. Each sidecar checks the opening before attesting |
| 4 | No Merkle update (per-transaction hash) | §V-B, p. 29575 | None |
| — | AttrKeyGen (attribute keys from AVNs), TimeUpdate, Delegate | §V-C, §V-D | Once per redactor or periodic: excluded (rule 4) |

Per request, then: 1 signature verification, 1 single-holder adaptation, 1 hash verification
at the TR, 1 ledger transaction, no Merkle update, no committee messages.

B-Xue is in E1 and E3 only. With no committee, it has no place in E2b.

## Ablations of AuthPQ-REDAC (no paper to check)

| ID | Model |
|---|---|
| **A-NoBatch** | The full protocol with B_min = B_max = 1: one snapshot, one BAC and one batch transition per request |
| **A-NoCoalesce** | Batched authorization as in the full protocol (one BAC per round), but the executor runs one transition (lock, shares, finalize) **per request** instead of one per touched batch |

Both are configuration switches on the same code path as the full protocol, not separate
implementations.

## Summary of per-request work

| | Request checks | PQCH adaptation | Share checks | Merkle update | Ledger txs per redaction |
|---|---|---|---|---|---|
| B-Li [1] | 1 + (n − 1) ML-DSA verify | t + 1 PartAdapt, t + 1 Combine (all-to-all) | none | yes (block root) | 1 |
| B-Liu [26] | t ML-DSA verify + 1 per validator sidecar | t PartAdapt, 1 Combine | none | none | 1 |
| B-Xue [32] | 1 ML-DSA verify (lower bound for ABE) | 1 single-holder adaptation | none | none | 1 |
| AuthPQ-REDAC | VPS check + AVC; members' spot checks (rate p); one BAC per round | per round: one transition per **touched batch** | every share (sidecars) | yes, multi-leaf, per batch | per touched batch: 1 lock + shares + 1 finalize, shared by all its requests in the round |

The last row shows the trade-off the experiments measure. AuthPQ-REDAC does more
authorization work per request (AVC, BAC, spot checks, share checks) and more ledger
transactions per transition, and recovers it by sharing one BAC and one transition among
many requests.

## Implementation (2026-12-13)

Code: `internal/baseline` (nodes and the validators' check), the contract's `updateBatch` and
`updateTx` (`contracts/BatchRegistry.sol`), `ledger.UpdateRequest`, and the sidecars'
`attest_update`. Tests: `test/attacks/baselines_test.go` (each scheme end to end, with its
chameleon-hash work per request checked against the summary table above, and forged updates
refused) on the in-memory ledger and on Besu; `test/process` `TestSweepBaselines` (each scheme as
separate programs through the runner).

Building them needed a few details the models above leave open. Each follows rule 3 (the
cheaper option for the baseline) unless marked otherwise, and is listed here for the authors'
review:

| # | Detail | Choice | Effect |
|---|---|---|---|
| I1 | B-Li: which node is P | Fixed per block: node (b mod n) + 1, which runs one block's redactions one after another. Round-robin P (as in the B-Li table) would let two nodes redact one block at once; the contract's version check would then refuse one and it would start again | **[choice]** cheaper: no conflicting attempts |
| I2 | B-Li: how many approvals P waits for | P continues with the first t approvals to arrive; the other n − t − 1 nodes still check the request | **[choice]** cheaper than waiting for all |
| I3 | Requests already overtaken | No freshness check: a redaction applies to the transaction's content when it runs, and no request is sent back. AuthPQ-REDAC's freshness gate (Phase 3) has no counterpart in the three papers | **[choice]** cheaper: no resubmissions |
| I4 | Per-transaction randomness (B-Liu, B-Xue) | Every transaction of a batch is anchored with the batch's r⁰ instead of its own (53,248 B each). Adaptation and verification do exactly the same work; only the unmeasured anchoring is smaller | Simulation shortcut: no effect on measured cost |
| I5 | Per-transaction hash values (B-Liu, B-Xue) | Nodes of these schemes hold h_tx as the Merkle leaf; the prototype's ledger does not, so each sidecar computes all of them once before the measurement (`Prepare`) | No effect on measured cost |
| I6 | B-Liu: who takes part | The receiving redactor (the CA) and the t − 1 redactors after it in node order. Two message rounds: agreement (each checks the request), then partials | As approved; the participants are fixed so no extra invitations are sent |
| I7 | B-Xue: the request's own signature | The redactor checks the credential and the policy (the stand-in for ABE decryption) but not the request's ML-DSA signature: in [32] the redactor is the requester | **[choice]** cheaper: one verification, as in the summary table |
| I8 | `updateTx` on the chain | No version check (redactions of different transactions do not conflict) and no replay protection | **[choice]** cheaper |
| I9 | E2 for the baselines | Authorization time per request = entry check + approval round (B-Li steps 1 and 3; B-Liu step 1), the counterpart of AuthPQ-REDAC's snapshot-to-BAC time per request. Staging, queueing, adaptation and the ledger write are excluded for every scheme | Same definition for all |

## Questions for the authors

- **Q1, decided 2026-12-11:** [1]'s one-redaction-per-block rule is not enforced (see B-Li).
- **Q2, decided 2026-12-11:** our scheme also stops at t shares. The executor asks t members,
  in member order starting with itself; a missing or rejected share is replaced by asking the
  next member. Implemented in `internal/cluster/coordinator.go` (`collectShares`) and tested
  (`test/attacks/shares_test.go`). The paper's Phase 4 Step 3 says "Each member submits
  (δ, τ) to the PBN" and must change (plan §11, item 6c).
- **Q3, decided 2026-12-13: approved**, including every **[choice]** item. Earlier question:
  do the models above match your reading of [1], [26] and [32], in particular the
  **[choice]** items? Rechecked against the three papers on 2026-12-13: every step and
  page reference matches; four details were corrected (B-Liu: where the request comes from, the
  CA as a marked choice and the dropped message round, the signature check per sidecar; B-Xue:
  the TR's long-term key).
- **Q4, decided 2026-12-11:** the authors edit Related Work themselves (plan §11, item 6a).
