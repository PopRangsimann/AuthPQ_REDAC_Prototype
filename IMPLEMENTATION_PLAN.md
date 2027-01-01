# AuthPQ-REDAC Prototype — Implementation Plan (v2)

Status: **implemented through M9; full EC2 sweep (M10) prepared, run with `sh infra/full.sh`**
- v1: 2026-12-10
- v2: 2026-12-11 — aligned with the latest paper (Phases 1–4 and Security Analysis as revised)
- v2.1: 2026-12-11 — two run environments: local first, reported measurements on AWS EC2

| Item | Location |
|---|---|
| Paper (master copy) | `papers/Our Scheme/AuthPQ_REDAC_ConferenceV.md` (+ `.pdf`) |
| Older copy (do not edit in parallel) | `../AuthPQ_REDAC_ConferenceV/main.md` — differs only by a template title line and one typo |
| Revision log | `../AuthPQ_REDAC_ConferenceV/REVISION_LOG.md` |
| Baseline papers | `papers/Scheme [1]/`, `papers/Scheme [26]/`, `papers/Scheme [32]/` |
| Code location | `/Users/artizz/Downloads/AuthPQ_REDAC_Prototype/` |
| Run environments | **Local:** Apple M2 (8 cores, 16 GB), Docker Desktop — development, tests, pilot runs. **AWS EC2:** all measurements reported in the paper (§2.3) |

Equations are referred to by their LaTeX labels (e.g. `eq:freshness-gate`), because printed
numbers shift when equations change.

### What changed from v1
- Phase 4 now follows the paper's **lock → signed shares recorded on the PBN → permissionless
  finalization → lock expiry** flow, instead of a single compare-and-swap update.
- Added the paper's mechanisms v1 had missed: spot-check window `Δ_S` with evidence and
  re-proposal, reference height `h_r`, rotating coordinator, overdue / anti-censorship rule,
  one-request-per-`TID` selection, payload staging and deletion, revocation at Phases 3 and 4,
  share verification (property iv), epoch resharing.
- PQCH: norm bound on `r`, adaptation from the anchored opening (so `r` does not grow with the
  number of redactions), prime `q`, share-verification data.
- Baseline B-Xue corrected: Scheme [32] has **no redaction committee**.
- Experiments reduced to the paper's **three topics (E1, E2, E3)**. The ablations and the
  spot-check cost are folded into them as extra series. The paper's predicted numbers,
  curve shapes and scheme comparisons are **not** used anywhere.
- Added a parameter register (§8), new decisions D6–D7 (§10), and a list of paper-text
  changes this plan implies (§11).

---

## 0. Ground rules

1. **Start fresh from the paper.** The Experimental Evaluation's numbers, curve shapes and
   claimed comparisons are *predictions* and are ignored. What is kept from it: the three
   experiment topics, their questions, their swept variables and their initial sweep ranges.
   The section will be rewritten from the measured results.
2. **Real cryptography only.** Every signature, hash, Merkle proof, chameleon-hash
   evaluation, adaptation share, and ledger transaction is actually computed or submitted.
   Nothing is replaced by `sleep()`, a fixed cost, or a formula.
3. **Protocol timers are not cost stand-ins.** Waits that the paper itself requires
   (`Δ_S`, `T_max`, lock timeout, block period, freshness window) are real protocol timers.
   Their values are derived (§8), never tuned to change a result.
4. **No magic numbers, no hard-coding.**
   - Every parameter lives in one config file (`config/*.yaml`), never in code.
   - Every value in the config has a written source in §8: a standard (FIPS 202, FIPS 204),
     the paper, a security estimate, a derivation, or "swept in experiment X".
   - Code contains no expected results, no thresholds tuned to make a scheme look better,
     and no special cases for one scheme.
   - Enforced automatically by `test/lint`: outside config, code may contain no numeric
     literal other than 0 and 1, except in a `const` declaration whose comment cites its
     source with `Source:`. The test suite fails otherwise.
5. **No bias between schemes.**
   - All schemes share the same crypto library, ledger, workload generator, machine,
     measurement code, and random seeds.
   - Every scheme is measured by the same harness; results are written as raw CSV first and
     plotted by a separate script.
   - Operation counters (signatures, verifications, hashes, adaptations, transactions,
     gas, bytes) are logged for every run, so timings can be cross-checked against counts.
6. **Say what the prototype does not provide.** Anything the paper assumes but the prototype
   does not implement (e.g. PQCH property iii, PQZK) is written into the paper's
   Experimental Setup, never left implicit.
7. **Reported numbers come from EC2 only.** Local runs are for development, tests and
   pilot runs. Local and EC2 results are never mixed in one figure or table, and calibration
   (§6) is redone on EC2, because saturation points depend on the hardware.
8. **Same code and images in both environments.** Only the config changes: the topology
   file (which host runs which container) and the environment-specific values in §8.

---

## 1. Technology choices

| Component | Choice | Source of parameters |
|---|---|---|
| Language | **Go 1.27** (installed) for all protocol code, baselines, sidecars, load generator, harness and run orchestration. One source tree compiles to static binaries for macOS `arm64` (local), Linux `arm64` (Graviton) and Linux `amd64` — see §1.2 | Go version pinned in `go.mod` and in the Docker build image |
| PQ signature (`PQSIG`) | **ML-DSA-65**, Cloudflare `circl` (`sign/mldsa/mldsa65`) | FIPS 204, security category 3 |
| Hash (`H`) | **SHA3-256**, Go standard library `crypto/sha3`; SHAKE256 for expanding `u(M)` into Z_q^n | FIPS 202 |
| Domain separation | Fixed ASCII tags `ST`, `AUTH`, `BID`, `BATCH-AUTH`, `CHG`, `TRANS`, `SHARE`, `NO-PQZK`, plus Merkle leaf/node prefixes | Paper; leaf/node prefixes per RFC 6962 practice |
| Merkle tree | Binary SHA3-256 tree, leaf prefix `0x00`, node prefix `0x01`; single proofs, multi-proofs, multi-leaf update | Paper (`eq:merkle-root`, `eq:state-check`, `eq:freshness-gate`, `eq:authroot`, `eq:batch-membership`, `eq:coalesced`) |
| Chameleon hash (`PQCH`) | SIS-based gadget-trapdoor construction (Micciancio–Peikert 2012 style), trapdoor Shamir-shared among the committee — details in §1.1 | Lattice-estimator script and output in `params/` |
| Secret sharing | Shamir over Z_q (q prime), Lagrange combination | Paper (`eq:pqch-setup`, `eq:pqch-reshare`, `eq:combine`) |
| PQZK | **Not used in the main runs** (decision D2) — all policies are evaluated directly, `h_i^PQ = H(NO-PQZK)` | Paper allows direct evaluation |
| Randomness | `crypto/rand` for all keys, nonces, `ρ`, `n_i`, `r_b`, spot-check sampling; a **seeded** PRNG only for workload generation (seed recorded in every result file) | — |
| Ledger | **Hyperledger Besu, QBFT**, 4 validators in Docker Compose | Besu documentation; block period derived or swept (§8) |
| Smart contract | `BatchRegistry` (Solidity) — §2.1. Compiled once with a pinned `solc` version; the ABI and bytecode are committed to the repository, so no run needs a compiler. Go bindings generated with `abigen` | Paper Phase 1 Steps 2 and 4, Phase 4 Steps 3–4 |
| Verification sidecar | One Go process per Besu validator: checks what the EVM cannot (§2.1), holds that node's payload store | Decision D6 |
| Payload store | Embedded pure-Go key–value store (`bbolt`) per validator sidecar, with a staging area keyed by `RID_i` | Paper Phase 1 Step 3, Phase 2 Step 1, Phase 4 Step 4 |
| Ledger client | `go-ethereum` `ethclient` over JSON-RPC | — |
| Messaging | Separate OS processes in Docker, TCP + CBOR | — |
| Deployment | Docker images built for both `linux/arm64` and `linux/amd64`; a topology file in `config/` maps containers to hosts (one host locally, several EC2 instances later) | §2.3 |
| Provisioning (EC2) | Scripted create and teardown (Terraform or AWS CLI), kept in `infra/`, so every EC2 run is reproducible and no instance is left running | §2.3 |
| Plots | Python 3 + matplotlib, reading raw CSV only, exporting PDF; dependencies pinned in `plots/requirements.txt`. Plots are made on the local machine from CSV files copied back from EC2 | — |

### 1.1 PQCH instantiation (how it is real) — ring version (decided 2026-12-11)

The chameleon hash is the **ring** form of the Micciancio–Peikert (2012) gadget trapdoor,
over `R_q = Z_q[x]/(x^N + 1)`, the same ring structure ML-DSA uses. It was chosen over the
plain-matrix form because the matrix form at secure parameters makes every adaptation
artificially expensive (shares of about 150 MB, tens of ms per update), which would exaggerate
the benefit of coalescing. The ring form is what a real deployment would use, so measured
savings are not inflated. Code: `internal/crypto/pqch`.

**Keys.**
- Public key `A = [1, â, b_0, …, b_{k−1}] ∈ R_q^{k+2}`, with `â` uniform.
- Trapdoor `R = (r1_j, r2_j)_{j<k}`, small polynomials (centered binomial, parameter η).
- `b_j = 2^j − (r1_j + â·r2_j)`, so that `A·[R; I] = g = (1, 2, …, 2^{k−1})`.
- `q` is prime with `q ≡ 1 (mod 2N)`, so polynomial products use the NTT; `k = ⌈log₂ q⌉`.

**Hash.** `Hash(pk_CH, M, r)` first rejects any `r ∈ R^{k+2}` with `‖r‖_∞ > β`, then
returns `A·r + u(M)`, where `u(M)` is the SHAKE256 expansion of `M` into `R_q`. The norm check
is required: without it, anyone can solve the linear equation and forge collisions.

**Adaptation from the anchored opening.** The initial opening `(M_b⁰, r_b⁰)` is recorded
when batch `b` is anchored. To move to `M_b'` (`eq:partadapt`):
- `d = G⁻¹(u(M_b⁰) − u(M_b'))`: k binary polynomials, the bits of each coefficient;
- `r_b' = r_b⁰ + [R·d ; d]`.

Then `A·r_b' + u(M_b') = A·r_b⁰ + u(M_b⁰) = CH_b`. Starting from the anchored opening keeps
`‖r_b'‖_∞` under the same bound for every version; adapting from the current `r_b` would make
`r` grow with each redaction and eventually exceed `β` on busy batches. The paper's interface
`PartAdapt(td, M_b, r_b, M_b')` is kept; the paper already states that every earlier opening
stays valid.

**Threshold adaptation.**
- Every coefficient of `R` (stored in the NTT domain) is Shamir-shared with degree `t−1`;
  member `X` holds `R_X`.
- `PartAdapt`: `δ_X = (Σ_j R1_{X,j}·d_j, Σ_j R2_{X,j}·d_j)`, two polynomials.
- `Combine` (`eq:combine`): `Σ λ_X δ_X = R·d mod q`, lifted to the centred range, then
  `r_b' = r_b⁰ + [R·d ; d]`. It accepts only if `‖r_b'‖_∞ ≤ β` and `eq:pqch-correct` holds,
  so fewer than `t` partials, or a bad partial, are rejected.

**Share verification (property iv, verifiability part).** `DistSetup` publishes, for each
member, `V_{X,j} = R1_{X,j} + â·R2_{X,j}`. A partial is accepted only if
`δ1 + â·δ2 = Σ_j V_{X,j}·d_j`. A bad partial is kept, with its signature `τ`, as evidence.

**Epochs and resharing (`eq:pqch-reshare`).** At least `t` members of `C_e` each Shamir-share
`λ_X·R_X` to `C_{e+1}` (threshold `t'`); new shares are the sums, new `V` values are published,
and `pk_CH` is unchanged. Shares are tagged with their epoch, and `Combine` rejects mixed
epochs.

**Setup.** `DistSetup` is a one-time trusted dealer. It erases `R` after sharing it.

**Parameters (M1).** `params/estimate.py`, run by `params/run_estimator.sh` with a pinned
lattice-estimator inside the SageMath image, chooses `N, q, k, η, β` by a fixed rule:
- **Target:** the estimator's own estimate for ML-DSA-65 (MLWE key recovery and MSIS strong
  unforgeability), so the chameleon hash is at least as strong as the signatures.
- **Instances:** trapdoor hiding is RLWE(N, q, CBD(η)); collision resistance is SIS over
  `A` with infinity-norm bound `2β`.
- **`β`:** a Hoeffding tail bound with failure probability `2^−T` per adaptation.
- **Choice:** among secure candidates, the smallest public key. The result is confirmed with
  the full estimator and stored in `params/pqch_params.json`, which the code reads.
  **M1 result (2026-12-11, estimator commit 67e4e7d):** N = 2048, q = 12289, k = 14, η = 1,
  β∞ = 2750. Full estimates: RLWE 2^438, SIS 2^259 (minimum over basis-shape models; GSA gives no
  finite cost and CN11 crashes inside the estimator on this instance) vs. ML-DSA-65 target
  min(MLWE 2^204, MSIS 2^202). A first run was rejected: the script treated an uncosted
  (trivially easy, 2β∞ ≥ (q−1)/2) SIS instance as secure; the script and `pqch.New` now refuse
  this, and `pqch/testdata/rejected_trivial_sis.json` is a regression test.

**Known limitation (decision D1).** The linear construction is **not key-exposure-free**:
- A published `r_b' − r_b⁰ = [R·d ; d]` reveals `R·d`, and enough adaptations reveal `R`.
- Partials `δ_X` reveal `R_X` in the same way.

So property (iii) and the privacy half of property (iv) do not hold. A construction that
satisfies them would cost at least as much, so the measured PQCH cost is a lower bound.
The adaptation counts in E3 do not depend on the construction.

### 1.2 Portability rules (same code locally and on EC2)

1. **No cgo.** Every build uses `CGO_ENABLED=0`, so binaries are static and need no C
   libraries on the host. Every dependency must be pure Go:
   - `circl` (ML-DSA-65) and `crypto/sha3` are pure Go, with optional assembly for both
     `arm64` and `amd64`.
   - `go-ethereum`'s client falls back to a pure-Go secp256k1 implementation without cgo.
   - `bbolt` for the payload store; no RocksDB or LevelDB bindings.
   - A CI check fails the build if any package needs cgo.
2. **One build, three targets.** `GOOS`/`GOARCH` cross-compilation produces
   `darwin/arm64`, `linux/arm64` and `linux/amd64` binaries. Docker images are built with
   `docker buildx` for `linux/arm64` and `linux/amd64` and run unchanged on Docker Desktop
   and on EC2.
3. **Orchestration in Go, not shell.** Starting runs, sweeps, resets, log collection and
   environment logging are Go commands. macOS ships BSD tools and Linux ships GNU tools,
   whose flags differ, so shell scripts are limited to short POSIX `sh` entry points
   inside containers.
4. **Third-party images must be multi-architecture.** Besu is used only through an official
   image tag that publishes both `arm64` and `amd64`; the tag is pinned and checked in M4.
5. **Environment-specific values live only in config.** Hostnames, the topology file,
   `δ_net`, instance types and storage paths; nothing in code distinguishes local from EC2.
6. **Linux-only features run in containers.** `tc netem` and CPU pinning run inside the
   Linux containers (Docker Desktop's VM locally, the host kernel on EC2).
7. **One-off tools stay out of the run path.** The lattice-estimator (SageMath) is run once
   in M1, in a container or on any machine; its output in `params/` is what the code reads.
   Likewise the optional PQZK micro-benchmark (D2b) would be a separate Rust binary, which
   cross-compiles to the same targets.
8. **Checked in both places.** The §7 test suite runs on `darwin/arm64` locally, inside the
   `linux/arm64` container locally, and on EC2 (M9). Cryptographic known-answer tests
   produce identical results on every target.

## 2. Mapping paper → code

Every protocol step is a function whose name matches the paper, with the equation label in
its doc comment, so a reviewer can trace code to paper.

Code is organized **one folder per phase**, `internal/protocol/phase1` … `phase4`, with one
file per paper step (`stepK_….go`) and a `README.md` describing that phase's process.
Roles (VPS, member, coordinator, executor) are the binaries in `cmd/`, which call these
phase functions.

| Paper | File: functions | Labels |
|---|---|---|
| **P1 S1** Global and committee setup | `phase1/step1_setup.go`: `GlobalSetup`, `KeyGen`, `DistSetup` (dealer), `Reshare` | `eq:pp`, `eq:pqsig-keygen`, `eq:pqch-setup`, `eq:pqch-reshare`, `eq:reshare-quorum` (`eq:pqzk-setup` not used, D2) |
| **P1 S2** Policy registration | `phase1/step2_policy.go`: `RegisterPolicy` → on-chain `(PID, pv, CP)` | `eq:policy-commit` |
| **P1 S3** Transaction commitment | `phase1/step3_transaction.go`: `CommitTransaction` (`Tag_i`, `I_i`, `D_i`, `L_i`; payload to every node) | `eq:tag`, `eq:immutable`, `eq:content-commit`, `eq:radc` |
| **P1 S4** Batch commitment and anchoring | `phase1/step4_batch.go`: `CommitBatch`, `Anchor` (`CH_b`, state, `r_b⁰`, `TID → (b, pos)` index) | `eq:merkle-root`, `eq:pqch-commit`, `eq:batch-state` |
| **P2 S1** Request and authentication | `phase2/step1_request.go`: `BuildRequest` (requester), `Authenticate` (signature, epoch, window `[ts_cur − W_R, ts_cur + δ_clk]`, nonce cache kept for `W_R + δ_clk`), `DeriveRID`, `StagePayload` (`H(m'‖ρ') = D'`) | `eq:new-content-commit`, `eq:req`, `eq:req-sign`, `eq:req-verify`, `eq:rid` |
| **P2 S2** State and policy validation | `phase2/step2_validation.go`: `ResolveState` (latest finalized `S_b`, Merkle proof), `CheckPolicy` (fields hash to `I_i`, `CP_i`, `op_i` permitted) | `eq:tx-state`, `eq:state-check`, `eq:policy-check` (`eq:zk-statement`, `eq:zk-verify` only if D2(b)) |
| **P2 S3** AVC and attestation | `phase2/step3_avc.go`: `IssueAVC` | `eq:avc`, `eq:avc-attestation`, `eq:validated-request` |
| **P2 S4** Admission and evidence | `phase2/step4_admission.go`: `RecordEvidence` (then broadcast `(VR_i, VE_i)` to all members), `SpotCheck` (member; fraction `p`, private randomness drawn after the snapshot is fixed, evidence broadcast on failure) | `eq:validation-evidence` |
| **P3 S1** Batch formation | `phase3/step1_batch_formation.go`: `CoordinatorForRound` (`C_{(r mod n)+1}`), `ArrivalRate` (window `W_λ`), `BatchSize`, `CheckCensorship` (overdue rule, `δ_net`); forwarding in `roles.Member.ForwardOverdue` | `eq:batchtarget`, `eq:batchsize` |
| **P3 S2** Freshness-gated snapshot | `phase3/step2_snapshot.go`: `ProposeSnapshot(h_r)`, `CheckSnapshot` at height `h_r` (attestation, AVC recomputed with `CP` from the registry, leaf freshness, `e = e_cur`, `ID_AU ∉ RL`, one request per `TID`, oldest first, ordered by `RID`) | `eq:phase3-avc-check`, `eq:avc`, `eq:freshness-gate`, `eq:authsnapshot` |
| **P3 S3** Exact-membership commitment | `phase3/step3_commitment.go`: `CommitAuthorization` | `eq:batchleaf`, `eq:authroot`, `eq:bid`, `eq:batchcommit` |
| **P3 S4** t-of-n BAC | `phase3/step4_bac.go`: `Approve` (only after `Δ_S` passes with no valid evidence), `BuildBAC`, `MembershipProof`; on evidence the next coordinator excludes the request and re-proposes | `eq:committee-sign`, `eq:threshold-condition`, `eq:bac`, `eq:batch-membership` |
| **P3 S5** Handoff | `phase3/step5_handoff.go`: `Output` | `eq:auth-output` |
| **P4 S1** Execution admission | `phase4/step1_admission.go`: `Admit` (BAC and membership, leaf freshness, epoch, revocation, staged payload) | `eq:batch-membership`, `eq:freshness-gate` |
| **P4 S2** Target-local coalescing | `phase4/step2_coalescing.go`: `Partition`, `Coalesce` (multi-proof update), `ChangeSet` (tuples ordered by `pos_i`) | `eq:partition`, `eq:newleaf`, `eq:coalesced`, `eq:changeset` |
| **P4 S3** BAC-bound PQCH adaptation | `phase4/step3_adaptation.go`: `TransitionCommit`, `VerifyTransition` (member; checks i–iii), `PartAdapt` (member), `SignShare`, `Combine`; uses `pqch.VerifyShare` and `ledger.SubmitShare` | `eq:transition-commit`, `eq:partadapt`, `eq:share-sign`, `eq:combine`, `eq:pqch-correct` |
| **P4 S4** Locked atomic finalization | `phase4/step4_finalization.go`: `Lock`, `Rebase` (recheck, recompute `MR_b'`, `Δ`, `C^T`), `Finalize` (anyone may submit), `Expire`, `ExecutionBinding`, `ReplacePayload` (then delete `(m, ρ)`) | `eq:new-batch-state`, `eq:execution-binding`, `eq:adapt-count` |
| Evaluation | `internal/metrics`: `FitAmortization` (E2), `AdaptCount` asserted to equal `|Ω_r|` (E3) | `eq:auth-amortization`, `eq:pqch-reduction` |

### 2.1 Ledger: what is on-chain vs. off-chain

**`BatchRegistry` contract.**
| Function | Behaviour |
|---|---|
| `registerPolicy(PID, pv, CP)` | Consortium admin; policy registry used by `eq:policy-check` and the AVC recomputation |
| `revoke(ID_AU)` | Revocation list `RL` |
| `registerEpoch(e, members, t, H(V_k)…)` | Committee addresses, ML-DSA key hashes, share-verification data hashes |
| `anchor(b, CH_b, MR_b, H(r_b⁰), e)` | `v_b = 0`; `r_b⁰` emitted as an event |
| `lock(b, v_b, C^T)` | Reverts unless `v_b = v_b_cur` and no lock is active for `b` |
| `submitShare(b, C^T, δ, τ)` | Only from a current-epoch member address, only for the locked `C^T`, one per member. `δ` and `τ` travel as calldata/event; only `H(δ‖τ)` is stored, because a share is several KB |
| `finalize(b, v_b, MR_b', r_b', C^T, …, attestations)` | Anyone may submit. Requires the lock, the version match and validator attestations (below). Writes `S_b' = (b, MR_b', CH_b, H(r_b'), v_b + 1, e)` and releases the lock |
| `expire(b)` | After the lock timeout, only with attestations that fewer than `t` *valid* shares were recorded |

**What the EVM cannot check.** ML-DSA verification, SHA3-256 (the EVM only has Keccak-256,
which differs from FIPS 202), the `C^T` and `Δ` recomputation, PQCH share verification,
`eq:pqch-correct`, and the staged-payload checks. Each validator's **verification sidecar**
runs these checks and signs an ECDSA attestation over `(b, v_b, C^T, MR_b', H(r_b'))`.
The contract accepts `finalize`/`expire` only with attestations from a QBFT quorum of
sidecars (3 of 4), verified with `ecrecover` (decision D6). This split will be stated in the
paper.

**Payload store.** Each sidecar holds its node's payload store. On a `Finalized` event it
replaces `(m_i, ρ_i)` by the staged `(m_i', ρ_i')` and deletes the old values.

### 2.2 Process layout

All processes run as Docker containers, communicating over TCP with CBOR. Message sizes and
encoding costs are therefore real. The topology file decides which host runs which
container (§2.3).

| Process | Count | Role |
|---|---|---|
| `dealer` | 1, exits after setup | `DistSetup` |
| `vps` | 1 | Phase 2 |
| `member` | n | Committee; coordinator and executor are roles that rotate among members |
| `loadgen` | 1 | Requesters and data owners; open-loop arrivals |
| `besu` | 4 | QBFT validators |
| `sidecar` | 4 | One per validator: verification and payload store |

Network latency, if added, is injected with `tc netem` (decision D4), never as a sleep in
protocol code. Locally (macOS) this works only between containers inside the Docker VM,
which is why every process runs in Docker; on EC2 (Linux) it works on the host interfaces.

### 2.3 Run environments

| | Local (now) | AWS EC2 (reported results) |
|---|---|---|
| Purpose | Development, §7 tests, pilot runs of E1–E3 at reduced scale to check the pipeline and scripts | Calibration and all measurements in the paper |
| Hosts | One Apple M2, Docker Desktop | Several instances in one region, one availability zone, one **cluster placement group** (decision D3) |
| Instances | — | Fixed-performance types only (no burstable `t*` types, whose CPU credits drift); **on-demand**, not spot, for measurement runs |
| CPU isolation | None; CPU time is logged to expose contention | Each committee member, VPS and Besu node pinned to its own vCPUs (`--cpuset-cpus`); the load generator on a separate instance |
| Clocks | One host clock | `chrony` with the Amazon Time Sync Service; measured offsets logged |
| Storage | Docker volumes | Besu data on instance storage or provisioned-IOPS EBS, fixed in config |
| Architecture | `arm64` | `arm64` (Graviton) or `amd64` (decision D8) |

Moving from local to EC2 requires no code change: build the images for the target
architecture, apply the EC2 topology file, and rerun calibration.

---

## 3. Baselines and ablations (same primitives, same harness)

Baselines are **processing models**. Each follows its scheme's authorization and redaction
pattern, instantiated with the *same* ML-DSA-65, SHA3-256, Merkle tree, lattice PQCH, Besu
network, sidecars and workload. The paper will say exactly this, including that the
baselines were re-instantiated with post-quantum primitives.

| ID | Models | Per-request operations (all real) |
|---|---|---|
| **B-Li** | [1] decentralized chameleon hash on the **block header** (Jia et al.'s structure) | node P verifies the request → all n − 1 other nodes verify it and approve (unsigned) → P + t approvers run the collision all-to-all (t + 1 `PartAdapt`, t + 1 `Combine`, no share checks) → block Merkle root updated → one ledger update per request |
| **B-Liu** | [26] threshold chameleon hash (ETCH) **per transaction** (Merkle leaf) | t redactors each verify the request → t `PartAdapt` to the aggregator, 1 `Combine`, **no share checks, no signed approvals** → **no Merkle update** → one ledger update per request (sidecars check the opening and the initiator's signature) |
| **B-Xue** | [32] attribute-based chameleon hash with ephemeral trapdoor **per transaction**, **no committee** | single redactor: policy check (ABE decryption modelled as a credential check, a lower bound) → single-holder adaptation (t = 1) → **no Merkle update** → one ledger update per request |
| **A-NoBatch** | AuthPQ-REDAC with m = 1 | full protocol, one BAC per request |
| **A-NoCoalesce** | AuthPQ-REDAC without coalescing | batch BAC, but one transition (lock, shares, finalize) per request |
| **AuthPQ-REDAC** | full protocol | as in §2 |

- Each model's operation list, checked against the original paper with page references, is in
  `docs/baselines.md` (decision D5; drafted 2026-12-11, awaiting the authors' review). The
  table above is its summary; where they differ, `docs/baselines.md` is authoritative. Rule:
  where a paper is silent, or a step has no post-quantum equivalent, the cheaper option is
  chosen for the baseline, so a measured advantage of AuthPQ-REDAC is a lower bound.
- Each baseline's ledger interaction follows its own paper. Where a paper is silent, it uses
  the same versioned `update` path as ours, without on-chain shares; this is recorded in
  `docs/baselines.md`.
- B-Xue appears in E1 and E3 only. It has no committee, so it is not part of E2b.

---

## 4. Workload generator

All values come from the config; nothing is hard-coded.

| Workload aspect | How it is generated |
|---|---|
| Ledger content | `N_batches` batches × `N_tx_per_batch` transactions, with real `m_i` of `payload_bytes` bytes; anchored before measurement starts |
| Policies | `N_policies` registered policies with permitted operations; each transaction picks one (seeded) |
| Requesters | `N_requesters` registered ML-DSA identities holding credentials that satisfy the policies |
| Request arrivals | **Open-loop** Poisson process with rate λ: send times are scheduled in advance, and latency is measured from the scheduled time |
| Target choice | Zipf over batches with skew `s` (`s = 0` is uniform), uniform leaf inside the batch |
| Conflicts | Arise naturally when two requests hit the same `TID` (not injected); counted |
| Invalid attestations | Fraction `f_bad` of requests attested by a misbehaving VPS. Default 0; used in tests (§7) and in the optional E2 spot-check series |
| Revocations | Fraction `f_rev` of requesters revoked mid-run (default 0; used in tests) |

The same seed produces the same workload for every scheme.

---

## 5. Measurement method

- **Timestamps per request:** scheduled send, VPS accepted, AVC issued, snapshot proposed,
  BAC formed, admitted for execution, lock accepted, t-th valid share recorded, finalization
  observed (Besu receipt, through a websocket block subscription rather than polling).
  End-to-end latency = finalization − scheduled send. Per-phase breakdowns come from the
  same timestamps.
- **Clocks across hosts:** end-to-end latency uses only the load generator's clock (it both
  schedules the send and observes finalization), so it needs no clock synchronization.
  On EC2, per-phase timestamps come from several hosts; they rely on `chrony`, and the
  logged clock offset is reported as their error bound.
- **CPU time per process** (from `getrusage`), as well as wall-clock time, so that CPU
  contention on one machine can be told apart from protocol cost (decision D3).
- **Bounded queues:** the admission queue is bounded (§8), and overflowing requests are
  counted as rejected. Throughput is reported up to and past the **knee**: the highest
  completed rate whose p95 latency is still stable across the measurement window.
- **Warm-up** discarded; **measurement window** fixed in config.
- **Runs:** R independent runs per point (different seeds, recorded); report the mean and a
  95% confidence interval.
- **Counters per run:** ML-DSA signs and verifies, SHA3 calls, Merkle node hashes, spot
  checks, PQCH `PartAdapt` / `VerifyShare` / `Combine` calls, adaptations, ledger
  transactions by type, gas, bytes sent, BAC size, stale rejections, rebases, lock
  conflicts, per-`TID` deferrals, re-proposals, expired locks.
- **Environment log per run:** environment (local or EC2); CPU, cores, RAM, OS, kernel, Go,
  Besu and Docker versions; locally the Docker VM allocation; on EC2 the instance types,
  AMI, region, availability zone, placement group and topology file; config hash, git commit,
  and the test log of §7.
- **Run order:** schemes and sweep points run in a randomized, interleaved order (seed
  recorded), and the ledger is reset to a fresh genesis before every run.
- **Raw data:** one CSV per run in `results/<env>/raw/` (`pilot` locally, `ec2` for reported
  results); plots are generated only from these files, into `results/<env>/figures/`.

---

## 6. Experiments (the paper's three topics)

The questions and swept variables come from the paper. The initial sweep ranges are the
paper's; a calibration run (procedure fixed in config) may add points so that every scheme
is shown across both its unsaturated and saturated region. No expected outcome is used.

All E1–E3 runs record `n`, `t`, `p`, `Δ_S`, the block period and all fixed values, so the
paper's Experimental Setup can be filled in (it currently contains `XXX` placeholders).

**Paper figures: exactly three**, one per experiment, matching the paper's Figures 2–4. Each
is one vector PDF of column width (`\columnwidth`) with **one graph comparing AuthPQ-REDAC with
B-Li, B-Liu and B-Xue** (user decision 2026-12-16: whole-system comparison, no sub-measurement
lines): Fig. 2 p95 latency against completed throughput, Fig. 3 authorization per request
against n, Fig. 4 PQCH adaptations per 1,000 redactions against s. The former two-panel
versions with ablation and `p` series are kept as `plots/figures.py e*-detail` (written to
`figures/detail/`); all other outputs are tables. Only EC2 results go into them; local
pilot runs produce the same three files under `results/pilot/` for checking.

### E1 — End-to-end scalability
| | |
|---|---|
| Question | How does the complete pipeline (validation, AVC-to-BAC authorization, coalesced state processing, PQCH adaptation, finalization) behave as the redaction workload grows? |
| Varied | Arrival rate λ; initial range 100–5,000 requests/s, refined around each scheme's knee |
| Fixed | n, t, adaptive batch sizing (`eq:batchtarget`), skew `s`, `p` — all from config |
| Schemes | AuthPQ-REDAC, B-Li, B-Liu, B-Xue; ablation series A-NoBatch and A-NoCoalesce |
| Measured | Completed redactions/s; p50 / p95 / p99 end-to-end latency; per-phase latency breakdown; knee throughput per scheme; rejection, stale, rebase and lock-conflict rates; ledger transactions per redaction; CPU use |
| Outputs | `Fig2.pdf` (paper Fig. 2): (a) throughput vs λ, (b) p95 latency vs λ, for AuthPQ-REDAC and the three baselines only (the ablations stay in `Fig2.csv`; user decision 2026-12-14). Tables (not figures): knee throughput per scheme; per-phase latency breakdown at a fixed λ |

### E2 — Batch-authorization amortization
Authorization latency is measured, as in the paper, from formation of the eligible snapshot
to availability of the BAC. Phase 2 AVC generation is excluded.

**E2a — batch size.**
| | |
|---|---|
| Varied | Authorization batch size m ∈ {1, 8, 32, 64, 128, 256} (paper). Adaptive sizing is disabled for this experiment (`B_min = B_max = m`), and this is stated |
| Fixed | n, t, `p` |
| Schemes | AuthPQ-REDAC; m = 1 is the A-NoBatch point; per-request authorization cost of B-Li and B-Liu as references |
| Measured | Per-request authorization latency, split into computation and the `Δ_S` wait; BAC size; bytes exchanged; signature and verification counts. `T_req` and `T_BAC(n, t)` of `eq:auth-amortization` are **fitted** from the measurements and reported with the fit quality |
| Extra series | Spot-check rate p ∈ {0, p_cfg, 1}, drawn as extra lines in panel (a), to show what spot-checks cost (the paper requires `p` to be stated) |

**E2b — committee size.**
| | |
|---|---|
| Varied | n ∈ {4, 7, 10, 16, 32} with t = ⌊2n/3⌋ + 1 (paper). This equals the paper's t = n − f with f = ⌊(n − 1)/3⌋ |
| Fixed | m = 64, `p` |
| Schemes | AuthPQ-REDAC, B-Li, B-Liu (the distributed baselines). B-Xue is excluded because [32] has no committee |
| Measured | Per-batch authorization latency (wall-clock and CPU time); BAC size (t ML-DSA-65 signatures); bytes exchanged |
| Hardware | EC2, each member pinned to its own vCPUs, so the curve is not distorted by CPU contention (§2.3). Locally only as a pilot up to the n the machine can hold |
| Output | `Fig3.pdf` (paper Fig. 3): (a) per-request latency vs m, (b) per-batch latency vs n |

### E3 — BAC-bound coalesced redaction
| | |
|---|---|
| Question | How much does target locality reduce PQCH adaptations and blockchain processing per redaction? |
| Varied | Zipf skew s ∈ {0, 0.4, 0.8, 1.2} of target transaction batches (paper) |
| Fixed | Executable batch m = 64 (paper); `N_batches` and `N_tx_per_batch` from §8, plus one sensitivity point at a different `N_batches` |
| Schemes | AuthPQ-REDAC; **A-NoCoalesce**, which isolates coalescing with everything else equal; B-Li, B-Liu, B-Xue |
| Measured | (a) Distributed PQCH adaptations per 1,000 finalized redactions, and the distribution of `|Ω_r| / m_exec`; (b) per-redaction processing cost **by component**: Merkle node hashes and time, PQCH `PartAdapt` / `VerifyShare` / `Combine` time, ledger transactions, gas, on-chain share bytes; per-`TID` deferrals |
| Assertion | In every round, the number of adaptations equals `|Ω_r|` (`eq:pqch-reduction`); the run aborts otherwise |
| Output | `Fig4.pdf` (paper Fig. 4): (a) adaptations per 1,000 redactions vs s, (b) per-redaction cost vs s, by component |

### Supporting table (Experimental Setup, not a separate experiment)
Micro-benchmarks of the primitives: ML-DSA-65 sign and verify; SHA3-256; Merkle single and
multi-proof update; PQCH `Hash`, `PartAdapt`, `VerifyShare`, `Combine`; one-time `DistSetup`
and `Reshare`; share and BAC sizes. This lets readers check E1–E3 timings against counters.

---

## 7. Correctness and security tests (before any measurement)

Experiments run only if all tests pass; the test log is saved with the results.

1. **Known-answer tests:** ML-DSA-65 against NIST ACVP vectors; SHA3-256 and SHAKE256
   against FIPS 202 vectors.
2. **PQCH:**
   - collision correctness (`eq:pqch-correct`)
   - `Hash` rejects `‖r‖ > β`
   - **10,000 successive adaptations of one batch stay within `β`**
   - fewer than t shares → `Combine` fails
   - shares from different epochs cannot be combined
   - `Reshare` keeps `pk_CH`, and old shares stop working
   - a tampered share fails `VerifyShare`
3. **Merkle:** single proof; a multi-proof update equals full recomputation.
4. **Protocol attacks, one test per claim.** Each must be *rejected*:

   | Group | Attacks |
   |---|---|
   | **Claim 1** — batch-authorization soundness | request inserted, removed or replaced after the BAC; fewer than t approvals; forged VPS attestation; invalid attestation caught by a spot-check, then the next coordinator excludes it and re-proposes; approval before `Δ_S` has passed |
   | **Claim 2** — authorization-to-execution binding | BAC reused for another set or root; tampered change set `Δ`; substituted `pos` / `D` / `D'`; request outside `R^A` |
   | **Claim 3** — threshold redaction | fewer than t shares; unsigned or forged share; share from a previous epoch |
   | **Freshness, replay and deletion** | replayed request (same nonce); request outside `W_R`; stale request (target leaf changed) at Phase 3 and at Phase 4; two conflicting requests on one `TID`; revoked requester at Phase 3 and at Phase 4; censoring coordinator (overdue rule); missing or mismatched staged payload; concurrent transitions (lock, rebase); lock expiry only with fewer than t valid shares; old payload deleted from every honest node after finalization |
5. **Spot-check statistics:** with `f_bad > 0` and the f compromised members never
   spot-checking (worst case), the measured blocking rate is compared with the bound
   `1 − (1 − p)^{n_h}`.

---

## 8. Parameter register

Every config value, with where its value comes from. "M1" means fixed in milestone M1 and
recorded with its justification.

| Parameter | Meaning | Source / how set |
|---|---|---|
| ML-DSA set | Signature parameters | FIPS 204, ML-DSA-65 |
| `n, m̄, q, k`, `R` distribution, `β` | PQCH lattice parameters | Lattice-estimator, ≥ category 3 (M1) |
| `n`, `t` (committee) | Committee size and threshold | E2b sweep; fixed value for E1 and E3 justified in M1; t = n − f with n ≥ 3f + 1 (paper) |
| `p` | Spot-check rate | Decision; stated in the paper; E2 series {0, p_cfg, 1} |
| `δ_net` | Message-delay bound among members | Measured p99.9 container-to-container delay plus any netem delay (D4) |
| `Δ_S` | Spot-check window | Derived: measured p99.9 spot-check time at the configured `p` and m, plus `δ_net` |
| `W_R`, `δ_clk` | Request freshness window, clock-skew bound | `δ_clk` from measured container clock offsets; `W_R` derived to cover measured end-to-end Phase 2 time (M1) |
| `B_min`, `B_max`, `T_max`, `W_λ` | Adaptive batch sizing | `B_max` = largest m in E2a; `B_min`, `T_max`, `W_λ` set by the calibration procedure in config, reported |
| Admission queue bound | Overload behaviour | Derived from `B_max` and the number of rounds within `W_R` |
| Block period | QBFT block time | Besu minimum supported by the installed version, or swept; reported |
| Lock timeout | Phase 4 Step 4 | Derived: measured p99.9 share-collection time plus block period |
| `N_batches`, `N_tx_per_batch` | Ledger shape | `N_tx_per_batch` derived from the block gas limit and the on-chain record size per transaction; `N_batches` from the measurement window; one sensitivity point |
| `payload_bytes` | Content size | Cited application value, or swept |
| `N_policies`, `N_requesters` | Workload diversity | Stated; does not affect the cryptographic cost per request |
| λ range, m set, n set, s set | Sweeps | Paper (§6), refined by calibration |
| R, warm-up, measurement window | Statistics | Until the 95% CI half-width is below a stated fraction of the mean |
| Topology file | Which container runs on which host | Local: one host. EC2: decision D3 |
| EC2 instance types, count, architecture | Hardware for reported results | Decisions D3 and D8; must hold the PQCH shares of all members placed on the instance (size from M1) |
| EC2 region / availability zone | Placement | One region and zone, cluster placement group; recorded |

---

## 9. Milestones

Build a thin end-to-end slice before the full system, so the risky parts fail early.

| # | Milestone | Output | Status |
|---|---|---|---|
| M1 | Parameters | Lattice-estimator script and PQCH parameters; `config/` skeleton with the §8 register filled in where possible | ✅ Done 2026-12-11 (PQCH parameters); §8 register still partly open |
| M2 | Crypto core | `sig`, `hash`, `merkle`, `shamir`, `pqch` (Hash with norm check, DistSetup, PartAdapt, VerifyShare, Combine, Reshare) + §7.1–7.3 tests | ✅ Done 2026-12-11 |
| M3 | Protocol on an in-memory ledger | Phases 1–4 against an in-memory ledger with the same `lock / submitShare / finalize / expire` interface; first micro-benchmark table; early E2a and E3(a) numbers to check the design | ✅ Done 2026-12-11 |
| M4 | Besu network | Docker Compose (4 QBFT validators), genesis script, `BatchRegistry` contract + tests, verification sidecars with attestations, payload stores | ✅ Done 2026-12-11, in one process (sidecars' network endpoint and persistent store move to M5) |
| M5 | Distributed protocol | Phases 1–4 as separate processes over Besu + all §7.4–7.5 tests | ✅ Done 2026-12-11 (limitations in §9.1) |
| M6 | Baselines + ablations | `docs/baselines.md` with page references; B-Li, B-Liu, B-Xue, A-NoBatch, A-NoCoalesce | ✅ Done 2026-12-13: ablations 2026-12-12; baselines B-Li, B-Liu, B-Xue built and tested on the approved models (Q3 approved 2026-12-13; implementation choices I1–I9 in `docs/baselines.md`) |
| M7 | Harness | Open-loop workload generator, metrics, CPU accounting, raw CSV, environment logging | ✅ Done 2026-12-12 (`cmd/calibrate`, `cmd/microbench` still skeletons: M10 and M11) |
| M8 | Local pilot | E1–E3 at reduced scale on the M2, to validate the pipeline, scripts and plots end to end. **Not reported** | In progress: E3 pilot clean on `731c83b` (2026-12-13); E1 and E2 pilots to rerun on the same code (§9.1, findings 32–37) |
| M9 | EC2 deployment | Multi-architecture images, `infra/` provisioning and teardown scripts, EC2 topology file, `chrony` check, §7 tests rerun on EC2 | ✅ Done 2026-12-14/15 (first sweep ran on it); 2026-12-27: one-command unattended session (`infra/full.sh`: gate with the §7 live tests on the EC2 chain, smoke gate, E1–E3, workers powered off, results copied and cluster destroyed by `infra/watch.sh`) |
| M10 | Calibration + experiments on EC2 | Calibration log; E1, E2, E3 raw results | First sweep done 2026-12-14/15 with sequential rounds (`results/ec2-run1/`, finding 47); full sweep done 2026-12-31, 200/200 runs (`results/ec2-20261231/`, finding 59) |
| M11 | Plots + paper | Figures (PDF), rewritten Experimental Evaluation, Experimental Setup without `XXX`, abstract and conclusion numbers, the §11 text changes | Not started |

### 9.1 Progress log

**M1 — Parameters (2026-12-11).** `params/run_estimator.sh` runs a pinned lattice-estimator
(commit 67e4e7d) in Docker. Result: N = 2048, q = 12289, k = 14, η = 1, β∞ = 2750; full
estimates RLWE 2^438 and SIS 2^259 against the ML-DSA-65 target of 2^202 (§1.1). Two script
faults were found and fixed before the result was accepted: an uncosted (trivially easy) SIS
instance was read as secure, and a crashing basis-shape model hid the SIS cost. Both are now
refused by the script and by `pqch.New`, with a regression test.

**M2 — Crypto core (2026-12-11).** SHA3-256/SHAKE256 and ML-DSA-65 pass the NIST ACVP vectors;
Merkle, Shamir and PQCH tests pass, including 10,000 successive adaptations of one batch
(largest coefficient 457, bound 2750). Local timings (median of 5): PQCH Hash 0.51 ms,
PartAdapt 0.60 ms, VerifyShare 0.54 ms, Combine 1.6 ms; ML-DSA-65 sign 0.30 ms, verify 0.04 ms
(`results/pilot/raw/m2_microbench_local_2026-12-11.txt`).

**M3 — Protocol on the in-memory ledger (2026-12-11).** All four phases
(`internal/protocol/phase1…4`), the in-memory ledger, the sidecar verifier, the roles and an
in-process cluster. 22 end-to-end and attack tests pass (§7.4), plus the spot-check statistics
test (§7.5: 66.2 % blocked vs. bound 65.7 %); the race detector is clean. Local pilot
(`cmd/pilot`, `config/experiments/pilot_m3.json`, `results/pilot/raw/m3_2026-12-11/`; not for
the paper): authorization ≈ 1.1 ms per batch + 0.09 ms per request at p = 0 (R² = 0.996),
0.29 ms per request at p = 1; PQCH adaptations per 1,000 redactions at s = 0 / 0.4 / 0.8 / 1.2
were 724 / 704 / 582 / 427 (100 batches) and 967 / 963 / 824 / 576 (1,000 batches). Fixed during
M3: members' approvals had been signed sequentially (inflating BAC time 2–3×), and two pilot
counters missed submissions and drops.

Findings to carry into M7:
1. In one process all members share 8 cores and one ledger lock, so review times include
   contention.
2. The in-process Merkle counter includes ledger-side hashing, so E3(b) must count ledger and
   protocol hashing separately.
3. Δ_S is a configured wait, larger than the computation it guards at every pilot m, so E2
   must report it separately.
4. At high skew the one-request-per-TID rule sends conflicting requests back for revalidation
   (up to 5.6 % at s = 1.2), so E3 must report the drop rate next to adaptations.

**M4 — Besu network (2026-12-11).** Four QBFT validators in Docker (`deploy/besu`, 1 s blocks,
free gas); `contracts/BatchRegistry.sol` (registries, epochs, anchoring, locks, on-chain shares
(D7), finalize/expire accepted only with 3-of-4 sidecar ECDSA attestations (D6)); Go client
`internal/ledger/besu` (contract wrapper with per-account nonces, canonical event codec, a chain
replica that rebuilds the ledger state from events with the same state machine as the in-memory
ledger, and the `ledger.Ledger` client); sidecar attestation service (`internal/sidecar`, own
replica and payload store per sidecar); cluster backend `internal/cluster/besunet`. All 22
end-to-end and attack tests pass on the live network as well as in memory (set
`AUTHPQ_BESU_RPC`); the contract's rule test checks an accepted and a refused case for every
rule. PQCH values are now packed at their bit width (14 bits mod q, 13 bits for r), so on-chain
sizes carry no padding: partial 7,184 B, CH 3,584 B, r 53,248 B.

Gas from the functional end-to-end run (n = 4, t = 3; not a measurement): lock ≈ 107 k,
submitShare ≈ 312 k (10.7 KB calldata), finalize ≈ 1.64 M (64 KB calldata, of which r_b' is
53 KB), anchor of 8 transactions ≈ 1.53 M. One batch transition therefore costs ≈ 3 M gas and
≈ 108 KB of calldata with all 4 members submitting shares, and takes three block intervals
(lock, shares, finalize). Fixed during M4: a decoder returned a rejected list length to its
loop (a malformed request could exhaust a sidecar's memory), now covered by a test.

Findings to carry into M5–M7:
5. r_b' (53 KB) is the largest item on the chain per transition; E3(b) must report it as its
   own component. It is a property of the PQCH, so it applies to every PQCH-based baseline.
6. A transition takes three block intervals; the executor handles the batches of a round in
   parallel, which the baselines must also be given (same harness, M6).
7. Every member submits a share although t suffice; whether members stop after t is a protocol
   choice to state in the paper (it changes on-chain bytes by n/t). **Decided 2026-12-11: members stop at t** (`collectShares`; plan §11 item 6c).

**M6, part 1: ablations (2026-12-12).** Both are switches on the full protocol's code path.
**A-NoBatch** is configuration only (B_min = B_max = 1). **A-NoCoalesce** is the new required
protocol setting `transitions` (`per_batch`, the paper, or `per_request`). It has no default, so
coalescing cannot be switched off by omission. Under `per_request` the executor runs one
transition per request, in turn on each batch. Tests check one BAC per request (A-NoBatch), one
transition per request with batch versions advancing per request (A-NoCoalesce), and that a
configuration without `transitions` is refused.

Functional comparison on Besu (n = 4, t = 3; 8 requests, 4 on each of 2 batches; not a
measurement, and the factor of 4 follows from the 4 requests per batch chosen):

| Variant | BACs | transitions | ledger writes | gas / redaction | calldata / redaction |
|---|---|---|---|---|---|
| AuthPQ-REDAC | 1 | 2 | 10 | 670 k | 24 KB |
| A-NoBatch | 8 | 8 | 40 | 2.69 M | 97 KB |
| A-NoCoalesce | 1 | 8 | 40 | 2.69 M | 97 KB |

Finding 14: A-NoBatch and A-NoCoalesce cost exactly the same on chain, because the BAC is not
written by itself, only inside each finalize. **Coalescing saves on-chain work** (gas,
calldata, ledger writes; E3). **Batching saves off-chain work** (rounds, snapshots, member
reviews and BAC signatures; E2), which shows in time and CPU, not in gas. The evaluation should
say so and report each saving in its own unit.

**M5 — Distributed protocol (2026-12-11).** Every role is its own program:
`cmd/dealer` (one-time setup: keys, PQCH DistSetup, contract deployment, registrations; writes
`deployment.json` and 0600 key files that are never overwritten), `cmd/sidecar` (one per
validator, following that validator, with an on-disk `bbolt` payload store), `cmd/member` (one
per committee member, with its own ledger account, store and round loop; the coordinator rotates
by round and announces the next round to the others), `cmd/vps`, and `cmd/smoke` (a functional
check of a running deployment). Nodes talk over TCP with length-prefixed CBOR messages
(`internal/transport`, `internal/rpc`); the coordinator reaches every member, itself included,
only through the `roles.Peer` interface. Configuration: `config/protocol/functional.json`,
`config/topology/{local,docker}.json`, `config/policies/functional.json`, every value with a
source. One multi-architecture image (`deploy/docker/Dockerfile`, `linux/arm64` and
`linux/amd64`, distroless, non-root) and `deploy/compose/stack.yml` run the whole stack in
Docker (`deploy/stack/{up,smoke,down}.sh`).

Tests: all 22 attack and end-to-end tests pass in memory, with members over TCP, and with
members over TCP on Besu. `test/process` builds the programs and runs the dealer, 4 sidecars,
4 members and the VPS as separate OS processes against Besu: 4 redactions on 2 batches are
finalized, every node's store holds the new payloads, each new opening hashes to CH_b, every
round adapts each touched batch exactly once, and every process exits cleanly. The same check
passes in Docker (`deploy/stack/smoke.sh`). Functional numbers (not measurements): the 4
redactions were finalized about 8–9 s after submission, in two rounds; executing a round took
about 3.1–4.2 s (three block intervals), proposing, reviewing and approving a few ms each.
Functional message sizes over TCP (n = 4): `member.receive` ≈ 14 KB per request (payload
staging included), `member.contribute` ≈ 22 KB per call.

Prototype limitations (state them in the paper's setup section where they matter):
8. No coordinator fail-over: if a coordinator crashes mid-round, the round is not re-proposed by
   the next member. The experiments run without crash faults; a censoring
   coordinator is refused by the members and the next one proposes (finding 55), but one that
   proposes nothing is not replaced.
9. The transport is not authenticated (a deployment would use mutual TLS). Every protocol
   decision is still signed (ML-DSA) or attested (ECDSA), so a forged message is rejected, but a
   network attacker could drop or delay messages.
10. Deleting a payload from a `bbolt` store is logical: freed pages are not zeroed on disk.
    Physical erasure (e.g. an encrypted store with per-record keys) is out of scope.
11. The policy directory is distributed in `deployment.json`; each node checks every policy's
    commitment CP against the chain before using it.
12. Arrival rates are estimated by each member from the requests it receives; rounds run one
    at a time (round r + 1 starts when round r's coordinator announces it).
13. `test/process` failed intermittently (twice: after rebuilding the image, and after the full
    attack suite on Besu). The second time its output was captured: the dealer stopped with
    "json: cannot unmarshal non-string into Go value of type hexutil.Bytes". Before every
    transaction, go-ethereum's bound contract reads the contract's code at the "pending" block
    (`eth_getCode … "pending"`), and that is the only bytes-typed reply on the dealer's path; the
    probable cause is Besu answering it with a non-string under load. 23,502 such calls on an
    idle chain returned strings only, so the cause is probable, not proven. Fix (2026-12-11):
    the client estimates gas itself against the latest block and no longer makes that call;
    reverts are still reported at estimation. Kept open until the failing sequence has passed
    repeatedly.

**M7 — Harness (2026-12-12).** Four parts:
1. *Metrics* (`internal/metrics`, `internal/rpc/metrics.go`): every node counts its operations
   (SHA3, ML-DSA sign/verify, Merkle node hashes, PQCH Hash/PartAdapt/VerifyShare/Combine, spot
   checks, rebases), its CPU time (getrusage), its RPC traffic per method and its ledger writes
   (transactions, gas, calldata per contract method), and serves them as `node.metrics`. The load
   generator reads every node at both edges of the measurement window.
2. *Workload and experiment files* (`internal/workload`, `internal/config/experiment.go`):
   seeded Poisson arrivals and Zipf targets, each aspect from its own ChaCha8 stream, so changing
   the rate does not change the targets; every experiment value needs a source; sweep points and
   the ablations' settings override the base configuration, and the resolved configuration of
   each run records which value was overridden and by what.
3. *Load generator* (`internal/harness`, `cmd/loadgen`): open loop, requests signed ahead and
   sent at their scheduled time; latency from the scheduled time (so a slow generator cannot hide
   queueing); finalization observed through the client's replica; a request made stale by
   another request's finalization of the same transaction is resubmitted, its latency still
   counted from its first scheduled time. Raw output: `requests.csv` (one row per request,
   every timestamp), `metrics.json`, `summary.json`.
4. *Run orchestrator* (`internal/orchestrate`, `cmd/runner`): plans every (point, scheme,
   repeat) in an order shuffled from the experiment seed (recorded in `plan.json`); run k of
   every scheme uses seed Seed + k (common random numbers). Each run: a fresh chain (reset
   command, then every validator must produce a block), the topology resized to the point's
   committee size (`deploy.Topology.WithMembers`, rule recorded in the source), the dealer, the
   sidecars, members and VPS as separate processes, the load generator, then every program's
   log, the coordinators' round reports (`rounds.jsonl`), the resolved configuration and the
   public `deployment.json`. Keys and payload stores stay in a temporary directory that is
   deleted. Per invocation, `env-<time>.json` records host CPU, memory, OS, Go, Docker and Besu
   versions, git commit and uncommitted changes, and SHA-256 of the experiment, parameters and
   topology files. A sweep resumes: completed runs are kept; a failed or interrupted run's files
   are kept under `.failed-<i>` and the run is repeated; the runner exits non-zero naming every
   failed run. Start-up and stop bounds moved into the topology (`start_timeout`,
   `stop_timeout`, with sources). `test/process` now starts its programs through the same code.

Tests: orchestrator unit tests (reproducible and seed-dependent shuffled order, same seed per
repeat across schemes, committee resizing without address clashes, resume) and `TestSweep`
(a two-run sweep on Besu, each run on a fresh chain, every raw file present, every window
request finalized, keys not kept, then a second invocation keeps both runs). Passed on 2026-12-12 with the
host awake, together with the other `test/process` tests; in one of its two runs the chain
record showed 1 late block (a 5 s interval) in the window, as finding 16 describes.

Findings while testing the orchestrator (2026-12-12):
15. *The host slept mid-test* (on battery, about 32 min, pmset log). Every process froze; the
    run after waking had 68 s median latency against 10 s before. Remedies: the runner holds a
    `caffeinate -i` assertion on macOS (closing the lid still sleeps the host), records the
    power source in the environment log, and compares each run's wall-clock and monotonic
    elapsed times (the monotonic clock stops during sleep): a gap above 1 s fails the run, which
    is then repeated.
16. *QBFT round changes on Docker Desktop.* The 68 s latencies came from a 37 s chain stall:
    validator 1 (the bootnode, whose port the VPS and member 1 read through) missed the commit
    messages of one block, went through round changes, and re-synced 37 s later; the other three
    kept a quorum. Probe of three fresh starts, three minutes each: each validator misses about
    two consensus messages a minute and catches up within a block (harmless); round changes,
    which stall the chain, were seen in at least one of four fresh starts and in none in the
    last probe, so they are sporadic, not a start-up phase. Consequences: (a) before each run the
    runner waits until every validator shows `ready_blocks` (10) consecutive on-time blocks and
    the heads agree, replacing "a first block exists"; (b) since no wait prevents later stalls,
    every run records its measurement window's blocks, late blocks (more than one block period
    after the parent) and longest interval in `run.json` (`chain`). A late block delays every
    request waiting on the chain, so pilot latencies must be read together with it; whether the
    stalls persist on EC2 (validators on separate hosts) is checked in M9 from the same record.

**M8 — Local pilot, part 1: calibration (2026-12-12).** The first calibration ladder
(`pilot-calibrate`, proposed scheme, 1–32 req/s) failed in half its runs and capped near
3 req/s. Each failure was traced from the raw files and the validators' logs (now saved with
every run) and fixed, with tests:
17. One failed batch discarded the round's other, finalized batches (members kept proposing
    them). Successful batches are now reported and forgotten; the failed batch's requests stay
    held.
18. A lock left by an executor that failed before t shares was never released, so its batch's
    requests were deferred forever. The executor now calls `expire` on an expired lock (sidecars
    attest fewer than t shares) and locks again (`TestAbandonedLockReleased`).
19. Gas estimation ran inside the per-account nonce lock, serializing one account's
    transactions; and receipts were polled once a second (`bind.WaitMined`), adding about half a
    block to every write. Estimation now runs before the lock; receipts are asked for after every
    block the replica applies.
20. Anchoring wrote 64 payloads × 11 stores as 704 sequential calls, each with its own disk
    sync: setup took over 5 minutes per run. Now one bulk write per store, in parallel (13–16 s).
    Setup only; the measured path is unchanged.
21. A run cut off by its time bound was recorded as valid ("0 finalized"); now an error.
22. A replica that cannot subscribe to new blocks (an HTTP endpoint) hung its callers until
    their timeout; it now fails them at once. The attack suite must use the websocket endpoint
    (README); with it, it passes in 9 minutes.
23. Besu estimates gas on the pending block by default; under load that simulation raced with
    block import ("Block with hash … not available", answered as "Internal error"). Estimation
    now targets the latest block.
24. The Δ_S wait was in no timing; round reports now carry it (`spot_wait_ns`) beside the
    propose, review, BAC, lock, shares and finalize stages.

Calibration after the fixes (n = 7, t = 5, p = 0.1, 100 batches × 64 transactions, skew 0.8,
one run per rate, 60 s window; pilot numbers, not reported):

| Offered (req/s) | 1.1 | 2.1 | 4.2 | 6.3 | 8.4 | 12.5 | 16.7 |
|---|---|---|---|---|---|---|---|
| Throughput (req/s) | 1.2 | 2.1 | 3.8 | 6.2 | 6.2 | 6.1 | 7.2 |
| p50 latency (s) | 8.0 | 8.6 | 11.9 | 13.2 | 22.4 | 47.6 | 80.2 |

Saturation ≈ 6–7 req/s; past it throughput plateaus and latency grows (no collapse). The limit
is the ledger: a coalesced update costs t + 2 = 7 transactions, and the lock, share and
finalize stages each grow with the number of batches per round (blocks of 100+ transactions,
Besu's 750 ms block-building budget reached once). Two rounds still failed: shares refused by
3 of 5 members at 4 req/s (reasons now recorded) and finalize transactions not mined within the
1 min write bound at 16 req/s (overload). Survivorship: at overloaded points the latency
percentiles cover finalized requests only; requests still pending at the drain bound are
reported separately and the plots must mark such points.

**M8 — Local pilot, part 2: E1–E3 (2026-12-12/13).** Pilot configs `pilot_e1`, `pilot_e2a`,
`pilot_e2b`, `pilot_e3` (`config/experiments/`); figures and tables by `plots/figures.py`.
E2 and E3 hold the batch size fixed (`B_min = B_max = m`) and offer 16 req/s, above the
measured saturation, so every round can take exactly m requests; `T_max` and `W_R` are set so no
round starts short and no request goes stale (each choice has its source in the file). The E1
pilot (6 rates × 3 schemes × 2 repeats) completed 33 of 36 runs; findings:
25. **Setup writes lost after a QBFT round change** (3 of 36 E1 runs; registration or anchoring
    never mined). After the round change one validator kept missing its proposer turn (5 s gaps
    every 3 blocks) while the transactions sent to it were not mined. Cause not yet proven
    (suspected: the validator's pool lost its peers, finding 16). The runner repeats failed runs;
    it now keeps the validators' logs when setup fails, so the next case can be diagnosed.
26. **Replicas verified shares and finalizations under their ledger lock**, so every reader
    (the coordinator's eligibility scan among them) waited for them. Verification now runs on
    values read under the lock; the result is applied only if lock and version are unchanged.
27. **E2 measured more than the paper's authorization latency.** The coordinator's work on its
    queue before the snapshot (the eligibility check of every held request, and sending the
    ineligible ones back) was timed as "propose". It is now `eligibility_ns`, reported with the
    queue length; E2 measures from the eligible snapshot to the BAC (plan §6).
28. **Sending requests back cost ~140 ms each**: one sequential call per (store, request), each a
    disk-synced write, across 11 stores. Now one call per store, all stores in parallel. Under
    E2's backlog the proposal step fell from 3.3 s to 1 ms and throughput rose from 3.2 to 5.9 req/s.
    E2a runs collected before findings 27–28 are kept aside (`pilot-e2a.before-*`), not used.

E1 pilot result (before findings 26–28; 2 repeats, wide intervals): the proposed scheme kept up
to ≈ 6 req/s and plateaued at ≈ 7 req/s; A-NoCoalesce at ≈ 2–3 req/s; A-NoBatch at ≈ 0.25 req/s,
one request per ≈ 4 s round (Δ_S + 3 blocks, both placeholders). Those runs are kept aside
(`pilot-e1.before-lock-fixes`) and E1 is rerun in full with the fixed code after E2–E3, so no
figure mixes code versions.

The overnight queue (E2a, E2b, E3 with the code after findings 26–28) found two more faults:
29. **Sending back a request could delete the only copy of its new content.** A finalize that
    lands after its executor stopped waiting leaves the request queued; the next coordinator
    finds it stale and sent it back, unstaging its payload before the stores' Replace ran
    (E2b, n = 32: a member ended with "payload: not found"). Sent-back requests whose D' is
    already current, or whose batch is under an active lock, now keep their staged payload
    (`keepStaged`, regression test `TestSendBackKeepsFinalizedPayload`).
30. **Members checked transitions against a replica one block behind the executor.** The
    executor asks for shares right after its lock is mined; a member whose replica had not yet
    applied that block refused with "transition does not verify". With fewer than t shares the
    batch stayed locked until the lock timeout and later requests on it were deferred: in 6 of
    9 E3 runs, up to 50 % of the requests in a run were deferred. Members now wait until their
    replica shows the executor's lock before checking a transition, and until it has applied
    the snapshot's reference block before reviewing it (`TestMemberCatchesUpBeforeContributing`,
    which fails without the fix with the pilot's error). All E1–E3 pilot runs before finding 30
    were kept aside (`*.before-member-sync`; removed 2027-01-01, in git history at `4c1029e`).
31. **The first fix for 30 loaded the chain and was itself a bias.** Catching up by querying the
    node (`Sync`) on every share contribution added ≈ 240 queries per round; execution rose from
    ≈ 7 s to 13–23 s per round, and the cost grew with the number of transitions, so it fell
    harder on A-NoCoalesce. Members now wait on their own replica, which applies blocks from its
    subscription and sends no query. The same lag made executors rebase on the stale state after
    a version mismatch ("lock after rebase: version is not current", 21 batches in one run); an
    executor now waits until its replica shows the newer version before rebasing. The E3 runs
    with the query-based fix are kept aside (`pilot-e3.with-sync-queries`); every experiment is
    rerun with one code version.

E2b at n = 32 (32 member processes, 4 validators and 4 sidecars on one 8-core laptop) was
overloaded: a 102 s eligibility scan and 1,648 of 2,471 submissions timing out. Points that
large need the EC2 layout (D3); locally they are infeasible, not a result.

**Pilot results, code `781b040`, 2026-12-13** (all runs complete after repeats: E1 36/36, E2a
18/18, E2b 5/5, E3 10/10; R = 2 for E1, R = 1 otherwise; figures and tables in
`results/pilot/figures/`; not reported):

- E1: AuthPQ-REDAC keeps up with the offered load to ≈ 8 req/s (p95 10 s at 1 req/s, 13 s at
  4 req/s); A-NoCoalesce levels off at ≈ 3 req/s and A-NoBatch at 0.25 req/s (one request per
  round). At 12 req/s the two AuthPQ-REDAC repeats completed 8.3 and 4.1 req/s, so that point is
  not yet resolved.
- E2a (n = 7): authorization per request falls from 4.5 ms at m = 1 to 0.19 ms at m = 256 (p = 0);
  p = 1 roughly doubles it at large m (0.46 ms). The Δ_S wait (placeholder 1 s) exceeds the
  computation at every m, even spread over the batch (≈ 4 ms at m = 256).
- E2b (m = 64): 11 ms per batch at n = 4, 16 ms at n = 7; n ≥ 10 exceeds the 8 cores and is drawn
  hollow (members queue for a core). Needs the EC2 layout.
- E3: measured adaptations per 1,000 redactions follow the reference E|Ω_r| (750 vs 746 at
  s = 0, 719 vs 707 at s = 0.4, 636 vs 591 at s = 0.8, 510 vs 403 at s = 1.2; 351 vs 324 with 25
  batches). The gap grows with s because of the one-request-per-transaction rule and stale drops
  on hot transactions, which make the executed set less skewed than i.i.d. Zipf. Gas per
  redaction is 1.3–2.6× lower than A-NoCoalesce (2.67 M vs 3.42 M at s = 0; 1.21 M vs 3.12 M with
  25 batches). 0 deferrals and 0 expired locks in every run.

32. **The Mac slept with the lid open and the charger in.** At 04:17 it entered idle sleep while no
    runner held `caffeinate -i` (between queues), and then cycled between sleep and dark wake;
    `-i` does not stop maintenance sleep. 3 runs were caught by the sleep check and repeated. A
    benchmark in dark wake matched full wake (ML-DSA sign 0.30 ms, PartAdapt 0.59 ms), so runs that
    completed in dark wake are kept. Local runs now also hold `caffeinate -s` (no system sleep on
    AC) while it runs (`cmd/runner`); a queue of several experiments must hold it in between too.
33. **Lost transactions stalled setup.** In every setup failure (5 runs) validator 1 logged "Node
    out of sync, disabling transaction handling": Besu empties its pool while it catches up, so
    transactions a client had already sent vanished, and the client's later nonces waited behind
    the gap forever (blocks stayed empty with up to 40 pending). No successful run shows the
    message. Fixed: a client keeps its sent transactions until they are mined, and when a receipt
    is 10 block periods late it sends its unmined ones again (`TestResendFillsDroppedNonce`,
    which hangs without the fix). Each resend is logged by the node that made it.
34. **A member that exits at start-up leaves no log.** One E2a run failed with "member-5 exited
    during start-up"; only the chain log was kept. Fixed: the runner now keeps every program's
    output when start-up fails (`TestStartupFailureKeepsOutput` checks that an exited program's
    output reaches the run's logs).
35. **Two E3 repeats ran slower.** The repeated AuthPQ-REDAC runs at s = 0.4 and 0.8 (11:26–11:35)
    reviewed in 0.6–1.0 s instead of ≈ 11 ms and executed in 21–24 s instead of ≈ 10 s, so fewer
    rounds fit the window (5–6 instead of 11–21). Their counts (adaptations per 1,000, gas) are
    in line with their neighbours; their times are not, and no runner check flagged them. The
    host was in use then, but that is not proven to be the cause. E3 is rerun in one sitting with
    the fixes for 33 and 34; the earlier E3 runs are kept aside (`pilot-e3.on-781b040`).
36. **A node that is briefly behind answers "not found", and a lock then stood for good.** In the
    E3 rerun on `0ded515` (stopped, kept aside as `pilot-e3.on-0ded515-stopped`) one executor's
    catch-up query got "not found" after t shares were recorded and gave up before finalizing.
    With t shares the lock stands until the transition is finalized (Phase 4 Step 4), so 26
    batches stayed locked and every later request on them was deferred (234 stuck-lock events
    in one run). The same answer reached the new block-period lookup of finding 33 ("receipt:
    not found") and a sidecar's finalize check. Fixed: the executor submits a failed
    finalization again after each new block, for up to the lock timeout, unless the ledger's
    state refused it; a failed catch-up is asked once more after the next block; the block
    period falls back to the last measured one (`TestFinalizeSurvivesNodeBehind`, which fails
    without the fix with the pilot's error). Runs now count finalize retries, catch-up retries
    and transaction resends, so the runs where a node fell behind are visible. In the pilot on
    `781b040` the same answer cost one stuck lock (E2a m = 128, p = 0) and a few failed
    finalizations (E2a m = 256; E1 A-NoCoalesce at 12 req/s); E1 and E2 are rerun once E3 is clean.
37. **The fix for 33 added load, and two runs ran 2× slower.** The resend threshold measured the
    block period with two header queries on every transaction: ≈ 700–900 extra queries per round
    at s = 0, more for A-NoCoalesce (the bias of finding 31 again). In the E3 run on `52ed81a`
    (kept aside as `pilot-e3.on-52ed81a`) both s = 0 runs, back to back at 13:36–13:47, had member
    replicas 12–26 s behind and finalizations of 13–21 s instead of 4–6 s; the other 8 runs were
    normal. Whether the queries or other work on the host caused it cannot be told from the
    records. Fixed: the period is measured once per process. Each run now writes `host.json`
    at the end of its window: the load average and the busiest processes on the host, so a slow
    run can be checked against outside load.

**E3 pilot, code `731c83b`, 2026-12-13 14:15–15:15** (10/10 runs in one sitting, R = 1; replaces
the E3 numbers above): 0 stuck locks, 0 deferrals, 1 finalize retry and 1 catch-up retry in
total; every run's review ≈ 10–20 ms and finalization 3–6 s. Adaptations per 1,000 redactions,
measured vs E|Ω_r|: 767 vs 741 (s = 0), 720 vs 707 (0.4), 628 vs 580 (0.8), 506 vs 402 (1.2);
342 vs 318 with 25 batches; A-NoCoalesce 1,000 throughout. Gas per redaction, AuthPQ-REDAC vs
A-NoCoalesce: 2.65 M vs 3.24 M (s = 0), 2.58 vs 3.64 (0.4), 2.15 vs 3.36 (0.8), 1.75 vs 2.91
(1.2), 1.21 vs 3.44 (25 batches): 1.2–2.8× lower.

**M6, baselines, 2026-12-13.** B-Li, B-Liu and B-Xue are built in `internal/baseline` on the
approved models (`docs/baselines.md`), with the contract's `updateBatch` and `updateTx`, the
sidecars' `attest_update` and a `scheme` field in the protocol configuration (B-Xue sets t = 1).
Tests pass on the in-memory ledger, on Besu, and as separate programs through the runner
(`TestSweepBaselines`). The measured chameleon-hash work per request equals the model's summary
table: B-Li t + 1 PartAdapt and t + 1 Combine, B-Liu t and 1, B-Xue 1 and 1 (also checked in a
pilot-size debug run, n = 7, t = 5: 5.9/5.9, 5.25/1.05, 1.02/1.02 per redaction, the remainder
from requests crossing the window's edges). Nine implementation details the models left open
are listed for review as I1–I9 in `docs/baselines.md`.

38. **Debug run at pilot size, 2 req/s, R = 1 (not for the paper).** Every request finalized for
    all three; median step times: entry check 0.2 ms, staging 72 ms, approvals 0.6 ms (B-Li,
    B-Liu), adaptation 11.5 ms (B-Li, t + 1 participants all-to-all), 7.8 ms (B-Liu), 6.7 ms
    (B-Xue), ledger write 0.72–0.78 s. Gas per redaction ≈ 1.37–1.46 M for all three (one
    transaction carrying the 53 KB randomness), against 1.75–2.65 M for AuthPQ-REDAC in the E3
    pilot: the baselines put neither a lock nor t shares on the chain, and coalescing at
    m = 64 over 100 batches does not recover that. This is a real result for the paper (on-chain
    shares, decision D7) and is to be confirmed in the six-scheme pilots.
39. **A saturated node dropped its clients' websocket connections.** In the first six-scheme
    E3 run (B-Liu at s = 0.4, 16 req/s: one 54 KB transaction per redaction) the local chain
    finished 8.8 req/s and the ledger write took 6.8 s (median); go-ethereum's client then
    re-established its connection to Besu, which ends every subscription and in-flight call
    with "client reconnected". The replicas treated the lost block subscription as fatal, so
    every member exited and the run failed. Fixed on all schemes alike: a replica subscribes
    again and catches up on the missed blocks (counted as `resubscribe`), and a receipt query
    or gas estimate cut off by a reconnection is asked again. The two E3 runs made before the
    fix were discarded and the pilots restarted on the fixed code.
40. **Finding 39's fix covered only the subscription.** On the restarted queue (commit
    `e6009d8`) the B-Liu run at s = 0.4 again saturated the chain (ledger writes hitting the 60 s
    timeout), the websocket dropped, and the replica's catch-up query (its log fetch for the
    next block) failed with the cut-off; the replica treated that as fatal and member 5 exited.
    Fixed on all schemes alike, with a new live test that cuts every member's connection before
    and during a round (`TestRoundSurvivesDroppedConnection`: fails on the old code, passes
    on the new):
    - a replica's catch-up answers every query before it applies any event, so a failed
      catch-up changes nothing and is asked again at the next block (counted as
      `apply_retry`); only an event the replica cannot apply is fatal;
    - a transaction send that gets no answer from the node (a cut connection) is sent once
      more and kept as sent, and the resend logic of finding 33 settles it (counted as
      `send_reconnect`); before, the request failed although the transaction might be mined;
    - the calldata recorded per ledger write is the packed call itself, not a query that a
      dropped connection could turn into zero;
    - E3's table divides a baseline's CPU and crypto operations by every request that reached
      its ledger write in the window, mined or timed out (gas, as before, by mined writes only),
      and reports the timed-out count; dividing by mined requests only had charged the work of
      timed-out ones to the others.
    The first run of the restarted queue (AuthPQ-REDAC, s = 0, 2.49 req/s against 5.33 on
    `731c83b`) also started slowly: its first four rounds took 19–33 s to finalize, with
    receipts reaching the coordinators' replicas more than 10 blocks late while the chain itself
    was on time. No dropped connection was recorded in that run and the cause is not
    established; the new counters will show whether it recurs. All E3 runs on `e6009d8` were
    set aside and E3 restarted from scratch.
    The functional baseline sweep test failed once in four on B-Xue, its first run after a chain
    reset: an entry node following a validator still behind refused a request for a
    transaction it had not seen yet ("unknown entry"), 5 s into a 2 s-warmup run. A debug run
    showed the cause in the chain log: after a 5 s round change, validator 4 imported the
    anchoring block more than 5 s after the other three, so member 4 (which follows it) refused
    approvals meanwhile (finding 36's lag). The test's warmup is now 10 s and only requests in
    the window must succeed. No pilot run (20 s warmup) has refused a request for this reason;
    the VPS of AuthPQ-REDAC would refuse it the same way.
41. **A coordinator's writes delayed its own block reads.** On the queue restarted after
    finding 40 (commit `bada194`), the AuthPQ-REDAC run at s = 0.8 finalized none of its window's
    requests (1.42 req/s against ≈ 5.3 on `731c83b`): each round's coordinator saw its own
    receipts more than 10 blocks late although every one was mined on time (its account's mined
    nonce was already past them), so finalizing a round's ≈ 40 batches took 16–31 s instead of
    4–6 s and the queue never drained. The same pattern, weaker, had slowed the first run of
    finding 40. Cause: a node process used one connection to its validator both for its
    replica's block reads and for its writes, and Besu answers one connection's requests in
    order, so the coordinator's burst of ≈ 40 large gas estimates and sends queued the replica's
    log fetches behind it. This penalised AuthPQ-REDAC specifically (its coordinator writes a
    round's batches at once; a baseline node writes one request at a time). Fixed for every
    scheme alike: a node's ledger sends over a connection of its own (`Ledger.SendOver`), and
    the replica keeps its connection for reading. Check at the failing point (s = 0.8, R = 2):
    5.47 and 5.33 req/s; finalization 3–8.5 s per round except one round at 12.4 s; 9 late
    receipts in all against ≈ 40 per round before. The separate-program tests pass. The E3
    runs on `bada194` were set aside and E3 restarted from scratch.
42. **An unbounded backlog made E2/E3 runs collapse at random.** On `99e07e9` the same point
    (AuthPQ-REDAC, s = 0.8) failed again in the queue (0 of the window's requests finalized,
    156 late receipts), and one of two standalone repeats failed the same way while the other
    was normal. In the failing runs every member's replica fell behind, not only the
    coordinator's: reviews took 19–36 s and finalizations 15–26 s. New per-process counters
    (`replica_catchups`, `replica_blocks`, `replica_fetch_ns`, `replica_apply_ns`,
    `replica_lag_ns`) showed a member's replica spending ≈ 36 s fetching and ≈ 55 s applying
    blocks in a 180 s window while the process used only ≈ 14.5 s of CPU: applying waits on the
    member's own work, and the replica had little margin. E2 and E3 offered 16 req/s to keep
    every batch full, so the backlog grew by ≈ 10 per second to ≈ 3 000; the coordinator's
    eligibility pass and the members' reviews grew with it, the replicas fell behind, rounds
    slowed, and the backlog grew faster: a feedback loop that a little extra load tipped over.
    Fixes, the first for every scheme alike:
    - **Receipts from one query per block.** A writer waiting for its receipt registers with the
      replica and asks the node once; the replica fetches each new block's receipts in one
      query and hands them over (before, every waiter asked again after every block: ≈ 40
      queries per block for a coordinator).
    - **An in-flight bound for E2 and E3** (`outstanding_batches` = 4: at most 4·B_max requests
      sent and not yet finalized or refused; sending pauses at the bound, a request held back is
      signed when it is sent, and the supply ends with the window). Requests then count in the
      window by their send time and their latency starts there. The coordinator takes the
      oldest requests first (`Select`), so each batch is still m consecutive draws of the same
      Zipf stream: what E2 and E3 measure per round is unchanged, rounds stay full, and the
      backlog stays near 4·B_max. E1 keeps the open loop: it measures the backlog. The bound
      also keeps the baselines below the timeouts that finding 40 had to correct for.
    Checks: at the failing point with the bound (R = 2), AuthPQ-REDAC 6.04 and 6.39 req/s,
    every round full (m = 64), at most 281 waiting, finalization 3.6–6.4 s, no late receipts;
    B-Liu finalized every request without an error. A new live test drives the separate
    programs at 40 req/s with the bound: the peak in flight equals the bound, sending is held
    back and every request sent in the window is finalized (`TestHarnessBound`). **For review:**
    the bound changes how E2 and E3 offer load (their figures are per round and per request,
    so their quantities are unchanged); it is stated with its source in the experiment files.
    The E3 runs on `99e07e9` were set aside and the queue restarted from scratch.
43. **Pilot E2/E3 offered load lowered to the laptop's range (user decision, 2026-12-13).**
    With the in-flight bound, 16 req/s no longer built a backlog, but it still drove B-Liu and
    B-Xue to the local chain's limit (≈ 16 req/s finalized, with late blocks). The pilot E2a,
    E2b and E3 files now offer 8 req/s: above AuthPQ-REDAC's measured pilot capacity
    (≤ 6.7 req/s in E3 on `5fa4d14`), so every round still finds m requests waiting, and the
    largest batch (256) fills in 32 s, within T_max = 60 s; E2a's warmup is 45 s so its first
    256-request round forms before the window. E1 is unchanged (its sweep, 1–12 req/s, looks for
    saturation). The EC2 files will take their rates from the EC2 calibration (M10). The 12 E3
    runs made at 16 req/s on `5fa4d14` were set aside (`pilot-e3.on-5fa4d14-rate16`).
44. **A process could start before its node had the dealer's setup (E2a, 2026-12-14).** One
    E2a run (m = 32, p = 0.1) failed in the harness setup: `registerKey: send (nonce 0): Nonce
    too low`. The harness sends from the dealer's admin account; its node was a few blocks
    behind (34 blocks against 36–37 on the others), answered the pending nonce from the state
    before the dealer's registrations (0), and refused the transaction once it caught up. The
    same stale view could also number a new batch already anchored. Fix: the dealer records the
    block of its last registration (`deployment.json` `setup_block`), and every process waits
    until its node has applied that block before it reads or sends. Test:
    `TestWaitsForSetupBlock` (a setup block 3 blocks ahead of the head is waited for; it fails
    without the wait). The run passed on the repeat pass on `e084068`; the fix applies from the
    next sweep.
45. **First complete six-scheme pilot (all three experiments on `e084068`, 2026-12-13/14).**
    E3 25/25, E2b 15/15, E1 72/72, E2a 18/18 (one setup failure repeated, finding 44); no sleep,
    no stuck lock. Laptop pilot, R = 1 (E2, E3) or 2 (E1): not for the paper. Findings:
    - **E3:** AuthPQ-REDAC needs 745 → 424 PQCH adaptations per 1,000 redactions from s = 0 to
      1.2 (320 at 25 batches), within 1–6 % of E|Ω|; every other scheme needs 1,000. Gas per
      redaction: AuthPQ-REDAC 2.64 M (s = 0) → 1.44 M (s = 1.2), 1.09 M at 25 batches; B-Li
      1.39 M, B-Liu 1.46 M, B-Xue 1.37 M at every skew; A-NoCoalesce ≈ 3.5 M. Finding 38 holds:
      the baselines are cheaper on chain except at high locality. On-chain shares (D7) are
      ≈ 45 % of AuthPQ-REDAC's gas.
    - **E1:** AuthPQ-REDAC keeps up to ≈ 8 req/s and levels at 8.7 req/s at 12 offered; p95
      latency ≈ 10 s at 1 req/s (batch formation, Δ_S, then lock, shares and finalize as three
      chain steps). B-Liu and B-Xue keep up to 12 req/s with p95 ≈ 1.2–2.8 s; B-Li reaches
      10.1 req/s with a long tail at 12. A-NoBatch is capped at 0.25 req/s, A-NoCoalesce at
      ≈ 3 req/s.
    - **E2a (n = 7):** per-request authorization falls from 5.2 ms (m = 1) to 0.15–0.49 ms
      (m = 256, p = 0 … 1); B-Li 0.60 ms and B-Liu 0.47 ms per request at the same n. The Δ_S
      wait (1 s / m) exceeds the computation at every m.
    - **E2b (m = 64):** per request, AuthPQ-REDAC 0.24 / 0.35 / 0.40 ms at n = 4 / 7 / 10, B-Li
      0.48 / 0.60 / 1.25 ms, B-Liu 0.43 / 0.47 / 0.54 ms; n ≥ 10 exceeds the host's 8 cores
      (hollow). Execution time per batch grows with t (9.6 s at n = 10, 19.4 s at n = 16,
      ≈ 50 s at n = 32), as each of the t shares is its own chain transaction (D7).
    Placeholders (Δ_S, T_max, batch-formation window) and D7 bear directly on the E1 latency and
    E3 gas comparisons; both are open for the user.
46. **Code review for bias, hard-coded values and bugs (2026-12-14).** Measurement is symmetric:
    one seeded request stream per repeat for every scheme, one clock, one finalization signal,
    the same window rules, the same gas and operation counters; the magic-number lint passes.
    Fixed: (a) B-Li's per-block queue had a fixed depth (2,880) sized for the pilot's rates; at
    higher rates its entry would block and requests would be counted as refused. It is now
    unbounded. (b) `plots/figures.py` measured latency from the scheduled time even under the
    in-flight bound, where the harness starts it at the send time; no figure used it (Fig. 2 is
    open loop and unchanged). Open, for the user:
    - **Rounds run one after another.** A coordinator starts round r + 1 only after round r's
      execution (lock, t shares, finalize: 3–6 s on the pilot) is final, while the paper allows
      distinct batches in parallel and relies on the lock and version check for concurrent
      transitions. On E1, authorization is 6–16 ms of a 4–7 s round; the rest is Δ_S (1 s) and
      execution, so the sequencing caps throughput and adds about a round to latency. This is
      stricter than the paper and counts against AuthPQ-REDAC.
    - **Placeholders** still set: p, Δ_S, δ_net, T_max (E1), W_λ, lock timeout. The paper
      defines Δ_S > spot-check time + δ_net; the pilot measured the review (spot checks
      included) at ≈ 25 ms (m = 64, p = 0.1) to ≈ 100 ms (m = 256, p = 1), so a derived Δ_S is
      ≈ 0.1–0.2 s on a LAN, not 1 s.
    - **E3 gas at the window edges:** AuthPQ-REDAC's gas is the window's counter delta over the
      redactions of rounds ending in the window, so one round at each edge is counted partly;
      with 12–24 rounds this shifts gas per redaction by a few per cent either way. Per-round
      gas from the receipts would remove it.
    - Approved baseline choices that favour the baselines (I3 no freshness gate, I7 B-Xue
      without the request signature, unsigned approvals) and one that does not (I1 B-Li one
      block at a time) are unchanged.
47. **First EC2 sweep and the fixes before the full run (2026-12-14 – 2026-12-27).** The first
    sweep (ap-southeast-1, c7g, D3 (b), D8 (a); calibrate2 24/24, E1 72/72, E2a 36/36, E2b
    30/30, E3 50/50 runs; ≈ $20) is archived in `results/ec2-run1/`. AuthPQ-REDAC levelled at
    ≈ 34 req/s: at saturation a round took m = B_max = 256 and ≈ 7.8 s, of which authorization
    ≈ 38 ms and Δ_S 0.25 s, the rest chain execution (lock 1.3 s, shares 3.5 s, finalize 3.3 s).
    Members and sidecars used ≈ 0.2 of a core, so the limit was waiting for blocks, not CPU.
    Fixed (user decision 2026-12-27, "fix everything"):
    - **Overlapping rounds** (finding 46's first open point). A coordinator starts round r + 1
      once round r has its BAC; requests under a BAC are claimed (in flight) at every member
      and not proposed again until the round's execution finalizes, rejects or releases them.
      A claim lapses after the lock timeout (an executor that stopped). An executor that finds
      its batch locked by an earlier round waits for that transition and rebases onto it, up
      to the lock timeout, then defers. Each member executes one round at a time, so at most
      n rounds are in flight. Tests: `TestOverlappingRounds`, `TestAbandonedLockReleased`.
    - **Contract lock id** now includes a per-batch lock counter: a batch locked again for the
      same (v, C^T) after an expiry starts with no shares (before, every share of the retry was
      refused as a duplicate). Test added to `TestRegistryRules`.
    - **Nonce cache** expiry is a queue (amortized O(1) per request; it scanned every
      remembered nonce per request). **Error codes** across RPC take the first sentinel in
      the error tree (map order made them vary). The members' **reviewed-proposal map** is
      pruned after W_R.
    - **Per-round gas** (finding 46's E3 point): each round report carries its executor's lock,
      finalize and expiry gas; Fig. 4 detail divides the rounds' gas (plus t shares per
      adaptation) by their redactions, with no window-edge effect.
    - **Plots:** hollow "members queue for a core" markers count pinned CPU sets on EC2;
      `summarize.py` uses the harness's latency origin and figures.py's authorization time;
      figures are written next to the raw data.
    - **Configs:** E1 is a doubling ladder 8–512 req/s for every scheme (fixed in advance);
      E2/E3 sources updated for overlapping rounds; `ec2_smoke.json` gates the session.
    - **Session:** `infra/full.sh` runs everything unattended (two committee hosts from the
      start, so E2b runs in the same session); `infra/watch.sh` follows the Mac's IP, replaces
      reclaimed spot hosts and tears down at the end.
    Not verified locally: the live-chain tests (Docker Desktop here has 3.8 GB and could not
    keep a 4-validator chain producing blocks); they run first on EC2 and stop the session if
    they fail.

48. **Two gate attempts on EC2 failed before any measurement (2026-12-27, 2026-12-28; ≈ $5).**
    First: `TestSeparateProcesses` left released requests unproposed (no wake-up on release)
    and a round that lost the race for a freed batch deferred instead of waiting; the sweep
    tests could not reset the EC2 chain (Docker Compose). Fixed in `5538a9f`. Second: the live
    test packages ran in parallel, so the sweep tests (now able to reset the chain) restarted
    Besu under the attack tests; transactions were lost and one deployment waited forever.
    Fixed: live packages run one at a time (`go test -p 1`), with one retry on a fresh chain;
    the contract deployment is bounded by the write timeout. Logs in
    `results/ec2/prev-attempt-*` (removed 2027-01-01, in git history at `4c1029e`).

49. **A request validated ahead of a member's replica was dropped and lost (2026-12-29,
    found locally before any further EC2 spend).** Each member reads its own Besu node; the
    VPS reads another. A member one block behind saw a request validated after a
    finalization it had not seen yet, judged it stale (leaf mismatch) and sent it back. No
    later finalization of its TID followed, so the requester never resubmitted it, and the
    request was never finalized (`TestHarnessBound`, 1 of 31, once in 4 local runs). Fix:
    `phase3.Fresh` returns `ErrAhead` when the request's validated version is above the
    batch version at h; `ProposeSnapshot` keeps such a request queued (neither proposed nor
    sent back). Test: `TestRequestAheadOfReplicaStaysQueued` (fails before the fix). Round
    reports now carry `rejected_by` (rejections by reason), and a failed `TestHarnessBound`
    logs the unfinished requests. Also: `infra/remote/sweep.sh` exits with the number of
    failed experiments, so the session's last line no longer depends on reading its own log.
    The EC2 session now starts only after the full test set and a smoke run pass on the
    local chain (user decision 2026-12-29).

50. **Executing rounds bounded at two (2026-12-29, local smoke run).** With a queue built up,
    every member coordinated a round of B_max = 256 requests and all of them executed at
    once: ≈ 80 touched batches each, ≈ 7 lock, share and finalize transactions per batch,
    thousands of transactions in flight; every write timed out and nothing was finalized.
    Fix: a member authorizes the next round only while fewer than `maxExecuting` = 2 rounds
    execute (announced by `member.advance` and the new `member.done`; a round whose done
    never arrives stops counting after lock timeout + 2 × write timeout). Test:
    `TestExecutingRoundsBounded`. The laptop smoke run could not measure capacity: the local
    chain carried ≈ 4 tx/s (225 share transactions in 54 s; other programs held CPU), and
    the EC2 run-1 code (`9c31027`) failed the same 8 req/s point there too (0 of 502). The
    local Besu heap is capped (`JAVA_OPTS=-Xmx640m`, `deploy/compose/besu.yml`): with the
    default heap the kernel killed nodes under load in the 3.8 GB Docker VM.
    `config/experiments/pilot_smoke.json` is the local functional smoke run.

51. **Rounds execute one at a time again (user decision 2026-12-30, option A).** The third EC2
    session (2026-12-29, `b429680`) passed the whole gate on the EC2 chain, then the smoke
    run (128 req/s offered) finalized 30.6 req/s, below the 40 req/s check, and the session
    stopped (≈ $2; three attempts ≈ $7). Cause: at saturation a round of B_max = 256
    requests touches ≈ 80 of the 100 batches, and transitions on one batch are serial (lock
    7–9 s waiting for the previous round, shares 3.5 s, finalize 3 s), so the ceiling is
    ≈ B_max / 7 s ≈ 35 req/s whatever the overlap; a second executing round only waits, and
    ≈ 13 % of its requests failed the freshness gate (resubmitted). The overlap of finding 47
    rested on a wrong premise. `maxExecuting` = 1 (the first run's behaviour, 34 req/s); the
    smoke check is a sanity floor of 25 req/s. Raising the ceiling would need a larger B_max
    (option B, not taken).
52. **A lost host failed every run left (2026-12-30, fourth EC2 session).** Spot hosts were
    reclaimed four times in two hours (10:58, 11:52, 11:59, 12:42 UTC); after three
    attempts E1 held 29 of its 84 runs. Two causes, both in the runner: (i) with a host gone
    each run fails at its chain reset within seconds, so the runs left failed in a burst (23
    in one minute at 12:42); (ii) a runner copies its programs to a host once, so the
    replacement (same address) lacked them and every later run failed at start-up (exit 127)
    until the next attempt. Fix: after a failed run the sweep waits, up to `-host-wait`, for
    `-hosts-ready` (`infra/remote/hosts-ready.sh`: each worker reachable, first boot done,
    validators holding the orchestrator's current genesis and key), then copies the programs
    to every host again (`Sweep.afterFailure`); `infra/remote/sweep.sh` waits on the same
    check before each attempt, and `infra/watch.sh` copies a running runner's programs to a
    replaced host. `FROM=experiments infra/remote/full.sh` resumes a session after its gate
    and smoke run.
53. **Rounds overlap, and Δ_S is derived (user decision 2026-12-14; pilot, on `main`).**
    [Findings 53–55 were 47–49 on `main`; renumbered in the merge of 2026-12-30. The overlap
    described here (busy batches left out, `ErrInFlight`) was replaced in that merge by the EC2
    branch's (findings 47, 50, 51); the timer derivation stands for the pilot.] Following the paper
    ("distinct batches can be processed in parallel"), a coordinator now hands the next round
    to its successor as soon as its own round is authorized, and executes its batches while the
    next round is formed, reviewed and approved. Safety rests on what the paper already has —
    the lock and the version check allow one transition per predecessor state — plus one
    bookkeeping rule so two rounds never take the same request: once a round is authorized, its
    coordinator tells every member which requests it is executing (`member.claim`); members
    leave those requests, and every request on a batch that has one in flight, out of their
    pending set, and refuse to approve a snapshot that repeats one (`ErrInFlight`). Requests
    the round neither executed nor rejected are handed back afterwards (`member.release`).
    Test: `TestOverlappingRounds` (a second round runs while the first executes, takes only the
    free batch, and the held-back request runs in the third round); it fails with the rule
    disabled. All suites pass, the attack suite on Besu included. δ_net and Δ_S: every run now
    times member-to-member round trips (`netprobe.json`, 10,000 per run);
    `plots/derive_timers.py` derives δ_net (p99.9 round trip) and Δ_S (p99.9 review time at the
    configured p and largest m, plus δ_net) from the calibration run `pilot_timers.json`. With
    fewer than 10,000 reviews the pilot uses the maximum observed, flagged in the output; EC2
    must derive both again from its own runs. `deploy/besu/up.sh` now returns only after the
    first block (a test started right after a reset met a closed RPC port).
    **Calibration result (pilot, 2026-12-14):** δ_net = p99.9 of 40,152 round trips = 0.352 ms.
    Review times (full batches; ms): p = 0, m = 256: 33–64; p = 0.1, m = 256: 35–287;
    p = 1, m = 256: 83–184; p = 0.1, m = 64: 13–476. The tail is not ordered by p or m: with
    overlapping rounds a review shares the 8 cores with the previous round's shares and
    sidecar checks. So the pilot uses one pooled value for every experiment, the slowest of
    the 71 reviews: **Δ_S = 476 ms + δ_net → 477 ms** (was the 1 s placeholder), δ_net = 352 µs.
    It covers every pilot setting and is larger than any single setting needs, so it counts
    against AuthPQ-REDAC. With overlap, AuthPQ-REDAC kept up with the offered 8 req/s at
    m = 256 and m = 64 (7.8–8.5 req/s finalized; it reached 5.7–6.7 req/s before).
54. **Pilot rerun on the overlap code stopped; continue on EC2 (user decision 2026-12-15).**
    The rerun of E1, E3, E2a, E2b on `f430194` (overlapping rounds, Δ_S = 477 ms) was stopped
    by the user to move to EC2. State in `results/pilot/raw/`: E1 34 runs complete, E3 16 of 25,
    E2a 8 of 18, E2b not started; the previous full pilot (`e084068`, sequential rounds, Δ_S
    = 1 s) is kept as `pilot-*.on-e084068` with its figures in `figures/on-e084068/`. Most
    failures were caused by `deploy/besu/up.sh`: its post-start wait had an unsourced 60 s
    bound; while the Mac ran on a low battery the chain took longer to start and 45 runs failed
    at reset (3 more on host sleep). Fixed in `8a855f0`: the wait uses the topology's
    `start_timeout` (2 m), the bound the runner already uses. Lesson for EC2: no wait or limit
    without a source, and keep the failure watch armed for the whole queue. Next: M9 (EC2
    provisioning, smoke tests), then δ_net and Δ_S derived again from EC2 calibration runs
    (`pilot_timers.json` → an EC2 copy), then M10.
55. **The overdue (anti-censorship) rule was never applied; now it is (2026-12-30).**
    `CheckCensorship` existed and was unit-tested, but every member reviewed proposals without a
    view of what it had forwarded, so the check was skipped, and nothing forwarded overdue
    requests. Now every member forwards its overdue requests to the current coordinator
    (`member.offer`, then `member.supply` for those it lacks) and checks each proposal against
    them; a censoring coordinator gets no BAC and the next one includes the request. Choices:
    - The paper's "at least δ_net before the proposal" is measured from `ts(h_r)`. Measured from
      the proposal's arrival it would refuse honest coordinators, whose eligibility scan lies
      between their queue and the arrival. The rule therefore takes effect up to a block later.
    - Rule (b) now counts only requests forwarded in time, after the per-TID selection, as the
      paper says; before, it counted every overdue request held.
    - A request in flight (claimed by a round that is executing) is not required until δ_net
      after its claim ends, released or lapsed.
    - A member that lacks a proposed request now obtains it from the coordinator (Step 2);
      before, it refused.
    - A failed round's log line now carries the members' reasons.
    Tests: `test/attacks/censorship_test.go`, in memory and over TCP; not yet run on Besu.
    - **Bound on `h_r` (user decision 2026-12-30; not in the paper).** An old `h_r` would make
      requests look not yet overdue. A member refuses a proposal whose `h_r` was replaced by a
      later height more than T_max before the proposal arrived (`CheckReference`,
      `ErrReference`), so an old `h_r` can delay a request's enforcement by about T_max at most.
      An honest coordinator is refused if its eligibility scan outlasts T_max. The paper should
      state this rule.
    **Open, for the paper and the prototype:** a false round number still points members at
    another coordinator's forwardings (the transport does not authenticate the proposer,
    limitation 9).
    Measurements: forwarding adds messages when requests are overdue, so the runs before this
    change are not comparable under overload; δ_net and Δ_S are derived again on EC2 anyway.
    Merged with the EC2 branch on 2026-12-30: no EC2 run before that merge applied the rule.
56. **The gate of 2026-12-31 failed on four of the new overdue-rule tests; the tests were wrong,
    not the rule.** Their manual clock stands still during ledger writes while Besu's block times
    follow real time, so the chain ran ≈ 8 s ahead and the rule, which compares member times with
    block times, saw wrong ages. The same four failures appear in memory with a ledger clock that
    runs ahead. The tests now move the manual clock up to the chain's time (`followChain`). On a
    live 4-validator chain the old tests fail and the new ones pass (twice), as does the whole
    attack suite. The rule therefore relies on the hosts' clocks and the validators' block times
    agreeing well within T_max; `infra/remote/prepare.sh` records each host's clock offset.
57. **The second gate of 2026-12-31 ended because AWS took back a spot host.** The overdue-rule and
    all other attack tests passed on the EC2 chain. AWS then reclaimed validator 3
    (`instance-terminated-no-capacity`, notice at 02:49 UTC), the B-Li set-up in
    `TestSweepBaselines` timed out, and the gate's retry could not reach the host. The gate now
    does as the sweep does: it waits for `infra/watch.sh` to replace the host, and an attempt
    during which a host was lost (boot ids differ, or a host is not ready) is not counted, up to
    3 times. Two failures with every host up still stop the session.
58. **Spot capacity ran out during E1 (2026-12-31, ap-southeast-1a).** AWS took back seven worker
    hosts within two hours, replacements included. One went away while `infra/setup.sh` waited for
    its first boot, a wait without a limit, so `infra/watch.sh` hung and E1 stopped after 14 of 84
    runs (all kept). Now the wait ends after 10 min, an unfinished recreation is repeated, and a
    host whose spot instance was taken back returns as an on-demand instance of the same type
    (`ondemand` in `infra/main.tf`), so the measurements stay comparable. With every worker
    on-demand a cluster costs ≈ $0.86 per hour more.
59. **Full EC2 sweep with the overdue rule finished on 2026-12-31 (17:59 UTC): E1 84/84, E2a 36/36,
    E2b 30/30, E3 50/50 runs** (≈ $35 with the failed attempts, estimated). Raw data:
    `results/ec2-20261231/raw/` (not in git) and the account's `authpq-redac-results-*` bucket;
    figures from `plots/figures.py`. Two E1 runs lost to reclaimed hosts were repeated (kept as
    `*.failed-1`, skipped by the plots).
    - E1: AuthPQ-REDAC follows the load up to 32 req/s (32.1 finalized, p95 18 s) and levels at
      ≈ 30 req/s at 64 and 128 offered (first sweep: ≈ 34, without the rule; rounds also
      executed one at a time, finding 51, but other fixes came in between, so the difference is
      not the rule's cost alone). At 64 offered B-Li
      finalizes 36, B-Liu 43 (31, 62, 37: unstable), B-Xue 61. B-Liu and B-Xue have p95 ≈ 1.5 s
      at 32 req/s.
    - E2a: 0.3 → 34 req/s as the batch grows from 1 to 256; the spot-check rate p has no visible
      effect on throughput.
    - E2b: authorization per request at n = 32: 0.30 ms, against 0.66 (B-Li) and 0.56 (B-Liu).
    - E3: 758 → 421 adaptations per 1,000 redactions as the skew grows from 0 to 1.2 (the
      baselines: 1,000).
    **Open:** the rule's cost needs a comparison with a run of the same code without the rule;
    E1 `p03/b-liu/r02` (37 req/s) overlapped the reclaim of spot hosts in its last ≈ 16 s and is
    doubtful; A-NoCoalesce finalized nothing in E3 points 3 and 4 (cause not yet found);
    intervals are wide (R = 2 or 3), and at ≥ 128 req/s offered B-Liu and B-Xue are too unstable
    to compare; more repeats at 64 and 128 are needed before stating a ratio there.

---

## 10. Decisions needed

The proposed default is what the plan above assumes. Nothing is fixed until you confirm.

Status (2026-12-11): **D1** — (a) in use; you chose its ring version in M2.
**D6 confirmed** — (i) validator sidecars with 3-of-4 attestations. **D7 confirmed** — (i)
shares on the PBN as the paper specifies (≈ 10.5 KB per share: 7.2 KB packed partial + 3.3 KB
ML-DSA-65 signature; the earlier ≈ 20 KB figure assumed 32-bit coefficients). **D2 confirmed** — (a) no PQZK; experiments use directly checked policies (H(NO-PQZK)), and the paper states that PQZK is outside the measured setup. **D3 decided 2026-12-14: (b)**
— separate instances per role group (orchestrator with VPS and load generator; four validator
hosts, each with its sidecar; two committee hosts, one pinned vCPU per member up to n = 32;
`infra/main.tf`, `config/topology/ec2.json`). **D8 decided 2026-12-14: (a)** — `arm64` Graviton
(`c7g`). **D4, D5 open.**

| # | Decision | Options | Proposed default |
|---|---|---|---|
| **D1** | PQCH key-exposure freeness | (a) linear threshold construction (§1.1), stating in the paper that it does not provide property (iii) or the privacy half of (iv) and that its cost is a lower bound; (b) research and implement a key-exposure-free threshold lattice CH (e.g. building on [10]) — much more work; (c) weaken property (iii) in the paper | **(a)** |
| **D2** | PQZK for private-attribute policies | (a) all workloads use directly evaluated policies, PQZK excluded and stated; (b) integrate a real PQ proof system (e.g. a hash-based STARK through a Rust library) as a separate micro-benchmark | **(a)**; (b) only if time allows |
| **D3** | EC2 layout (local is fixed: one M2 for development and pilots) | (a) one large instance running everything, with CPU pinning; (b) separate instances per role group — Besu validators + sidecars, committee members, VPS, load generator — in one cluster placement group | **(b)**, sized so every pinned container has its own vCPUs at the largest n of E2b |
| **D4** | Network latency | (a) one region and zone only; (b) also one WAN setting through `tc netem`, with round-trip values from a cited measurement; (c) also one WAN setting with real instances in several EC2 regions | **(a)** for the main results + **(b)** or **(c)** at one point for E1 and E2b |
| **D5** | Baseline fidelity | Confirm the operation lists in §3 after they are checked against [1], [26], [32] | Check in M6 |
| **D6** | Enforcing the checks the EVM cannot run | (i) a verification sidecar at each validator, with the contract requiring quorum attestations (`ecrecover`); (ii) state it as a trust assumption | **(i)** — real enforcement, and its gas is measured |
| **D7** | Where adaptation shares travel | (i) on the PBN, as the paper specifies (calldata/events, hashes stored); (ii) off-chain, with on-chain recording only near lock expiry — a protocol and security-argument change | **(i)** — keep the paper's protocol; report ledger transactions per redaction |
| **D8** | EC2 CPU architecture | (a) `arm64` Graviton (e.g. compute-optimized `c7g`), the same architecture as the local M2; (b) `amd64` (e.g. `c7i`), the more common choice in related work | **(a)** — local pilots then predict EC2 behaviour more closely; either way the choice is stated |

---

## 11. Paper text changes implied by this plan

To make after the measurements, recorded here so none is lost:

1. **Experimental Setup:** replace every `XXX` (hardware, committee size, threshold) and
   state `p`, `Δ_S`, the block period and the ledger shape. "Docker on XXX" becomes the EC2
   deployment: instance types, count, architecture, region, placement group, and how
   containers are pinned to vCPUs.
2. **Experimental Setup:** under D1(a), state that the SIS-based PQCH used is a linear
   threshold instantiation that does **not** provide property (iii) or the privacy half of
   (iv), and that its cost is a lower bound. Revision-log line 114 ("the PQCH used is
   key-exposure-free") must not be applied.
3. **Experimental Setup:** state that the baselines were re-instantiated with the same
   post-quantum primitives, ledger and workload.
4. **Experimental Setup:** describe the on-chain / off-chain split (sidecar verification,
   shares carried as calldata/events).
5. **Phase 4 Step 3 (optional one sentence):** `PartAdapt` may use any valid opening of
   `CH_b`; the instantiation uses the anchored one to bound `‖r‖`.
6. **E2b:** remove the comparison with Scheme [32] (no committee); compare with [1] and [26].
6a. **Related Work (lines 162–163 of the `.md`):** [1] is block-level, not transaction-level
   (one request per block, one redaction per block; [1] §III-C.3). The authors edit this
   themselves (decided 2026-12-11).
6c. **Phase 4 Step 3 (line 1020–1021 of the `.md`, "Each member submits (δ, τ) to the PBN"):**
   members stop at t shares (decided 2026-12-11). The executor requests shares from t members;
   a missing or rejected share is replaced by requesting one from the next member, until t
   valid shares are recorded under the lock. Step 4's "Committee members contribute
   adaptation shares" (line 1057) is unaffected.
6d. **Experimental Setup:** [1]'s one-redaction-per-block rule is not enforced in B-Li, so
   that every scheme processes every request (decided 2026-12-11).
6b. **Experimental Setup:** list the modelling choices of `docs/baselines.md`, in particular
   that [32]'s attribute-based decryption is modelled as a credential check (a lower bound).
7. **E1–E3 text, figures, abstract and conclusion:** rewrite from the measured results only.
