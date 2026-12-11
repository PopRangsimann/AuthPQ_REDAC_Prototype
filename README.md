# AuthPQ-REDAC Prototype

Prototype and experiment harness for the paper *AuthPQ-REDAC* (see `papers/Our Scheme/`).
The full design is in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md); this file only
describes where things live.

Status: M1 + M2 + M3 + M4 done — PQCH parameters chosen by `params/run_estimator.sh` (result in
`params/pqch_params.json`); crypto core; all four phases on the in-memory ledger with the
attack tests of plan §7.4; local M3 pilot of E2a and E3(a) (`cmd/pilot`, not for the paper).
M4: the Besu network, the `BatchRegistry` contract, the Besu ledger client and the validator
sidecars, all tests passing on the live network (in one process). Next: M5 (each role in its
own process). The other binaries in `cmd/` are still skeletons.
Milestone status and the dated progress log: [IMPLEMENTATION_PLAN.md §9](IMPLEMENTATION_PLAN.md#9-milestones).

Run all tests: `CGO_ENABLED=0 go test ./...`

Run the protocol and attack tests on the Besu network: start it with `deploy/besu/up.sh`, then
`AUTHPQ_BESU_RPC=ws://127.0.0.1:8546 CGO_ENABLED=0 go test ./test/attacks/ ./internal/ledger/besu/`.

## Layout

```
AuthPQ_REDAC_Prototype/
├── IMPLEMENTATION_PLAN.md      design, experiments, decisions
├── README.md                   this file
├── go.mod                      Go 1.27 module "authpq-redac" (pure Go, CGO_ENABLED=0)
│
├── papers/
│   ├── Our Scheme/             the paper (master copy) and system-model figure
│   └── Scheme [1]/  Scheme [26]/  Scheme [32]/    baseline papers
│
├── cmd/                        one binary per process (plan §2.2)
│   ├── dealer/                 one-time trusted PQCH setup
│   ├── vps/                    Validation and Policy Service (Phase 2)
│   ├── member/                 committee member; coordinator/executor roles rotate
│   ├── sidecar/                verification sidecar beside each Besu validator
│   ├── loadgen/                open-loop workload generator
│   ├── runner/                 run orchestration: sweeps, resets, log collection
│   ├── calibrate/              calibration runs that place the sweep points
│   ├── microbench/             micro-benchmarks of the primitives
│   └── pilot/                  M3 local pilot of E2a and E3(a), in one process
│
├── internal/
│   ├── crypto/                 M2 — crypto core
│   │   ├── hash/               SHA3-256, SHAKE256, domain tags
│   │   ├── sig/                ML-DSA-65
│   │   ├── merkle/             Merkle tree, proofs, multi-leaf update
│   │   ├── field/              arithmetic mod a prime q
│   │   ├── shamir/             Shamir sharing over Z_q
│   │   └── pqch/               distributed SIS chameleon hash (plan §1.1)
│   ├── protocol/               M3 — one folder per phase; README.md in each = its process
│   │   ├── wire/               message types and the paper's hash formulas
│   │   ├── phase1/             System and Commitment Initialization
│   │   │   step1_setup.go  step2_policy.go  step3_transaction.go  step4_batch.go
│   │   ├── phase2/             Authenticated Request Validation
│   │   │   step1_request.go  step2_validation.go  step3_avc.go  step4_admission.go
│   │   ├── phase3/             Authenticated Adaptive Batch Authorization
│   │   │   step1_batch_formation.go  step2_snapshot.go  step3_commitment.go
│   │   │   step4_bac.go  step5_handoff.go
│   │   └── phase4/             BAC-Bound Coalesced Post-Quantum Redaction
│   │       step1_admission.go  step2_coalescing.go  step3_adaptation.go  step4_finalization.go
│   ├── ledger/                 ledger interface (plan §2.1)
│   │   ├── memory/             in-memory ledger (M3)
│   │   └── besu/               Besu QBFT client (M4): contract wrapper, event codec,
│   │                           chain replica (rebuilds state from events), ledger client
│   ├── payload/                per-node payload store (in-memory in M3; bbolt in M5)
│   ├── roles/                  VPS, committee member, issuer: state + calls into the phases
│   ├── cluster/                every role in one process, over a pluggable ledger backend
│   │   └── besunet/            backend on the Besu network: fresh contract, 4 sidecars, accounts
│   ├── clock/                  real and manual clocks (time rules are testable)
│   ├── sidecar/                sidecar verification + attestation service (D6)
│   ├── transport/              TCP + CBOR messaging
│   ├── baselines/              M6 — processing models of the baselines
│   │   ├── bli/                Scheme [1]
│   │   ├── bliu/               Scheme [26]
│   │   └── bxue/               Scheme [32]
│   ├── config/                 config loading; every value must have a source
│   ├── workload/               seeded workload: Poisson arrivals, Zipf targets
│   └── metrics/                timestamps, counters, CPU time, CSV, environment log
│
├── test/attacks/               protocol attack tests, one per security claim (plan §7.4)
├── test/lint/                  repository checks, e.g. no magic numbers (ground rule 4)
│
├── config/                     all parameters live here, never in code (plan §8)
│   ├── experiments/            one file per experiment: E1, E2a, E2b, E3
│   └── topology/               which container runs on which host: local, EC2
├── params/                     lattice-estimator script and output (M1)
├── contracts/                  BatchRegistry.sol and its tests
│   └── build/                  compiled ABI + bytecode (committed)
├── deploy/
│   ├── docker/                 multi-architecture Dockerfiles
│   ├── compose/                Docker Compose files
│   └── besu/                   genesis and validator configuration
├── infra/                      EC2 provisioning and teardown (M9)
├── docs/                       baselines.md and other written notes
├── plots/                      Python plotting scripts (CSV in, PDF out)
│   └── requirements.txt
└── results/                    produced by runs; raw data and figures are not committed
    ├── pilot/                  local runs — checking only, never reported
    │   ├── raw/                one CSV per run
    │   └── figures/            fig_e2e.pdf, fig_authorization.pdf, fig_coalescing.pdf
    └── ec2/                    the results reported in the paper
        ├── raw/
        └── figures/
```

## Build

```sh
CGO_ENABLED=0 go build ./...
```
