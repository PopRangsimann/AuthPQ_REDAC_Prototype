# AuthPQ-REDAC Prototype

Prototype and experiment harness for the paper *AuthPQ-REDAC* (see `papers/Our Scheme/`).
The full design is in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md); this file only
describes where things live.

Status: M1–M5 done. PQCH parameters chosen by `params/run_estimator.sh` (result in
`params/pqch_params.json`); crypto core; all four phases with the attack tests of plan §7.4, on
the in-memory ledger and on the Besu network; every role as its own program (dealer, member,
sidecar, VPS) talking over TCP, also packaged as Docker containers. M6 in progress: the two
ablations (A-NoBatch, A-NoCoalesce) are done; the baselines' models are in
`docs/baselines.md`, awaiting review. M7 done: the open-loop load generator (`cmd/loadgen`,
`internal/harness`), per-node metrics, and the run orchestrator (`cmd/runner`,
`internal/orchestrate`): `go run ./cmd/runner -experiment config/experiments/<file>.json` runs
every (point, scheme, repeat) on a fresh chain, in a seeded random order, and writes raw files to
`results/<env>/raw/<experiment>/`. `cmd/calibrate` and `cmd/microbench` are still skeletons. Milestone status, the dated progress log and the prototype's limitations:
[IMPLEMENTATION_PLAN.md §9](IMPLEMENTATION_PLAN.md#9-milestones).

Run all tests (in memory): `CGO_ENABLED=0 go test ./...`

On the Besu network (start it first with `sh deploy/besu/up.sh`):

```sh
export AUTHPQ_BESU_RPC=ws://127.0.0.1:8546
CGO_ENABLED=0 go test ./test/attacks/ ./internal/ledger/besu/       # roles in one process
AUTHPQ_TRANSPORT=tcp CGO_ENABLED=0 go test ./test/attacks/          # members over TCP
CGO_ENABLED=0 go test ./test/process/                               # every role its own process
```

On a Windows PC, inside WSL2 Ubuntu: `sh deploy/wsl-setup.sh [--live] [--smoke]` installs Go,
clones the repository, generates the network keys, runs the tests and starts the chain (usage
at the top of the file).

The whole stack in Docker (builds the image, resets the chain):

```sh
sh deploy/stack/up.sh      # 4 Besu validators, dealer, 4 sidecars, 4 members, VPS
sh deploy/stack/smoke.sh   # functional check: anchor, redact, verify (not a measurement)
sh deploy/stack/down.sh    # stop everything and delete its volumes
```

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
│   ├── dealer/                 one-time setup: keys, PQCH DistSetup, contract, registrations
│   ├── vps/                    Validation and Policy Service (Phase 2)
│   ├── member/                 committee member; the coordinator role rotates by round
│   ├── sidecar/                verification sidecar beside each Besu validator
│   ├── smoke/                  functional check of a running deployment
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
│   ├── payload/                per-node payload store: in memory, or on disk (bbolt)
│   ├── roles/                  VPS, committee member, issuer; Peer = a member, local or remote
│   ├── cluster/                the coordinator, and every role in one process (tests, pilot)
│   │   └── besunet/            backend on the Besu network: fresh contract, 4 sidecars, accounts
│   ├── clock/                  real and manual clocks (time rules are testable)
│   ├── sidecar/                sidecar verification + attestation service (D6)
│   ├── transport/              TCP + CBOR messaging
│   ├── rpc/                    the roles' services and clients over the transport
│   ├── deploy/                 topology, deployment and key files
│   ├── node/                   each program's runner, the dealer, the client (admin, requesters)
│   ├── baselines/              M6 — processing models of the baselines
│   │   ├── bli/                Scheme [1]
│   │   ├── bliu/               Scheme [26]
│   │   └── bxue/               Scheme [32]
│   ├── config/                 config loading; every value must have a source
│   ├── workload/               seeded workload: Poisson arrivals, Zipf targets
│   └── metrics/                timestamps, counters, CPU time, CSV, environment log
│
├── test/attacks/               protocol attack tests, one per security claim (plan §7.4)
├── test/process/               every role as its own OS process against Besu (M5)
├── test/lint/                  repository checks, e.g. no magic numbers (ground rule 4)
│
├── config/                     all parameters live here, never in code (plan §8)
│   ├── experiments/            one file per experiment: E1, E2a, E2b, E3
│   ├── protocol/               protocol parameters (functional.json for tests and the stack)
│   ├── policies/               policy directories given to the dealer
│   └── topology/               which program listens where: local processes, Docker, EC2
├── params/                     lattice-estimator script and output (M1)
├── contracts/                  BatchRegistry.sol and its tests
│   └── build/                  compiled ABI + bytecode (committed)
├── deploy/
│   ├── docker/                 one multi-architecture image with every program
│   ├── compose/                besu.yml (validators), stack.yml (the prototype's programs)
│   ├── stack/                  up / smoke / down scripts for the whole stack
│   └── besu/                   genesis and validator configuration
├── infra/                      EC2 provisioning and teardown (M9)
├── docs/                       baselines.md and other written notes
├── plots/                      Python plotting scripts (CSV in, PDF out)
│   └── requirements.txt
└── results/                    produced by runs; raw data and figures are not committed
    ├── pilot/                  local runs — checking only, never reported
    │   ├── raw/                one CSV per run
    │   └── figures/            Fig2.pdf (E1), Fig3.pdf (E2), Fig4.pdf (E3)
    ├── ec2/                    the results reported in the paper (full sweep)
    │   ├── raw/
    │   └── figures/
    └── ec2-run1/               first EC2 sweep (sequential rounds), kept for comparison
```

## Build

```sh
CGO_ENABLED=0 go build ./...
```

## Full experiment run on EC2

One command, unattended from start to teardown (needs the AWS CLI configured and Terraform):

```sh
sh infra/full.sh                 # cluster up, setup, then gate → smoke → E1, E2a, E2b, E3
tail -f results/ec2/watch.log    # the watcher on this computer
sh infra/status.sh               # end of the sweep log on the orchestrator
```

- **Gate:** every test, plus the live-chain tests against the EC2 chain (`infra/remote/gate.sh`); the log is saved in `results/ec2/tests-*.log`.
- **Smoke:** AuthPQ-REDAC at 128 req/s must finalize more than 40 req/s; otherwise the session stops.
- **Teardown:** when the sweep log ends with `FULL ...`, `infra/watch.sh` copies the results to `results/ec2/` and destroys every AWS resource.
- **Entirely on AWS (no computer of ours):** in AWS CloudShell, clone this branch and run `sh infra/cloud.sh start`; `sh infra/cloud.sh status` shows the progress. A small controller host does the watching, saves everything to a private S3 bucket, destroys the cluster and terminates itself.
- **From a Windows PC:** use WSL2 Ubuntu, with the repository cloned inside Linux (not under `/mnt/c`). `sh infra/pc-setup.sh` installs the tools; then sign in with `aws configure`. Keep an Ubuntu window open during the session.
- **Keep the computer awake and online** (the watcher runs under `infra/awake.sh`, which does not stop a closed lid from sleeping it).
- **Figures:** `.venv/bin/python -I plots/figures.py e1 results/ec2/raw/E1` (`e2 <E2b> <E3>`, `e3 <E3>`).
