# Handoff: read this first

For a new person and their AI agent. Written 2027-01-01, on branch `anti-censorship-check`.

**To the agent:** read this file, then the files in "Reading order". Then tell your user, in a
few lines, what the project is, where it stands and what you suggest doing next. Do not start an
AWS session, change protocol code or delete results before your user agrees.

## 1. What this is

A Go prototype of **AuthPQ-REDAC**, a scheme for authorized, post-quantum redaction on a
permissioned blockchain. It runs on a real Besu network (QBFT, 4 validators) and is measured
against three published schemes. The output is the experimental section of a conference paper.

A redaction request passes through four phases, one folder each in `internal/protocol/`:

1. **Phase 1, setup:** keys, policies, batches of transactions committed to the chain.
2. **Phase 2, validation:** the Validation and Policy Service (VPS) checks a request.
3. **Phase 3, batch authorization:** a committee (n members, threshold t) approves many requests
   together and issues one Batch Authorization Certificate (BAC).
4. **Phase 4, redaction:** requests on the same batch are combined (coalesced), so the
   chameleon hash is adapted once per batch rather than once per request.

| Name in code and figures | Meaning |
|---|---|
| `authpq` | Our scheme |
| `b-li`, `b-liu`, `b-xue` | Baselines from papers [1], [26] and [32], rebuilt with the same post-quantum primitives |
| `a-nobatch`, `a-nocoalesce` | Our scheme without batching / without coalescing (ablations); only `a-nocoalesce` is in the AWS runs, in E3 |
| E1 | Load against speed and delay |
| E2a, E2b | Cost of approval by batch size; by committee size |
| E3 | Savings from combining requests, by how skewed the targets are |

## 2. Where it stands

- **Built and tested:** the protocol, the baselines, the ablations, the test harness and the
  AWS automation.
- **Measured:** the full AWS run of 2026-12-31 finished, 200 of 200 runs. Its cluster is deleted.
- **Not done:** the paper text (milestone M11) and the open questions in section 6.
- **Branch:** work is on `anti-censorship-check`. It contains everything in `main` and
  `ec2-experiments` and has not been merged into either.

Main results (finding 59 in the plan has the details):

- AuthPQ-REDAC keeps up with 32 requests/s, then levels off at about 30. At 32/s its p95 delay
  is 18 s, against about 1.5 s for B-Liu and B-Xue. **It is not the fastest scheme; do not write
  that it is.**
- Approval per request with 32 members: 0.30 ms, against 0.66 (B-Li) and 0.56 (B-Liu). B-Xue
  is lower (0.10 ms), but it has a single redactor and no committee.
- Adaptations per 1,000 redactions: 758 down to 421 as targets get more skewed; the baselines
  need about 1,000.

## 3. Reading order

1. `IMPLEMENTATION_PLAN.md`: the main document. It is long, so read in this order:
   §0 (ground rules), §6 (experiments), §9 (milestones), findings 47–59 at the end of §9.1,
   §10 (decisions), §11 (changes the paper needs).
2. `results/README.md`: which results to use.
3. `README.md`: folder layout and commands.
4. `papers/Our Scheme/AuthPQ_REDAC_ConferenceV.md`: the paper. Its evaluation numbers are
   **predictions**, not measurements; replace them with the measured results.
5. `docs/baselines.md`: how the baselines were modelled, and its questions for the authors.

Findings are dated, and **a later finding overrides an earlier one**. For example, finding 47
introduced overlapping rounds, and finding 51 went back to executing one round at a time.
Some older text was not updated: `README.md` and a comment in `infra/remote/full.sh` say the
smoke check needs 40 requests/s, but the value in use is `SMOKE_MIN=25`.

## 4. Which file for which job

| Job | Look at |
|---|---|
| Change a protocol step | `internal/protocol/phase1` to `phase4` (one file per step, a README in each) |
| Coordinator, rounds, coalescing, ablations | `internal/cluster/coordinator.go` |
| Committee member behaviour | `internal/roles/member.go`, `internal/node/node.go` |
| Anti-censorship (overdue) rule | `internal/protocol/phase3/step1_batch_formation.go` (`CheckCensorship`), `step2_snapshot.go` (`CheckReference`), `test/attacks/censorship_test.go`, finding 55 |
| Cryptography | `internal/crypto/` (`pqch` is the chameleon hash), `params/pqch_params.json` |
| Smart contract and chain client | `contracts/BatchRegistry.sol`, `internal/ledger/besu/` |
| Baselines | `internal/baselines/`, `docs/baselines.md` |
| Experiment settings | `config/experiments/ec2_e1.json`, `ec2_e2a.json`, `ec2_e2b.json`, `ec2_e3.json` |
| How runs are executed | `cmd/runner`, `internal/orchestrate/`, `internal/harness/` |
| AWS session | `infra/cloud.sh`, `infra/full.sh`, `infra/remote/full.sh` |
| Figures | `plots/figures.py` |
| Security tests | `test/attacks/` |

## 5. Working flow

**Change code.** Edit, then run every test (needs Go 1.27):

```sh
CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test ./...
```

These run in memory. Tests on a live chain need Besu (commands in `README.md`) and also run
automatically at the start of every AWS session. Record a notable problem or decision as the
next numbered finding in the plan, then commit.

**Run the experiments on AWS.** This costs money (the last session was about $35, estimated)
and takes most of a day. Push first: the session uses the branch on GitHub. In AWS CloudShell, in
a clone of this branch:

```sh
sh infra/cloud.sh start      # sh infra/cloud.sh status shows the progress
```

It creates the cluster, runs all tests (gate), a short smoke run, then E1, E2a, E2b and E3. It
then saves everything to a private S3 bucket (`authpq-redac-results-<account id>`) and deletes
the cluster. Spot servers that AWS takes back are replaced automatically. Afterwards, check in
the AWS console that no `authpq` server is left.

**Make the figures.** The raw data is not in git: get `results/ec2-20261231/raw/` (0.9 GB) from
the previous owner or the S3 bucket. Install `plots/requirements.txt` in a Python virtual
environment, then run with its Python:

```sh
R=results/ec2-20261231
python -I plots/figures.py e1 $R/raw/E1
python -I plots/figures.py e2 $R/raw/E2b $R/raw/E3
python -I plots/figures.py e3 $R/raw/E3
```

The figures go to `results/ec2-20261231/figures/`, where the finished ones already are.

**Read one run.** `raw/<experiment>/<point>/<scheme>/<repeat>/`: start with `summary.json`, then
`rounds.jsonl`, `requests.csv` and `logs/`. Folders ending in `.failed-1` are lost attempts that
were repeated; ignore them.

## 6. Open work, in suggested order

1. **A-NoCoalesce in E3 finalized nothing at points `p03` and `p04`.** Cause unknown: overload
   or a bug. Start with `raw/E3/p03/a-nocoalesce/r00/` and compare with `p00`. Needs no AWS.
   Do not use this ablation in the paper until it is explained.
2. **Uncertain E1 points.** There are only 2 or 3 repeats per point. From 64 requests/s up some
   schemes vary a lot, and `E1/p03/b-liu/r02` overlapped a server loss. More repeats at 64 and
   128 are needed before stating a ratio. Needs AWS.
3. **Cost of the anti-censorship rule.** About 34 requests/s before it and 30 now, but other
   fixes came in between. Needs a run of the same code without the rule.
4. **Write the paper's evaluation** from the measured results, with the changes in plan §11. Also state
   the `T_max` limit on the reference block and that the rule needs synchronized clocks
   (findings 55 and 56).
5. **Known gap in the protocol:** a false round number can point members at the wrong
   coordinator (finding 55).
6. **Merge** `anti-censorship-check` into `main` once the owner agrees.
7. **Decisions D4 and D5** in plan §10 are still marked open.

## 7. Rules to keep

The full list is in plan §0. The ones most easily broken:

- Real cryptography only: no `sleep()` or fixed cost in place of work.
- No magic numbers in code: `test/lint` fails on them. Values go in `config/`, with a source.
- Treat all schemes the same, and never tune a value to improve a result.
- The paper reports AWS results only. Never mix them with local runs.
- Never weaken or skip a test to make a session pass.
- Say what the prototype does not provide, above all that its chameleon hash is **not
  key-exposure-free** (decision D1).
- The GitHub repository is public: never commit keys, passwords, account numbers, server
  addresses, `controller.log` or `watch.log`. Use your own AWS sign-in.
