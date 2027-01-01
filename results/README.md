# Results: where everything is

**Use `ec2-20261231/`. It is the only complete set of results for the current code.**

| Folder | What it is |
|---|---|
| `ec2-20261231/figures/` | The paper's figures: `Fig2` (E1), `Fig3` (E2), `Fig4` (E3), each as `.pdf`, `.png` and `.csv` |
| `ec2-20261231/raw/` | Raw data of the 200 runs, 0.9 GB (not in git): `<experiment>/<point>/<scheme>/<repeat>/summary.json` |
| `ec2-20261231/sweep.log` | One line per run, in order |
| `ec2-run1/` | Logs of the first sweep (2026-12-14/15, before the overdue rule), for comparison only |
| `ec2-us-east-1-calibration/` | Logs of the calibration that the settings in `config/experiments/` cite |

What the results say: finding 59 in `IMPLEMENTATION_PLAN.md`. New EC2 sessions write to
`ec2/` and local runs to `pilot/`; both folders are created when needed.
Failed attempts of 2026-12-27/28/29 and the early pilot figures were removed on 2027-01-01;
they are in git history (commit `4c1029e`).
