"""Summarize an experiment's raw runs: one row per (point, scheme, repeat), read only from the
raw files the runner wrote (requests.csv, rounds.jsonl, run.json). Nothing is tuned here: every
number is recomputed from the records.

Usage: python3 -I plots/summarize.py results/pilot/raw/<experiment>
"""

import csv
import json
import math
import sys
from datetime import datetime
from pathlib import Path

NS = 1e9  # nanoseconds per second


def percentile(xs, q):
    """Nearest-rank percentile, as internal/harness.Percentile."""
    if not xs:
        return float("nan")
    xs = sorted(xs)
    return xs[max(0, math.ceil(q * len(xs)) - 1)]


def parse_time(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def run_row(rd: Path):
    rec = json.loads((rd / "run.json").read_text())
    row = {"dir": str(rd.relative_to(rd.parents[2])), "error": rec.get("error", "")}
    if row["error"]:
        return row
    s = rec["summary"]
    window = (parse_time(s["window_end"]) - parse_time(s["window_start"])).total_seconds()

    lat, outcomes = [], {}
    # Latency starts where the harness starts it (internal/harness Run.origin), as in
    # plots/figures.py: the scheduled time in the open loop, the send time under the in-flight
    # bound, which holds requests back.
    wl = json.loads((rd / "config" / "workload.json").read_text())
    origin = "sent_ns" if wl.get("outstanding_batches", 0) > 0 else "scheduled_ns"
    with open(rd / "requests.csv") as f:
        for r in csv.DictReader(f):
            if r["in_window"] != "true":
                continue
            outcomes[r["outcome"]] = outcomes.get(r["outcome"], 0) + 1
            if r["outcome"] == "finalized":
                lat.append((int(r["finalized_ns"]) - int(r[origin])) / NS)

    rounds = [json.loads(l)["report"] for l in (rd / "rounds.jsonl").read_text().splitlines() if l]
    ws, we = parse_time(s["window_start"]), parse_time(s["window_end"])
    if rounds and "start" in rounds[0]:  # window the rounds when they carry timestamps
        rounds = [r for r in rounds if ws <= parse_time(r["start"]) < we]
    ms = [r["m"] for r in rounds]
    exe = [r["execute_ns"] / NS for r in rounds]
    # Authorization from the eligible snapshot to the BAC (plots/figures.py compute_s): proposal,
    # review with spot checks, BAC; the Δ_S wait and the queue scan are excluded.
    auth = [(r.get("propose_ns", 0) + r["review_ns"] + r["bac_ns"]) / NS for r in rounds]
    errs = sum(1 for r in rounds if r.get("error"))
    chain = rec.get("chain") or {}
    row.update(
        offered=s["scheduled"] / window,
        scheduled=s["scheduled"],
        finalized=outcomes.get("finalized", 0),
        pending=outcomes.get("pending", 0),
        refused=outcomes.get("refused", 0),
        throughput=s["throughput"],
        p50=percentile(lat, 0.50),
        p95=percentile(lat, 0.95),
        rounds=len(rounds),
        round_errors=errs,
        m_mean=sum(ms) / len(ms) if ms else float("nan"),
        m_max=max(ms) if ms else 0,
        auth_p50=percentile(auth, 0.5),
        exec_p50=percentile(exe, 0.5),
        late_blocks=chain.get("late_blocks", ""),
        max_interval=chain.get("max_interval_ns", 0) / NS,
        rounds_windowed="start" in (rounds[0] if rounds else {}),
    )
    return row


def main(exp: Path):
    rows = [run_row(p.parent) for p in sorted(exp.glob("p*/*/r*/run.json"))]
    cols = ["dir", "offered", "throughput", "finalized", "scheduled", "pending", "refused", "p50", "p95",
            "rounds", "round_errors", "m_mean", "m_max", "auth_p50", "exec_p50", "late_blocks", "max_interval"]
    print("\t".join(cols))
    for r in rows:
        if r["error"]:
            print(f"{r['dir']}\tERROR: {r['error'].splitlines()[0]}")
            continue
        print("\t".join(f"{r[c]:.3g}" if isinstance(r[c], float) else str(r[c]) for c in cols))
    if rows and not all(r.get("rounds_windowed", True) for r in rows if not r["error"]):
        print("note: some runs' round reports carry no timestamps; their round columns include the warm-up and drain")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
