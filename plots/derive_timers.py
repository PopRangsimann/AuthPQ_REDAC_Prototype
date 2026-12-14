"""Derive the protocol timers δ_net and Δ_S from measured runs (plan §8), for the environment
the runs were made in (pilot or EC2):

  δ_net = p99.9 of the member-to-member round trips every run's probe timed (netprobe.json).
          A round trip bounds the one-way delay from above, so the bound holds without
          assuming symmetric links.
  Δ_S   = p99.9 of a member's review of a proposal (snapshot checks and spot checks, the call
          included: round reports' review_ns, the slowest member) at the configured spot-check
          rate p and batch size m, plus δ_net. The paper: Δ_S exceeds the spot-check time plus
          the message-delay bound among committee members.

A p99.9 needs at least MIN_FOR_P999 values; with fewer, the maximum observed is reported and
marked as such (it is the p99.9 estimate the sample supports, and too few for EC2 results).

  python3 -I plots/derive_timers.py --p 0.1 --m 256 --probe <runs...> --review <runs...>
  python3 -I plots/derive_timers.py --pool --probe <runs...> --review <runs...>

--pool takes the reviews of every run regardless of p and m (each run's full-batch rounds). Use
it when the review time is not ordered by p and m, as on the pilot Mac, where its tail comes
from sharing cores with the previous round's execution: one Δ_S that covers every setting.

Each argument after --probe / --review is an experiment directory (results/<env>/raw/<name>)
or a run directory; every run below it is read.
"""
import argparse
import json
import math
import sys
from pathlib import Path

NS = 1e9
Q = 0.999  # plan §8: p99.9
# Source: an empirical p99.9 needs a sample with at least 10 values beyond it: 10 / (1 − Q).
MIN_FOR_P999 = math.ceil(10 / (1 - Q))


def run_dirs(roots):
    for root in roots:
        for rj in sorted(Path(root).rglob("run.json")):
            d = rj.parent
            rec = json.loads(rj.read_text())
            if not rec.get("error"):
                yield d


def quantile(xs, q):
    """Nearest-rank quantile (as internal/harness.Percentile); with fewer than MIN_FOR_P999
    values the maximum, flagged."""
    s = sorted(xs)
    if len(s) < MIN_FOR_P999:
        return s[-1], "max"
    k = math.ceil(q * len(s)) - 1
    return s[max(0, min(k, len(s) - 1))], "p99.9"


def probe_rtts(roots):
    out = []
    for d in run_dirs(roots):
        f = d / "netprobe.json"
        if f.exists():
            for rtts in json.loads(f.read_text())["rtt_ns"].values():
                out.extend(rtts)
    return out


def reviews(roots, p, m):
    """Review times of full-batch rounds; p = m = None takes every run (--pool)."""
    out = []
    for d in run_dirs(roots):
        cfg = json.loads((d / "config" / "protocol.json").read_text())
        if p is not None and (cfg["p"] != p or cfg["b_max"] != m):
            continue
        for line in (d / "rounds.jsonl").read_text().splitlines():
            r = json.loads(line)["report"]
            if r.get("m") == cfg["b_max"] and not r.get("error"):
                out.append(r["review_ns"])
    return out


def main(argv):
    a = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    a.add_argument("--p", type=float, help="configured spot-check rate")
    a.add_argument("--m", type=int, help="batch size Δ_S must cover (B_max)")
    a.add_argument("--pool", action="store_true", help="every run's reviews, whatever its p and m")
    a.add_argument("--probe", nargs="+", required=True)
    a.add_argument("--review", nargs="+", required=True)
    x = a.parse_args(argv[1:])
    if x.pool == (x.p is not None or x.m is not None) or (not x.pool and (x.p is None or x.m is None)):
        a.error("give --p and --m, or --pool")
    rtts = probe_rtts(x.probe)
    rev = reviews(x.review, x.p, x.m)
    if not rtts or not rev:
        raise SystemExit(f"no data: {len(rtts)} probe samples, {len(rev)} reviews")
    dnet, dnet_kind = quantile(rtts, Q)
    spot, spot_kind = quantile(rev, Q)
    out = {
        "delta_net_s": dnet / NS, "delta_net_from": f"{dnet_kind} of {len(rtts)} member-to-member round trips",
        "spot_check_s": spot / NS,
        "spot_check_from": (f"{spot_kind} of {len(rev)} reviews over every run" if x.pool
                            else f"{spot_kind} of {len(rev)} reviews at p = {x.p:g}, m = {x.m}"),
        "delta_s_s": (dnet + spot) / NS,
    }
    json.dump(out, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main(sys.argv)
