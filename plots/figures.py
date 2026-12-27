"""Draw the paper's three figures (plan §6) from an experiment's raw runs, and write the table
behind each figure next to it. Every number is recomputed from the files the runner wrote
(run.json, requests.csv, rounds.jsonl, metrics.json, config/*.json); nothing is tuned here.

One graph per experiment, AuthPQ-REDAC against B-Li, B-Liu and B-Xue:
  python3 -I plots/figures.py e1 results/ec2/raw/E1
  python3 -I plots/figures.py e2 results/ec2/raw/E2b results/ec2/raw/E3
  python3 -I plots/figures.py e3 results/ec2/raw/E3
The detailed two-panel figures (ablations, p sweep, references) are e1-detail <E1>,
e2-detail <E2a> <E2b> and e3-detail <E3>; they write the same file names under figures/detail/.

Output goes to results/<env>/figures/ (env = pilot or ec2, from the experiment file), under the
paper's figure numbers: Fig2 (E1), Fig3 (E2), Fig4 (E3), each as .pdf (for LaTeX), .png
(preview) and .csv (the table behind it; Fig3a.csv and Fig3b.csv for E2's two panels).
"""

import collections
import csv
import json
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("pdf")
import matplotlib.pyplot as plt  # noqa: E402
from scipy import stats  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))  # -I leaves the script's own folder off the path
from summarize import NS, parse_time, percentile  # noqa: E402

# --- presentation constants -------------------------------------------------------------------
# Column width of the IEEE conference template (\columnwidth = 3.5 in); two panels side by side.
COLUMN_IN = 3.5
HEIGHT_IN = 1.75
FONT_PT = 7  # IEEE figure text: 7–8 pt at print size
# Characters of sans-serif text per em of font size: an average glyph is about 0.5 em wide, so
# 2 per em; 1.8 leaves a margin for wide glyphs. Only used to wrap the footnote.
CAVEAT_EM_PER_PT = 1.8
CONFIDENCE = 0.95  # plan §5: 95 % confidence intervals across repeats

# Scheme colours: fixed slot per scheme (dataviz reference palette, light mode, validated
# 2026-12-12: worst adjacent CVD ΔE 11.8, normal-vision ΔE 20.5). Slots never move when a scheme
# is absent. Four slots are below 3:1 against white, so every scheme also has its own marker
# and each figure ships its table (the palette's relief rule).
SCHEMES = {
    "authpq": ("AuthPQ-REDAC", "#257de0", "o"),
    "a-nobatch": ("A-NoBatch", "#f47230", "s"),
    "a-nocoalesce": ("A-NoCoalesce", "#00b894", "^"),
    "b-li": ("B-Li [1]", "#f2a600", "D"),
    "b-liu": ("B-Liu [26]", "#ee7fac", "v"),
    "b-xue": ("B-Xue [32]", "#008a17", "P"),
}
# Fig. 2 (E1) compares AuthPQ-REDAC with the three baselines only, as the paper's E1 text does
# (Section VI, Experiment 1); the ablations' E1 rows stay in Fig2.csv. Their effects are shown
# where each is isolated: no batching is m = 1 in Fig. 3(a), no coalescing is drawn in Fig. 4.
E1_PLOTTED = ("authpq", "b-li", "b-liu", "b-xue")
# Ordinal ramp for the spot-check rate p (one hue, light→dark; validated --ordinal).
P_RAMP = ["#84b9f3", "#257de0", "#0f4a96"]
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"


def style():
    plt.rcParams.update({
        "font.size": FONT_PT, "axes.titlesize": FONT_PT, "axes.labelsize": FONT_PT,
        "xtick.labelsize": FONT_PT - 1, "ytick.labelsize": FONT_PT - 1, "legend.fontsize": FONT_PT - 1,
        "pdf.fonttype": 42, "ps.fonttype": 42,  # embed TrueType: required by IEEE PDF eXpress
        "axes.edgecolor": AXIS, "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
        "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
        "grid.color": GRID, "grid.linewidth": 0.5, "lines.linewidth": 1.0, "lines.markersize": 3.5,
        "legend.frameon": False, "text.color": INK,
    })


# --- reading runs -----------------------------------------------------------------------------

def load_runs(exp: Path):
    """Every completed run of an experiment, with its point, scheme, resolved config and records.
    Failed runs are listed and skipped (the runner already kept them out of the results)."""
    x = json.loads((exp / "experiment.json").read_text())
    runs, failed = [], []
    for rj in sorted(exp.glob("p*/*/r*/run.json")):
        rd = rj.parent
        rec = json.loads(rj.read_text())
        if rec.get("error"):
            failed.append(str(rd.relative_to(exp)))
            continue
        cfg = json.loads((rd / "config" / "protocol.json").read_text())
        wl = json.loads((rd / "config" / "workload.json").read_text())
        s = rec["summary"]
        ws, we = parse_time(s["window_start"]), parse_time(s["window_end"])
        rounds = [json.loads(l)["report"] for l in (rd / "rounds.jsonl").read_text().splitlines() if l]
        # Baseline entry nodes' per-request reports (docs/baselines.md); none for AuthPQ-REDAC.
        bf = rd / "baseline.jsonl"
        breqs = [json.loads(l)["report"] for l in bf.read_text().splitlines() if l] if bf.exists() else []
        runs.append(dict(dir=rd, point=rec["task"]["point"], scheme=rec["task"]["scheme"],
                         repeat=rec["task"]["repeat"], over=rec.get("point", {}), cfg=cfg, wl=wl,
                         summary=s, ws=ws, we=we, rounds=rounds, breqs=breqs))
    if failed:
        print(f"{exp.name}: skipped {len(failed)} failed run(s): {', '.join(failed)}", file=sys.stderr)
    return x, runs


def in_window(r, run, key="start"):
    return run["ws"] <= parse_time(r[key]) < run["we"]


def is_baseline(run):
    return run["cfg"]["scheme"] != "authpq"


def window_breqs(run, key="start"):
    """A baseline's requests in the window that were written to the ledger (no error)."""
    return [r for r in run["breqs"] if in_window(r, run, key) and not r.get("error")]


def window_rounds(run, key="start"):
    return [r for r in run["rounds"] if in_window(r, run, key)]


def requests(run):
    """Outcomes and latencies of the window's requests. Latency starts where the harness starts
    it (internal/harness Run.origin): the scheduled time in the open loop, the send time under
    the in-flight bound, which holds requests back."""
    out = defaultdict(int)
    lat = []
    origin = "sent_ns" if run["wl"].get("outstanding_batches", 0) > 0 else "scheduled_ns"
    with open(run["dir"] / "requests.csv") as f:
        for r in csv.DictReader(f):
            if r["in_window"] != "true":
                continue
            out[r["outcome"]] += 1
            if r["outcome"] == "finalized":
                lat.append((int(r["finalized_ns"]) - int(r[origin])) / NS)
    return out, lat


def counters(run):
    """Window deltas (end − start snapshot) summed over every node: ops, CPU, ledger by method."""
    m = json.loads((run["dir"] / "metrics.json").read_text())
    ops, gas, txs, calldata = defaultdict(int), defaultdict(int), defaultdict(int), defaultdict(int)
    cpu = 0
    for node, end in m["end"]["nodes"].items():
        start = m["start"]["nodes"].get(node, {})
        for k, v in end.get("Ops", {}).items():
            ops[k] += v - start.get("Ops", {}).get(k, 0)
        cpu += (end["CPUUser"] + end["CPUSys"]) - (start.get("CPUUser", 0) + start.get("CPUSys", 0))
        for meth, v in (end.get("Ledger") or {}).items():
            s0 = (start.get("Ledger") or {}).get(meth, {})
            gas[meth] += v["Gas"] - s0.get("Gas", 0)
            txs[meth] += v["Txs"] - s0.get("Txs", 0)
            calldata[meth] += v["Calldata"] - s0.get("Calldata", 0)
    return dict(ops=ops, cpu_s=cpu / NS, gas=gas, txs=txs, calldata=calldata)


# --- aggregation across repeats ---------------------------------------------------------------

def mean_ci(xs):
    """Mean and the half-width of its two-sided CONFIDENCE interval (Student t over repeats);
    half-width is nan with a single repeat."""
    xs = [x for x in xs if not math.isnan(x)]
    if not xs:
        return float("nan"), float("nan")
    if len(xs) == 1:
        return xs[0], float("nan")
    t = stats.t.ppf(0.5 + CONFIDENCE / 2, len(xs) - 1)
    return statistics.fmean(xs), t * statistics.stdev(xs) / math.sqrt(len(xs))


def group(runs, key):
    g = defaultdict(list)
    for r in runs:
        g[key(r)].append(r)
    return g


def write_table(path: Path, rows, cols):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({c: (f"{r[c]:.6g}" if isinstance(r[c], float) else r[c]) for c in cols})
    print(f"wrote {path}")


def save(fig, d: Path, name: str):
    fig.savefig(d / f"{name}.pdf")
    fig.savefig(d / f"{name}.png", dpi=300)  # preview only; the paper uses the PDF
    print(f"wrote {d / name}.pdf (+ .png preview)")


DETAIL = False  # set by main for the e*-detail commands: they write under figures/detail/


OUT = None  # set by main: the figures folder next to the raw data given (results/<env>/figures)


def out_dir(x):
    d = OUT if OUT is not None else Path("results") / x["env"] / "figures"
    if DETAIL:
        d = d / "detail"
    d.mkdir(parents=True, exist_ok=True)
    return d


def errbar(ax, xs, ys, es, scheme, hollow=None, **kw):
    label, color, marker = SCHEMES[scheme]
    ax.plot(xs, ys, color=color, marker=marker, label=label, zorder=3, **kw)
    if any(not math.isnan(e) for e in es):
        ax.errorbar(xs, ys, yerr=[0 if math.isnan(e) else e for e in es], fmt="none", ecolor=color,
                    elinewidth=0.6, capsize=1.5, zorder=2)
    for i, h in enumerate(hollow or []):
        if h:  # a point to read with care; the caller says why in the footnote
            ax.plot([xs[i]], [ys[i]], marker=marker, markerfacecolor="white", markeredgecolor=color,
                    linestyle="none", zorder=4)


# At most this many legend entries per row above a two-panel column figure: six labels of
# "AuthPQ-REDAC" width do not fit in 3.5 in at the legend's font size.
LEGEND_MAX_COLS = 3


# Decades of log axis added above the data of E2 panel (b) for its three-entry legend: at
# this figure's height one entry is about half a decade tall.
LEGEND_DECADES = 1.5


# The paper's figure numbers (papers/Our Scheme/AuthPQ_REDAC_ConferenceV.md: Fig. 1 is the
# system model, then fig:e2e, fig:authorization, fig:coalescing in Section VI). Each figure's
# files are named after its number (Fig2.pdf, Fig2.png, Fig2.csv, ...), so a file is found by
# the number the paper cites; inside, the panels are (a) and (b), as the captions cite them.
# If the paper's figures are renumbered, change them here.
FIG_NUMBER = {"e2e": 2, "authorization": 3, "coalescing": 4}


def fig_name(key, panel=""):
    return f"Fig{FIG_NUMBER[key]}{panel}"


def legend_cols(labels):
    """As few rows as LEGEND_MAX_COLS allows, with the entries spread evenly over them (four
    entries make two rows of two, not three and one)."""
    rows = math.ceil(len(labels) / LEGEND_MAX_COLS)
    return math.ceil(len(labels) / rows)


def caveat(fig, x, runs, *notes):
    """One footnote line under both panels: environment, repeats, and any reading notes. Laid out
    by the constrained-layout engine, so it never overlaps the axis labels."""
    reps = sorted({r["repeat"] for r in runs})
    parts = [f"{x['env']}, R = {len(reps)}"]
    if x["env"] != "ec2":
        parts.append("local pilot, not for the paper")
    if any(is_baseline(r) for r in runs):
        parts.append("baselines: post-quantum re-instantiations (docs/baselines.md)")
    parts += list(notes)
    # Packed greedily into lines that fit the figure width, so no note is cut at the edges.
    width = int(fig.get_figwidth() * 72 / (FONT_PT - 2) * CAVEAT_EM_PER_PT)
    lines = [""]
    for part in parts:
        cand = f"{lines[-1]} · {part}" if lines[-1] else part
        if len(cand) <= width or not lines[-1]:
            lines[-1] = cand
        else:
            lines.append(part)
    fig.supxlabel("\n".join(lines), fontsize=FONT_PT - 2, color=INK2)


# --- E1 -----------------------------------------------------------------------------------------

def e1(exp: Path):
    x, runs = load_runs(exp)
    rows = []
    for (pt, sc), rs in sorted(group(runs, lambda r: (r["point"], r["scheme"])).items()):
        per = []
        for r in rs:
            out, lat = requests(r)
            window = (r["we"] - r["ws"]).total_seconds()
            per.append(dict(offered=r["summary"]["scheduled"] / window, thr=r["summary"]["throughput"],
                            p50=percentile(lat, 0.5), p95=percentile(lat, 0.95), p99=percentile(lat, 0.99),
                            pending=out.get("pending", 0), refused=out.get("refused", 0)))
        row = dict(point=pt, scheme=sc, rate=float(rs[0]["wl"]["rate"]), repeats=len(rs))
        for k in ("offered", "thr", "p50", "p95", "p99"):
            row[k], row[k + "_ci"] = mean_ci([p[k] for p in per])
        row["pending_max"] = max(p["pending"] for p in per)
        row["refused_max"] = max(p["refused"] for p in per)
        rows.append(row)

    fig, (a, b) = plt.subplots(1, 2, figsize=(COLUMN_IN, HEIGHT_IN), layout="constrained")
    plotted = [r for r in rows if r["scheme"] in E1_PLOTTED]
    by = group(plotted, lambda r: r["scheme"])
    lim = max(r["rate"] for r in plotted)
    a.plot([0, lim], [0, lim], color=AXIS, linestyle="--", linewidth=0.6, zorder=1)  # all offered load served
    for sc in E1_PLOTTED:
        if sc not in by:
            continue
        rs = sorted(by[sc], key=lambda r: r["rate"])
        xs = [r["rate"] for r in rs]
        errbar(a, xs, [r["thr"] for r in rs], [r["thr_ci"] for r in rs], sc)
        errbar(b, xs, [r["p95"] for r in rs], [r["p95_ci"] for r in rs], sc,
               hollow=[r["pending_max"] > 0 for r in rs])
    a.set(xlabel="Offered load λ (req/s)", ylabel="Completed (req/s)", title="(a) Throughput")
    b.set(xlabel="Offered load λ (req/s)", ylabel="p95 latency (s)", title="(b) p95 latency", yscale="log")
    a.set_ylim(bottom=0)
    a.set_xlim(left=0)
    b.set_xlim(left=0)
    handles, labels = a.get_legend_handles_labels()
    fig.legend(handles, labels, loc="outside upper center", ncol=legend_cols(labels))
    notes = ["hollow: requests still pending, p95 of finalized only"] if any(r["pending_max"] > 0 for r in plotted) else []
    if any(math.isnan(r["p95"]) for r in plotted):
        notes.append("no point: no request of the window finalized")
    caveat(fig, x, runs, *notes)
    d = out_dir(x)
    save(fig, d, fig_name("e2e"))
    write_table(d / f"{fig_name('e2e')}.csv", rows, ["point", "scheme", "rate", "repeats", "offered", "offered_ci", "thr", "thr_ci",
                                          "p50", "p50_ci", "p95", "p95_ci", "p99", "p99_ci", "pending_max", "refused_max"])


# --- E2 -----------------------------------------------------------------------------------------

def auth_rounds(run):
    """Rounds in the window whose authorization completed (Execute ran, so Phase 3 returned
    no error) on a snapshot of exactly the fixed m (B_min = B_max). An error in the later
    execution of one batch does not change the authorization just measured, so it does not
    exclude the round; a failed authorization does."""
    m = run["cfg"]["b_max"]
    return [r for r in window_rounds(run)
            if r["execute_ns"] > 0 and r["m"] == m and run["cfg"]["b_min"] == m]


def compute_s(r):
    """Authorization computation of one round, from the eligible snapshot to the BAC (the paper's
    definition, plan §6 E2): proposal, review (with spot checks), BAC. The Δ_S wait
    (spot_wait_ns) and the eligibility scan before the snapshot (eligibility_ns) are timed
    separately and excluded."""
    if "eligibility_ns" not in r:
        raise SystemExit("round reports without eligibility_ns: proposal time includes the queue scan; rerun")
    return (r["propose_ns"] + r["review_ns"] + r["bac_ns"]) / NS


def baseline_auth_s(q):
    """A baseline's authorization of one request: the entry node's check plus the approval
    round (B-Li step 3, B-Liu step 1), the counterpart of compute_s / m. Staging, queueing,
    adaptation and the ledger write are excluded, as they are for AuthPQ-REDAC."""
    return (q["check_ns"] + q["approve_ns"]) / NS


def e2_rows(runs):
    rows, short = [], 0
    for (pt, sc), rs in sorted(group(runs, lambda r: (r["point"], r["scheme"])).items()):
        per_batch, per_req, spot, scan, queued, nrounds = [], [], [], [], [], []
        for r in rs:
            if is_baseline(r):
                bq = window_breqs(r)
                nrounds.append(len(bq))
                if bq:
                    per_req.append(statistics.median(baseline_auth_s(q) for q in bq))
                continue
            ar = auth_rounds(r)
            short += len([q for q in window_rounds(r) if q["m"] != r["cfg"]["b_max"]])
            nrounds.append(len(ar))
            if not ar:
                continue
            m = r["cfg"]["b_max"]
            per_batch.append(statistics.median(compute_s(q) for q in ar))
            per_req.append(statistics.median(compute_s(q) / m for q in ar))
            spot.append(statistics.median(q["spot_wait_ns"] / NS for q in ar))
            scan.append(statistics.median(q["eligibility_ns"] / NS for q in ar))
            queued.append(statistics.median(q["queued"] for q in ar))
        c = rs[0]["cfg"]
        row = dict(point=pt, scheme=sc, m=c["b_max"], n=c["n"], t=c["t"], p=c["p"],
                   delta_s=parse_duration(c["delta_s"]), repeats=len(rs), rounds_min=min(nrounds),
                   procs=busy_processes(rs[0]), cores=host_cores(rs[0]))
        if sc != "authpq" and not is_baseline(rs[0]):
            continue  # the ablations are not part of E2
        row["per_batch_s"], row["per_batch_ci"] = mean_ci(per_batch)
        row["per_req_s"], row["per_req_ci"] = mean_ci(per_req)
        row["spot_wait_s"], _ = mean_ci(spot)
        row["scan_s"], _ = mean_ci(scan)
        row["queued"], _ = mean_ci(queued)
        rows.append(row)
    return rows, short


def round_gas(run, rounds, c):
    """Gas of the given rounds, by component, from the round reports (no window-edge effect):
    the executor's lock, finalize and expiry gas as reported per round, plus t shares per
    adaptation at the window's mean gas per share transaction. None for reports written before
    rounds carried their gas (the caller then divides window counters by ended rounds)."""
    if not rounds or "lock_gas" not in rounds[0]:
        return None
    share_txs = c["txs"].get("submitShare", 0)
    per_share = c["gas"].get("submitShare", 0) / share_txs if share_txs else 0.0
    t = run["cfg"]["t"]
    return dict(lock=sum(q["lock_gas"] + q.get("expire_gas", 0) for q in rounds),
                shares=sum(q["adaptations"] * t * per_share for q in rounds),
                finalize=sum(q["finalize_gas"] for q in rounds))


def busy_processes(run):
    """Members that compute at the same time on one CPU set in the review step: all n members
    verify the same batch in parallel (the other processes are idle then). When the topology
    pins members to CPUs (EC2), this is the most members sharing one pinned set on one host;
    otherwise it is every member, all on the runner's host."""
    t = json.loads((run["dir"] / "config" / "topology.json").read_text())
    ms = t["members"]
    if ms and all(m.get("cpus") for m in ms):
        sets = collections.Counter((m["listen"].rsplit(":", 1)[0], m["cpus"]) for m in ms)
        return max(sets.values())
    return len(ms)


def host_cores(run):
    """CPU cores available to the processes counted by busy_processes: one pinned set (counted
    as 1) when members are pinned, else the cores of the runner's host from its environment
    record."""
    t = json.loads((run["dir"] / "config" / "topology.json").read_text())
    ms = t["members"]
    if ms and all(m.get("cpus") for m in ms):
        return 1
    envs = sorted(run["dir"].parents[2].glob("env-*.json"))
    return json.loads(envs[-1].read_text())["num_cpu"] if envs else float("nan")


def parse_duration(s):
    """Go duration strings as written in the configs (e.g. "1s", "100ms", "2m")."""
    units = [("ms", 1e-3), ("us", 1e-6), ("µs", 1e-6), ("ns", 1e-9), ("h", 3600), ("m", 60), ("s", 1)]
    for u, f in units:
        if s.endswith(u) and s[: -len(u)].replace(".", "", 1).isdigit():
            return float(s[: -len(u)]) * f
    raise ValueError(f"unsupported duration {s!r}")


def e2(exp_a: Path, exp_b: Path):
    xa, ra = load_runs(exp_a)
    xb, rb = load_runs(exp_b)
    rows_a, short_a = e2_rows(ra)
    rows_b, short_b = e2_rows(rb)
    for name, short in (("E2a", short_a), ("E2b", short_b)):
        if short:
            print(f"{name}: {short} round(s) in the window did not hold the fixed m and were left out", file=sys.stderr)

    fig, (a, b) = plt.subplots(1, 2, figsize=(COLUMN_IN, HEIGHT_IN), layout="constrained")
    ps = sorted({r["p"] for r in rows_a})
    if len(ps) > len(P_RAMP):
        raise SystemExit(f"E2a has {len(ps)} values of p; the ordinal ramp has {len(P_RAMP)} steps")
    ramp = P_RAMP if len(ps) == len(P_RAMP) else P_RAMP[-len(ps):]
    for p, color in zip(ps, ramp):
        rs = sorted((r for r in rows_a if r["p"] == p and r["scheme"] == "authpq"), key=lambda r: r["m"])
        xs = [r["m"] for r in rs]
        a.plot(xs, [r["per_req_s"] * 1e3 for r in rs], color=color, marker="o", label=f"p = {p:g}", zorder=3)
        es = [r["per_req_ci"] * 1e3 for r in rs]
        if any(not math.isnan(e) for e in es):
            a.errorbar(xs, [r["per_req_s"] * 1e3 for r in rs], yerr=[0 if math.isnan(e) else e for e in es],
                       fmt="none", ecolor=color, elinewidth=0.6, capsize=1.5)
    # Reference, same unit: the Δ_S wait spread over the batch (it is a wait, not computation).
    ms = sorted({r["m"] for r in rows_a})
    ds = {r["delta_s"] for r in rows_a}
    if len(ds) == 1:
        d = ds.pop()
        a.plot(ms, [d / m * 1e3 for m in ms], color=INK2, linestyle="--", linewidth=0.7, label=r"$\Delta_S$ / m (wait)")
    # Reference, same unit: the baselines authorize each request alone, so their cost does not
    # depend on m; measured in E2b at E2a's committee size.
    n_a = rows_a[0]["n"]
    for sc in ("b-li", "b-liu"):
        ref = [r for r in rows_b if r["scheme"] == sc and r["n"] == n_a and not math.isnan(r["per_req_s"])]
        if ref:
            label, color, _ = SCHEMES[sc]
            a.plot(ms, [ref[0]["per_req_s"] * 1e3] * len(ms), color=color, linestyle=":", linewidth=0.9,
                   label=label, zorder=2)
    a.set(xscale="log", yscale="log", xlabel="Batch size m", ylabel="Per-request auth. (ms)",
          title="(a) Amortized, n = %d" % rows_a[0]["n"])
    # Panel (a)'s six entries do not fit inside the panel without covering data: they go above
    # the figure, as in E1 and E3.
    handles, labels = a.get_legend_handles_labels()
    fig.legend(handles, labels, loc="outside upper center", ncol=legend_cols(labels))

    # Per request for every scheme (AuthPQ-REDAC: one batch's authorization / m), so the
    # baselines, which authorize requests one at a time, share the axis.
    for sc in SCHEMES:
        rs = sorted((r for r in rows_b if r["scheme"] == sc), key=lambda r: r["n"])
        if rs:
            errbar(b, [r["n"] for r in rs], [r["per_req_s"] * 1e3 for r in rs],
                   [r["per_req_ci"] * 1e3 for r in rs], sc,
                   hollow=[r["procs"] > r["cores"] for r in rs])
    # Log axis: the time spans orders of magnitude once the host is oversubscribed.
    b.set(xlabel="Committee size n", ylabel="Per-request auth. (ms)",
          title="(b) Per request, m = %d" % rows_b[0]["m"], yscale="log")
    b.set_xticks(sorted({r["n"] for r in rows_b}))
    if len({r["scheme"] for r in rows_b}) > 1:
        # The legend takes a band above every curve: the axis is extended by LEGEND_DECADES
        # above the highest point, so no entry covers data.
        lo, hi = b.get_ylim()
        b.set_ylim(lo, hi * 10 ** LEGEND_DECADES)
        b.legend(loc="upper left", fontsize=FONT_PT - 2)
    notes = []
    if any(r["procs"] > r["cores"] for r in rows_b):
        notes.append("hollow: more members than CPU cores (or pinned CPU sets), so members queue for a core")
    caveat(fig, xa, ra + rb, *notes)
    d = out_dir(xa)
    save(fig, d, fig_name("authorization"))
    cols = ["point", "scheme", "m", "n", "t", "p", "delta_s", "repeats", "rounds_min", "per_req_s", "per_req_ci",
            "per_batch_s", "per_batch_ci", "spot_wait_s", "scan_s", "queued", "procs", "cores"]
    write_table(d / f"{fig_name('authorization', 'a')}.csv", rows_a, cols)
    write_table(d / f"{fig_name('authorization', 'b')}.csv", rows_b, cols)


# --- E3 -----------------------------------------------------------------------------------------

def zipf_expected_distinct(n, s, m):
    """E|Ω| for m independent Zipf(s) draws over n batches (weights (k+1)^−s, as
    internal/workload.Zipf.ExpectedDistinct)."""
    w = [(k + 1) ** -s for k in range(n)]
    tot = sum(w)
    return sum(1 - (1 - x / tot) ** m for x in w)


def e3(exp: Path):
    x, runs = load_runs(exp)
    base_n = x["workload"]["n_batches"]
    rows = []
    for (pt, sc), rs in sorted(group(runs, lambda r: (r["point"], r["scheme"])).items()):
        per = []
        for r in rs:
            if is_baseline(r):
                bq = window_breqs(r)
                ended = len(window_breqs(r, "end"))
                if not bq or not ended:
                    continue
                c = counters(r)
                updates = c["txs"].get("updateBatch", 0) + c["txs"].get("updateTx", 0)
                # Ledger counters count mined writes only, as `ended` does; CPU and the crypto
                # operations are spent by every request that reached its update, mined or not
                # (a saturated chain times some out), so they are divided by those requests.
                worked = len([q for q in r["breqs"] if in_window(q, r, "end") and q.get("adapt_ns")]) or ended
                per.append(dict(
                    adapt_per_k=1000 * updates / ended, expected_per_k=float("nan"), omega_over_m=float("nan"),
                    deferred=0, gas_per=sum(c["gas"].values()) / ended, gas_lock=0.0, gas_shares=0.0,
                    gas_finalize=0.0, txs_per=sum(c["txs"].values()) / ended,
                    calldata_per=sum(c["calldata"].values()) / ended,
                    merkle_per=c["ops"]["merkle_node_hash"] / worked,
                    partadapt_per=c["ops"]["pqch_partadapt"] / worked,
                    verifyshare_per=c["ops"]["pqch_verifyshare"] / worked,
                    combine_per=c["ops"]["pqch_combine"] / worked,
                    cpu_per=c["cpu_s"] / worked, rounds=0, executed=len(bq),
                    timed_out=worked - ended))
                continue
            wr = [q for q in window_rounds(r) if q["executed"] > 0]
            executed = sum(q["executed"] for q in wr)
            if not executed:
                continue
            # Counters are window snapshots; the redactions they pay for are those of rounds that
            # end inside the window (gas is spent at execution, at the end of a round).
            ended = sum(q["executed"] for q in window_rounds(r, "end"))
            c = counters(r)
            rg = round_gas(r, wr, c)
            nb, s = r["wl"]["n_batches"], r["wl"]["skew"]
            per.append(dict(
                adapt_per_k=1000 * sum(q["adaptations"] for q in wr) / executed,
                expected_per_k=1000 * sum(zipf_expected_distinct(nb, s, q["executed"]) for q in wr) / executed,
                # |Ω_r| / m_exec: batches adapted per executed request. Only the coalesced scheme has
                # one adaptation per touched batch; "batches" also counts deferred requests' batches.
                omega_over_m=(statistics.fmean(q["adaptations"] / q["executed"] for q in wr)
                              if r["cfg"]["transitions"] == "per_batch" else float("nan")),
                deferred=sum(q["deferred"] for q in wr),
                **(dict(gas_per=sum(rg.values()) / executed, gas_lock=rg["lock"] / executed,
                        gas_shares=rg["shares"] / executed, gas_finalize=rg["finalize"] / executed) if rg else dict(
                    gas_per=sum(c["gas"].values()) / ended if ended else float("nan"),
                    gas_lock=c["gas"].get("lock", 0) / ended if ended else float("nan"),
                    gas_shares=c["gas"].get("submitShare", 0) / ended if ended else float("nan"),
                    gas_finalize=c["gas"].get("finalize", 0) / ended if ended else float("nan"))),
                txs_per=sum(c["txs"].values()) / ended if ended else float("nan"),
                calldata_per=sum(c["calldata"].values()) / ended if ended else float("nan"),
                merkle_per=c["ops"]["merkle_node_hash"] / ended if ended else float("nan"),
                partadapt_per=c["ops"]["pqch_partadapt"] / ended if ended else float("nan"),
                verifyshare_per=c["ops"]["pqch_verifyshare"] / ended if ended else float("nan"),
                combine_per=c["ops"]["pqch_combine"] / ended if ended else float("nan"),
                cpu_per=c["cpu_s"] / ended if ended else float("nan"),
                rounds=len(wr), executed=executed, timed_out=0))
        if not per:
            continue
        row = dict(point=pt, scheme=sc, skew=float(rs[0]["wl"]["skew"]), n_batches=rs[0]["wl"]["n_batches"],
                   repeats=len(rs), rounds_min=min(p["rounds"] for p in per),
                   executed_min=min(p["executed"] for p in per))
        for k in per[0]:
            if k not in ("rounds", "executed"):
                row[k], row[k + "_ci"] = mean_ci([p[k] for p in per])
        rows.append(row)

    fig, (a, b) = plt.subplots(1, 2, figsize=(COLUMN_IN, HEIGHT_IN), layout="constrained")
    main = [r for r in rows if r["n_batches"] == base_n]
    sens = [r for r in rows if r["n_batches"] != base_n]
    for sc in SCHEMES:
        rs = sorted((r for r in main if r["scheme"] == sc), key=lambda r: r["skew"])
        if not rs:
            continue
        xs = [r["skew"] for r in rs]
        errbar(a, xs, [r["adapt_per_k"] for r in rs], [r["adapt_per_k_ci"] for r in rs], sc)
        errbar(b, xs, [r["gas_per"] / 1e6 for r in rs], [r["gas_per_ci"] / 1e6 for r in rs], sc)
        if sc == "authpq":  # analytic reference: independent Zipf draws, per round's executed count
            a.plot(xs, [r["expected_per_k"] for r in rs], color=INK2, linestyle="--", linewidth=0.7,
                   label=r"E$|\Omega_r|$ (Zipf)", zorder=1)
        for r in (q for q in sens if q["scheme"] == sc):
            _, color, marker = SCHEMES[sc]
            for ax, y in ((a, r["adapt_per_k"]), (b, r["gas_per"] / 1e6)):
                ax.plot([r["skew"]], [y], marker=marker, markerfacecolor="white", markeredgecolor=color,
                        linestyle="none", zorder=4)

    a.set(xlabel="Zipf skew s", ylabel="Adaptations / 1,000 redactions", title="(a) PQCH adaptations")
    b.set(xlabel="Zipf skew s", ylabel="Gas per redaction (M)", title="(b) Ledger cost")
    a.set_ylim(bottom=0)
    b.set_ylim(bottom=0)
    handles, labels = a.get_legend_handles_labels()
    fig.legend(handles, labels, loc="outside upper center", ncol=legend_cols(labels))
    notes = [f"hollow: N_batches = {sens[0]['n_batches']} (base {base_n})"] if sens else []
    caveat(fig, x, runs, *notes)
    d = out_dir(x)
    save(fig, d, fig_name("coalescing"))
    keys = ["adapt_per_k", "expected_per_k", "omega_over_m", "deferred", "gas_per", "gas_lock", "gas_shares",
            "gas_finalize", "txs_per", "calldata_per", "merkle_per", "partadapt_per", "verifyshare_per",
            "combine_per", "cpu_per", "timed_out"]
    cols = ["point", "scheme", "skew", "n_batches", "repeats", "rounds_min", "executed_min"]
    for k in keys:
        cols += [k, k + "_ci"]
    write_table(d / f"{fig_name('coalescing')}.csv", rows, cols)



# --- One graph per experiment: AuthPQ-REDAC against the three compared schemes ------------------
# Each experiment is reported as a single graph with one line per scheme (ours and the three
# compared papers), measuring the whole system rather than its parts. The ablations, the p
# sweep and the analytic references stay in the detailed figures (e1-detail, e2-detail,
# e3-detail) and in the tables.

COMPARED = ("authpq", "b-li", "b-liu", "b-xue")
SINGLE_HEIGHT_IN = 2.3  # one panel, one column: room for a two-row legend above the axes


def single_axes():
    fig, ax = plt.subplots(figsize=(COLUMN_IN, SINGLE_HEIGHT_IN), layout="constrained")
    return fig, ax


def single_legend(fig, ax):
    handles, labels = ax.get_legend_handles_labels()
    fig.legend(handles, labels, loc="outside upper center", ncol=legend_cols(labels))


def e1_single(exp: Path):
    """E1 as one graph: completed redactions per second against p95 end-to-end latency, one
    curve per scheme, points in order of offered load."""
    x, runs = load_runs(exp)
    rows = []
    for (pt, sc), rs in sorted(group(runs, lambda r: (r["point"], r["scheme"])).items()):
        if sc not in COMPARED:
            continue
        thr, p95, pend = [], [], 0
        for r in rs:
            out, lat = requests(r)
            thr.append(r["summary"]["throughput"])
            p95.append(percentile(lat, 0.95))
            pend = max(pend, out.get("pending", 0))
        row = dict(point=pt, scheme=sc, rate=float(rs[0]["wl"]["rate"]), repeats=len(rs), pending_max=pend)
        row["thr"], row["thr_ci"] = mean_ci(thr)
        row["p95"], row["p95_ci"] = mean_ci(p95)
        rows.append(row)
    fig, ax = single_axes()
    for sc in COMPARED:
        rs = sorted((r for r in rows if r["scheme"] == sc), key=lambda r: r["rate"])
        if not rs:
            continue
        label, color, marker = SCHEMES[sc]
        xs, ys = [r["thr"] for r in rs], [r["p95"] for r in rs]
        ax.plot(xs, ys, color=color, marker=marker, label=label, zorder=3)
        # Vertical intervals only: at overloaded points the completed rate varies widely between
        # repeats, and horizontal bars would cover the other curves (the table keeps thr_ci).
        ax.errorbar(xs, ys, yerr=[0 if math.isnan(r["p95_ci"]) else r["p95_ci"] for r in rs],
                    fmt="none", ecolor=color, elinewidth=0.6, capsize=1.5, zorder=2)
        for r in rs:
            if r["pending_max"] > 0:  # overloaded: requests still pending when the run ended
                ax.plot([r["thr"]], [r["p95"]], marker=marker, markerfacecolor="white",
                        markeredgecolor=color, linestyle="none", zorder=4)
    ax.set(xlabel="Completed redactions (req/s)", ylabel="p95 end-to-end latency (s)", yscale="log")
    ax.set_xlim(left=0)
    single_legend(fig, ax)
    caveat(fig, x, runs, "offered load %s req/s" % ", ".join(f"{v:g}" for v in sorted({r['rate'] for r in rows})),
           "hollow: overloaded (requests pending)")
    d = out_dir(x)
    save(fig, d, fig_name("e2e"))
    write_table(d / f"{fig_name('e2e')}.csv", rows,
                ["point", "scheme", "rate", "repeats", "thr", "thr_ci", "p95", "p95_ci", "pending_max"])


def e2_single(exp_b: Path, exp_e3: Path):
    """E2 as one graph: authorization time per request against committee size n at m = 64.
    B-Xue has a single redactor (t = 1, no committee), so its cost does not depend on n: it is
    measured once, in E3 at the same workload (s = 0.8, 100 batches, m = 64, 16 req/s), and drawn
    at every n."""
    xb, rb = load_runs(exp_b)
    rows, _ = e2_rows(rb)
    rows = [r for r in rows if r["scheme"] in COMPARED]
    x3, r3 = load_runs(exp_e3)
    base_n = x3["workload"]["n_batches"]
    xue = []
    for r in r3:
        if r["scheme"] == "b-xue" and r["wl"]["n_batches"] == base_n and abs(r["wl"]["skew"] - 0.8) < 1e-9:
            bq = window_breqs(r)
            if bq:
                xue.append(statistics.median(baseline_auth_s(q) for q in bq))
    ns = sorted({r["n"] for r in rows})
    if xue:
        v, ci = mean_ci(xue)
        for n in ns:
            rows.append(dict(point="E3", scheme="b-xue", m=rows[0]["m"], n=n, t=1, p=float("nan"),
                             delta_s=float("nan"), repeats=len(xue), rounds_min=0, per_req_s=v, per_req_ci=ci,
                             per_batch_s=float("nan"), per_batch_ci=float("nan"), spot_wait_s=float("nan"),
                             scan_s=float("nan"), queued=float("nan"), procs=0, cores=0))
    fig, ax = single_axes()
    for sc in COMPARED:
        rs = sorted((r for r in rows if r["scheme"] == sc), key=lambda r: r["n"])
        if rs:
            errbar(ax, [r["n"] for r in rs], [r["per_req_s"] * 1e3 for r in rs],
                   [r["per_req_ci"] * 1e3 for r in rs], sc, linestyle="--" if sc == "b-xue" else "-")
    ax.set(xlabel="Committee size n", ylabel="Authorization per request (ms)")
    ax.set_ylim(bottom=0)
    ax.set_xticks(ns)
    single_legend(fig, ax)
    caveat(fig, xb, rb, "m = %d" % rows[0]["m"], "B-Xue: single redactor (t = 1), measured in E3, independent of n")
    d = out_dir(xb)
    save(fig, d, fig_name("authorization"))
    write_table(d / f"{fig_name('authorization')}.csv", rows,
                ["point", "scheme", "m", "n", "t", "repeats", "per_req_s", "per_req_ci"])


def e3_single(exp: Path):
    """E3 as one graph: distributed PQCH adaptations per 1,000 finalized redactions against the
    target skew s (m = 64, 100 batches)."""
    x, runs = load_runs(exp)
    base_n = x["workload"]["n_batches"]
    rows = []
    for (pt, sc), rs in sorted(group(runs, lambda r: (r["point"], r["scheme"])).items()):
        if sc not in COMPARED or rs[0]["wl"]["n_batches"] != base_n:
            continue
        per = []
        for r in rs:
            if is_baseline(r):
                ended = len(window_breqs(r, "end"))
                c = counters(r)
                if ended:
                    per.append(1000 * (c["txs"].get("updateBatch", 0) + c["txs"].get("updateTx", 0)) / ended)
            else:
                wr = [q for q in window_rounds(r) if q["executed"] > 0]
                ex = sum(q["executed"] for q in wr)
                if ex:
                    per.append(1000 * sum(q["adaptations"] for q in wr) / ex)
        row = dict(point=pt, scheme=sc, skew=float(rs[0]["wl"]["skew"]), repeats=len(rs))
        row["adapt_per_k"], row["adapt_per_k_ci"] = mean_ci(per)
        rows.append(row)
    fig, ax = single_axes()
    for sc in COMPARED:
        rs = sorted((r for r in rows if r["scheme"] == sc), key=lambda r: r["skew"])
        if rs:
            errbar(ax, [r["skew"] for r in rs], [r["adapt_per_k"] for r in rs],
                   [r["adapt_per_k_ci"] for r in rs], sc)
    ax.set(xlabel="Target skew s (Zipf)", ylabel="PQCH adaptations / 1,000 redactions")
    ax.set_ylim(0, 1100)
    single_legend(fig, ax)
    caveat(fig, x, runs, "m = 64", "B-Li, B-Liu, B-Xue adapt once per redaction (lines coincide at 1,000)")
    d = out_dir(x)
    save(fig, d, fig_name("coalescing"))
    write_table(d / f"{fig_name('coalescing')}.csv", rows, ["point", "scheme", "skew", "repeats", "adapt_per_k", "adapt_per_k_ci"])


def main(argv):
    style()
    cmds = {"e1": (e1_single, 1), "e2": (e2_single, 2), "e3": (e3_single, 1),
            "e1-detail": (e1, 1), "e2-detail": (e2, 2), "e3-detail": (e3, 1)}
    if len(argv) < 2 or argv[1] not in cmds or len(argv) - 2 != cmds[argv[1]][1]:
        raise SystemExit(__doc__)
    global DETAIL, OUT
    DETAIL = argv[1].endswith("-detail")
    OUT = Path(argv[2]).resolve().parents[1] / "figures"  # results/<env>/raw/<experiment> → results/<env>/figures
    fn, _ = cmds[argv[1]]
    fn(*[Path(p) for p in argv[2:]])


if __name__ == "__main__":
    main(sys.argv)
