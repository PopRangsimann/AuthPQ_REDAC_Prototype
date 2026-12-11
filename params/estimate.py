# M1 — parameter selection for the ring PQCH (plan §1.1), run with SageMath + lattice-estimator.
#
#   sage params/estimate.py <out.json>
#
# Rule (no hand-picked values):
#   1. Target T = the estimator's own security estimate for ML-DSA-65 (the signature scheme
#      used everywhere else), i.e. min(MLWE key recovery, MSIS strong unforgeability).
#   2. For every candidate ring degree N and CBD parameter eta in the search space, and every
#      modulus size b, q is the largest prime below 2^b with q ≡ 1 (mod 2N) (needed for the NTT).
#      The gadget length is k = b.
#   3. The norm bound beta_inf follows from a Hoeffding tail bound with failure probability
#      2^-T per adaptation (see beta_inf()).
#   4. A candidate is secure if 2*beta_inf < (q-1)/2 (otherwise SIS is trivial) and both the
#      trapdoor-hiding RLWE instance and the collision SIS instance cost at least T (rough
#      estimates during the search). An attack the estimator could not cost never counts as secure.
#   5. Among secure candidates, choose the one with the smallest public key ((k+2)·N·b bits);
#      ties go to the smaller N. The choice is then re-checked with the full estimator, SIS under
#      every basis-shape model (minimum finite cost), and compared with ML-DSA-65 under the same.
#
# Search space (bounds of the search, not chosen values):
#   N in {512, 1024, 2048}: power-of-two cyclotomic degrees around ML-DSA's module dimension
#       (256·5 = 1280); a smaller N cannot reach T with an LWE secret of dimension N.
#   eta in {1, 2, 3, 4}: CBD widths up to ML-DSA-65's eta = 4.
#   b in [2, 32]: q must fit in 32 bits (internal/crypto/field).

import json
import math
import os
import sys

sys.path.insert(0, "/estimator")
from estimator import LWE, SIS, ND  # noqa: E402
from estimator.schemes import Dilithium3_MSIS_StrUnf  # noqa: E402
from sage.all import oo, is_prime, RR  # noqa: E402

# Source: FIPS 204, Table 1 (ML-DSA-65): ring degree 256, q = 8380417, (k, l) = (6, 5), eta = 4.
MLDSA65_MLWE = LWE.Parameters(
    n=256 * 5, q=8380417, Xs=ND.Uniform(-4, 4), Xe=ND.Uniform(-4, 4), m=256 * 6,
    tag="ML-DSA-65 MLWE",
)

N_SPACE = [512, 1024, 2048]
ETA_SPACE = [1, 2, 3, 4]
B_MIN, B_MAX = 2, 32


def bits(est):
    """Cheapest attack cost in log2 (rop) of an estimator result, or None if no attack was costed.

    The estimator catches its own errors (e.g. "SIS trivially easy") and then simply omits the
    attack, so an empty result means "not estimated", never "infinitely secure". Callers treat
    None as a failed candidate.
    """
    costs = [v["rop"] for v in est.values() if v.get("rop") is not None and v["rop"] != oo]
    return float(RR(min(costs)).log(2)) if costs else None


# Basis-shape models the estimator offers for SIS lattice attacks (estimator/simulator.py).
# The full check runs all of them and keeps the cheapest finite attack: on very large instances
# some models fail inside the estimator (e.g. CN11/GSA raise StopIteration in cost_infinity), and
# a crashed model must not decide the result either way.
SHAPE_MODELS = ["gsa", "lgsa", "zgsa", "cn11"]


def sis_full(params, what):
    """Full SIS estimate: per-model costs (or errors) and the minimum finite cost."""
    per_model = {}
    for shape in SHAPE_MODELS:
        try:
            per_model[shape] = bits(SIS.estimate(params, red_shape_model=shape,
                                                 catch_exceptions=False, quiet=True))
        except Exception as e:  # noqa: BLE001 - record the estimator failure, never count it
            per_model[shape] = f"error: {type(e).__name__}: {e}"
        print(f"{what} [{shape}]: {per_model[shape]}", flush=True)
    finite = [v for v in per_model.values() if isinstance(v, float)]
    return require(min(finite) if finite else None, what), per_model


def require(x, what):
    if x is None:
        raise SystemExit(f"estimator returned no finite cost for {what}")
    return x


def largest_ntt_prime(b, N):
    """Largest prime q < 2^b with q ≡ 1 (mod 2N), or None."""
    step = 2 * N
    q = ((2**b - 1 - 1) // step) * step + 1
    while q > step:
        if is_prime(q):
            return q
        q -= step
    return None


def beta_inf(N, k, eta, lam):
    """Infinity-norm bound on every coordinate of r' = r0 + [R·d ; d].

    Each coefficient of R·d is a sum of N·k independent terms in [-eta, eta] (d is binary).
    Hoeffding: P(|X| >= s) <= 2·exp(-s^2 / (2·N·k·eta^2)). A union bound over the 2N
    coefficients gives failure <= 2^-lam per adaptation for
        s = eta · sqrt(2·N·k·ln(4N·2^lam)).
    r0 adds at most eta; the d part adds at most 1 <= s.
    """
    s = eta * math.sqrt(2 * N * k * (math.log(4 * N) + lam * math.log(2)))
    return eta + math.ceil(s)


def instances(N, q, k, eta, beta):
    lwe = LWE.Parameters(n=N, q=q, Xs=ND.CenteredBinomial(eta), Xe=ND.CenteredBinomial(eta),
                         m=N, tag=f"PQCH-RLWE N={N} q={q} eta={eta}")
    sis = SIS.Parameters(n=N, q=q, length_bound=2 * beta, m=(k + 2) * N, norm=oo,
                         tag=f"PQCH-SIS N={N} q={q} k={k} beta={beta}")
    return lwe, sis


def main():
    out_path = sys.argv[1]
    commit = os.environ.get("ESTIMATOR_COMMIT", "unknown")

    t_lwe = require(bits(LWE.estimate.rough(MLDSA65_MLWE)), "ML-DSA-65 MLWE")
    t_sis = require(bits(SIS.estimate.rough(Dilithium3_MSIS_StrUnf)), "ML-DSA-65 MSIS")
    target = min(t_lwe, t_sis)
    lam = math.ceil(target)
    print(f"target: ML-DSA-65 MLWE {t_lwe:.1f}, MSIS {t_sis:.1f} -> T = {target:.1f}", flush=True)

    log = []
    best = None
    for N in N_SPACE:
        for eta in ETA_SPACE:
            for b in range(B_MIN, B_MAX + 1):
                q = largest_ntt_prime(b, N)
                if q is None:
                    continue
                k = b
                beta = beta_inf(N, k, eta, lam)
                # A collision is a nonzero z with ||z||_inf <= 2*beta. If 2*beta >= (q-1)/2 such a
                # z exists trivially (any kernel vector, centred mod q), so the instance is broken.
                # Source: lattice-estimator SISLattice.cost_infinity triviality check.
                if 2 * beta >= (q - 1) / 2:
                    log.append(dict(N=N, eta=eta, b=b, q=q, beta=beta, sis="trivial", lwe=None))
                    continue
                lwe, sis = instances(N, q, k, eta, beta)
                s_bits = bits(SIS.estimate.rough(sis))
                if s_bits is None or s_bits < target:  # SIS gets harder as q grows: try next b
                    log.append(dict(N=N, eta=eta, b=b, q=q, beta=beta, sis=s_bits, lwe=None))
                    continue
                l_bits = bits(LWE.estimate.rough(lwe))
                log.append(dict(N=N, eta=eta, b=b, q=q, beta=beta, sis=s_bits, lwe=l_bits))
                print(f"N={N} eta={eta} b={b} q={q} beta={beta}: SIS {s_bits:.1f}, "
                      f"RLWE {l_bits:.1f}", flush=True)
                if l_bits is not None and l_bits >= target:
                    size = (k + 2) * N * b
                    cand = dict(N=N, eta=eta, b=b, q=q, k=k, beta_inf=beta, pk_bits=size)
                    if best is None or (size, N) < (best["pk_bits"], best["N"]):
                        best = cand
                # RLWE only gets easier as q grows, so larger b cannot help this (N, eta).
                break

    if best is None:
        raise SystemExit("no candidate reaches the target")

    lwe, sis = instances(best["N"], best["q"], best["k"], best["eta"], best["beta_inf"])
    full_lwe = require(bits(LWE.estimate(lwe, jobs=8)), "PQCH RLWE (full)")
    full_sis, full_sis_models = sis_full(sis, "PQCH SIS (full)")
    full_t_lwe = require(bits(LWE.estimate(MLDSA65_MLWE, jobs=8)), "ML-DSA-65 MLWE (full)")
    full_t_sis, full_t_sis_models = sis_full(Dilithium3_MSIS_StrUnf, "ML-DSA-65 MSIS (full)")
    result = dict(
        chosen=best,
        lambda_correctness=lam,
        rough=dict(target=target, target_mlwe=t_lwe, target_msis=t_sis),
        full=dict(pqch_rlwe=full_lwe, pqch_sis=full_sis,
                  target_mlwe=full_t_lwe, target_msis=full_t_sis,
                  meets_target=min(full_lwe, full_sis) >= min(full_t_lwe, full_t_sis),
                  sis_by_shape_model=dict(pqch=full_sis_models, target=full_t_sis_models)),
        estimator_commit=commit,
        search=log,
    )
    with open(out_path, "w") as f:
        json.dump(result, f, indent=2, allow_nan=False)  # strict JSON: Go must be able to read it
    print(json.dumps({k: v for k, v in result.items() if k != "search"}, indent=2))


if __name__ == "__main__":
    main()
