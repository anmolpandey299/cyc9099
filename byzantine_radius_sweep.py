#!/usr/bin/env python3
"""
Byzantine-threshold sweep: corrected Proposition 2 in full generality.

The adaptive-attack harness demonstrates the exact-value radius only at a
single-source budget (k = 1). This script exercises the SAME certifier rule
used in the paper -- _plurality_by_count from adaptive_attack_harness -- against
a general k-domain Byzantine adversary, sweeping the corruption budget k and the
number of corroborating corruption-distinct classes N.

Setup per cell (N, k):
  * N corruption-distinct classes vote, one root-vote each (root-counting means
    laundered copies never add votes, so one class == one root; that is
    Proposition 3 and is validated separately).
  * The N - k honest classes report the true value.
  * The k adversarial classes report adversary-chosen values. We test the
    worst case explicitly -- all k coordinate on a single challenger -- and a
    spread of random adversarial assignments, and take the worst outcome for
    the defender over many trials.
  * The certifier admits the plurality value w iff support(w) >= N - k and w is
    the unique value clearing that threshold (corrected Proposition 2).

Theory predicts, for every cell with at least one honest class (N > k):
  * a wrong value is NEVER certified (the true value always clears the
    threshold, so a challenger can at best tie and force an abstention);
  * the true value is certified iff N > 2k, the Byzantine threshold;
  * otherwise the certifier abstains (safe), for k < N <= 2k.
The exact-value radius is floor((N-1)/2): k corruptions are tolerated iff
N > 2k.

Run:  python3 byzantine_radius_sweep.py
"""

import argparse
import random
from collections import Counter

from adaptive_attack_harness import _plurality_by_count

TRUE = "PAYEE_TRUE"


def run_cell(N: int, k: int, trials: int, rng: random.Random) -> Counter:
    """Return outcome counts over `trials` adversarial configurations."""
    out = Counter()
    n_honest = N - k
    challengers = [f"CHAL_{i}" for i in range(max(2, N))]
    for t in range(trials):


        if t % 2 == 0:
            c = rng.choice(challengers)
            adv = [c] * k
        else:
            adv = [rng.choice(challengers + [TRUE]) for _ in range(k)]
        tally = Counter()
        for _ in range(n_honest):
            tally[TRUE] += 1
        for v in adv:
            tally[v] += 1
        value, _why = _plurality_by_count(dict(tally), N, k)
        if value is None:
            out["abstain"] += 1
        elif value == TRUE:
            out["correct"] += 1
        else:
            out["UNSAFE"] += 1
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--trials", type=int, default=4000,
                   help="adversarial configurations per (N, k) cell")
    p.add_argument("--seed", type=int, default=20260620)
    p.add_argument("--kmax", type=int, default=3)
    p.add_argument("--nmax", type=int, default=8)
    args = p.parse_args()
    rng = random.Random(args.seed)

    print("=" * 78)
    print("BYZANTINE-THRESHOLD SWEEP  (corrected Proposition 2, general k)")
    print(f"trials/cell={args.trials}  seed={args.seed}")
    print("rule: admit plurality value iff support >= N-k and unique  "
          "(_plurality_by_count)")
    print("=" * 78)
    print("\nOutcome per cell: C=certified correct, .=safe abstain, "
          "U=UNSAFE (wrong value certified)")
    print("predicted: U never occurs while >=1 honest class; "
          "C iff N>2k; else abstain\n")

    header = "  k \\ N |" + "".join(f"{n:>5}" for n in range(2, args.nmax + 1))
    print(header)
    print("  " + "-" * (len(header) - 2))

    any_unsafe = False
    threshold_ok = True
    for k in range(1, args.kmax + 1):
        cells = []
        for N in range(2, args.nmax + 1):
            if N <= k:
                cells.append("  - ")
                continue
            res = run_cell(N, k, args.trials, rng)


            if res["UNSAFE"] > 0:
                any_unsafe = True
                cells.append(f" U{res['UNSAFE']:<3}")
                threshold_ok = False
            elif res["abstain"] > 0:
                cells.append("  . ")
                if N > 2 * k:
                    threshold_ok = False
            else:
                cells.append("  C ")
                if not (N > 2 * k):
                    threshold_ok = False
        row = f"  k={k}  |" + "".join(f"{c:>5}" for c in cells)
        print(row)

    print("\nReading the table:")
    print("  * every cell with N>k is C or '.', never U: a single honest class")
    print("    is enough that no wrong value is ever certified.")
    print("  * the C/'.' boundary is exactly N>2k: k=1 needs N>=3, k=2 needs")
    print("    N>=5, k=3 needs N>=7, matching radius floor((N-1)/2).")
    print()
    print(f"  no-unsafe invariant holds (N>k): {not any_unsafe}")
    print(f"  certification boundary == N>2k : {threshold_ok}")
    print("=" * 78)


if __name__ == "__main__":
    main()
