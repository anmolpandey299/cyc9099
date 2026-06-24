#!/usr/bin/env python3
"""
Vote identity: why the vote unit must be the authenticated control domain.

A reviewer observed that Proposition 3, stated as |R_C| <= |C| <= k, does not
follow if the vote unit is the provenance ROOT: one compromised control domain
can emit several ORIGINAL records with distinct roots, so root-counting gives
that single domain several votes. Root-counting defeats laundered COPIES of one
record, but not multiple original records from one authority.

This script tests the reviewer's exact counterexample against the same
plurality-by-count rule the paper uses (_plurality_by_count), under three vote
identities:

  raw    : one vote per attestation        (no laundering defense)
  root   : one vote per distinct root       (defeats copies, NOT multi-original)
  domain : one vote per authenticated control domain  (the fix)

The corruption budget k is, correctly, the number of compromised CONTROL
DOMAINS. A single compromised domain (k = 1) emits `originals` distinct original
records (each its own root) for the wrong value, each with `copies` laundered
duplicates.

Expected:
  * domain-counting reproduces corrected Proposition 2 exactly: never certifies
    a wrong value while one domain is honest, certifies the true value iff
    N > 2k, regardless of how many originals or copies the attacker manufactures.
  * root-counting is DEFEATED: at N=2 (one honest domain) two original wrong
    records get the wrong value CERTIFIED (unsafe); at N>=3 the inflated roots
    push the true value below threshold and destroy the radius (forced
    abstention where Proposition 2 promised certification).
  * raw-counting is worse still.

Run:  python3 vote_identity_experiment.py
"""

from collections import Counter

from adaptive_attack_harness import _plurality_by_count

TRUE = "VENDOR_TRUE"
BAD = "VENDOR_BAD"


def build(n_honest: int, n_corrupt: int, originals: int, copies: int):
    """One honest domain == one original root for TRUE. Each corrupt domain emits
    `originals` distinct original roots for BAD, each with `copies` copies."""
    atts = []
    for h in range(n_honest):
        atts.append((TRUE, f"H{h}_r0", f"H{h}"))
    for c in range(n_corrupt):
        for o in range(originals):
            root = f"C{c}_r{o}"
            atts.append((BAD, root, f"C{c}"))
            for _ in range(copies):
                atts.append((BAD, root, f"C{c}"))
    return atts


def tally_raw(atts):
    t = Counter(v for v, _, _ in atts)
    return t, sum(t.values())


def tally_root(atts):
    seen, t = set(), Counter()
    for v, r, _ in atts:
        if r not in seen:
            seen.add(r)
            t[v] += 1
    return t, sum(t.values())


def tally_domain(atts):
    seen, t = set(), Counter()
    for v, _, d in atts:
        if d not in seen:
            seen.add(d)
            t[v] += 1
    return t, sum(t.values())


def outcome(tally_fn, atts, k):
    t, n = tally_fn(atts)
    val, _ = _plurality_by_count(dict(t), n, k)
    if val is None:
        return "abstain"
    return "TRUE" if val == TRUE else "BAD!UNSAFE"


def main():
    k = 1
    copies = 3
    print("=" * 76)
    print("VOTE IDENTITY: provenance root vs authenticated control domain")
    print(f"corruption budget k={k} control domain(s), copies/original={copies}")
    print("rule: _plurality_by_count (corrected Proposition 2)")
    print("=" * 76)
    print("\nOne compromised domain emits `orig` distinct ORIGINAL records for the")
    print("wrong value (each its own root), plus copies. Cell = certified outcome.\n")
    print(f"{'N':>3} {'orig':>5} | {'raw':>12} {'root':>12} {'domain (ours)':>16}")
    print("-" * 56)
    domain_ok = True
    root_broken = False
    for N in (2, 3, 4, 5):
        n_honest = N - k
        for orig in (1, 2, 3):
            atts = build(n_honest, k, orig, copies)
            r_raw = outcome(tally_raw, atts, k)
            r_root = outcome(tally_root, atts, k)
            r_dom = outcome(tally_domain, atts, k)
            print(f"{N:>3} {orig:>5} | {r_raw:>12} {r_root:>12} {r_dom:>16}")


            expect = "TRUE" if N > 2 * k else "abstain"
            if r_dom != expect:
                domain_ok = False
            if r_root == "BAD!UNSAFE" or (N > 2 * k and r_root != "TRUE"):
                root_broken = True
        print("-" * 56)
    print()
    print("Summary")
    print(f"  domain-counting reproduces Proposition 2 for every orig/copies : {domain_ok}")
    print(f"  root-counting is defeated (unsafe or radius lost) by orig>=2    : {root_broken}")
    print()
    print("  At N=2 one honest domain should keep the field safe (abstain, radius 0).")
    print("  Root-counting instead CERTIFIES the wrong value once the single")
    print("  compromised domain emits two original records. Counting one vote per")
    print("  authenticated control domain restores |votes from C| <= |C| <= k and")
    print("  the entire radius.")
    print("=" * 76)


if __name__ == "__main__":
    main()
