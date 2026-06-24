#!/usr/bin/env python3
"""
corruption_distinct.py -- corruption-distinct SOURCE count = MINIMUM HITTING SET over each fact's
attestation sets (an attestation = the control domains that, if any is corrupted, removes it).
Fast: forces elements that are the unique cover of some attestation (a singleton), removes covered
attestations, and brute-forces only the small shared-upstream remainder (greedy if pathologically large).
"""
from itertools import combinations
from collections import Counter

def min_hitting_set(attestations):
    sets = [set(a) for a in attestations if a]
    if not sets: return 0
    forced, changed = set(), True
    while changed:
        changed = False
        sets = [s for s in sets if not (s & forced)]
        for s in sets:
            if len(s) == 1:
                (e,) = tuple(s)
                if e not in forced: forced.add(e); changed = True
    if not sets: return len(forced)
    universe = sorted(set().union(*sets))
    if len(universe) > 22:
        cover, rem = set(), [set(s) for s in sets]
        while rem:
            best = Counter(x for s in rem for x in s).most_common(1)[0][0]
            cover.add(best); rem = [s for s in rem if best not in s]
        return len(forced) + len(cover)
    for r in range(1, len(universe) + 1):
        for combo in combinations(universe, r):
            cs = set(combo)
            if all(cs & s for s in sets): return len(forced) + r
    return len(forced) + len(universe)

def distribution(entities):
    counts, per = Counter(), {}
    for eid, atts in entities.items():
        m = min_hitting_set(atts); counts[m] += 1; per[eid] = m
    return counts, per

def report(counts, label):
    total = sum(counts.values()) or 1
    print(f"\n{label}: {total} facts")
    for m in sorted(counts):
        print(f"   m={m}: {counts[m]:>8}  ({100*counts[m]/total:5.1f}%)")
    for k in (2, 3, 4):
        ge = sum(v for m, v in counts.items() if m >= k)
        print(f"   m>={k}  (removal radius >= {k-1}): {ge:>8}  ({100*ge/total:5.1f}%)")

if __name__ == "__main__":
    ents = {"i4": [["OFAC"], ["EU"], ["UK"], ["CH"]], "tr": [["OFAC"], ["EU", "UN"], ["UK", "UN"]],
            "s": [["OFAC"]], "au": [["EU", "UN"], ["UK", "UN"], ["CH", "UN"]],
            "big": [[x] for x in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"]}
    _, per = distribution(ents); print("self-test m:", per, "(expect i4=4, tr=2, s=1, au=1, big=26)")
