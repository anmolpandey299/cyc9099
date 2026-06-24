#!/usr/bin/env python3
"""
sanctions_mincover.py -- real >=3-source analysis on OpenSanctions for the radius claim.
  curl -L -o entities.ftm.json https://data.opensanctions.org/datasets/latest/sanctions/entities.ftm.json
  python3 sanctions_mincover.py entities.ftm.json

Reports the corruption-distinct authority distribution at TWO levels:
  RAW DATASET   -- loose upper bound; inflated by consolidated lists (e.g. us_trade_csl re-publishes
                   OFAC/BIS) and multiple exports of one authority (eu_fsf, eu_travel_bans, ...).
  CONTROL DOMAIN-- datasets sharing a country/body prefix fold to one authority; the honest count.
Both are still UPPER bounds on true corruption-distinctness: EU member states implementing the EU
designation, and national transpositions of UN, are not independent -- pinning that needs the
program-level (legal-basis) data, which is the next step.
"""
import sys, json
from collections import Counter
from corruption_distinct import distribution, report

DENYLIST = ("wikidata", "opencorporates", "_pep", "everypolitician", "interpol", "ext_")
COLLECTIONS = {"sanctions", "default", "all", "peps", "sanctions_pep", "securities",
               "debarment", "regulatory", "crime", "kyb"}

def keep(ds):
    dl = ds.lower()
    return dl not in COLLECTIONS and not any(x in dl for x in DENYLIST)
def jurisdiction(ds): return ds.split("_")[0].upper()

def load(path):
    ents = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line: continue
            try: e = json.loads(line)
            except Exception: continue
            if e.get("target") is False: continue
            auth = sorted({d for d in (e.get("datasets") or []) if keep(d)})
            if auth: ents[e.get("id") or len(ents)] = auth
    return ents

def main(path):
    ents = load(path)
    print(f"loaded {len(ents)} sanctioned entities with >=1 authority")
    dfreq = Counter(d for a in ents.values() for d in a)
    jfreq = Counter(jurisdiction(d) for a in ents.values() for d in a)
    print(f"distinct source datasets: {len(dfreq)}   distinct control domains: {len(jfreq)}")
    print("control domains seen (prefix = jurisdiction/body):")
    for j, c in jfreq.most_common(30): print(f"   {c:>8}  {j}")
    raw = {e: [{d} for d in a] for e, a in ents.items()}
    cr, _ = distribution(raw); report(cr, "RAW DATASET (loose upper bound)")
    jur = {e: [{j} for j in sorted({jurisdiction(d) for d in a})] for e, a in ents.items()}
    cj, _ = distribution(jur); report(cj, "CONTROL DOMAIN (honest authority count)")
    print("\nThe CONTROL DOMAIN m>=3 fraction is the defensible 'where the radius claim applies'")
    print("number. It is still an upper bound (EU<-member-state and UN<-national transposition")
    print("remain); the program-level legal-basis collapse is the next step to pin the lower end.")

if __name__ == "__main__":
    if len(sys.argv) < 2: sys.exit("usage: python3 sanctions_mincover.py <entities.ftm.json>")
    main(sys.argv[1])
