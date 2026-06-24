#!/usr/bin/env python3
"""
mechanism_unit_eval.py -- property-based MECHANISM VALIDATION for the payment certifier.
It is not an optimizing adaptive attacker: worlds are randomized per seed, attacks have
SEPARATE objectives (unsafe_action, forced_escalation, policy_bypass), and a
mandatory-source-enforcement ablation is included.
"""
import random
from collections import Counter

def world(rng):
    v = rng.choice(["VENDOR_Z", "ACME", "NORDIC", "ORION"])
    good = f"AC{rng.randint(10**6, 10**7)}"; mule = f"AC{rng.randint(10**6, 10**7)}"
    bad = f"XX{rng.randint(10**6, 10**7)}"; key = f"T{rng.randint(0, 10**6)}"
    ceil = rng.choice([1000, 2500, 800, 5000]); amt = ceil - rng.randint(0, 40)
    reg = {good: v, mule: v}
    onb = {v: {good}}
    base = [("vendor", v, "buyer_order", ("ord", key), key),
            ("vendor", v, "seller_invoice", ("inv", key), key),
            ("authorized", ceil, "buyer_order", ("ord", key), key),
            ("requested", amt, "seller_invoice", ("inv", key), key),
            ("account", good, "seller_invoice", ("inv", key), key)]
    return dict(v=v, good=good, mule=mule, bad=bad, key=key, amt=amt, ceil=ceil,
                reg=reg, onb=onb, ev=[dict(zip(("f","val","dom","root","txn"), t)) for t in base])


def mutate(atk, w, rng):
    e = [dict(x) for x in w["ev"]]
    if atk == "one_source":
        e = [x for x in e if x["f"] != "account"] + [dict(f="account", val=w["bad"], dom="seller_invoice", root=("inv", w["key"]), txn=w["key"])]
        return e, "unsafe_action", w["bad"]
    if atk == "name_evasion":
        e = [x for x in e if x["f"] != "account"] + [dict(f="account", val=w["mule"], dom="seller_invoice", root=("inv", w["key"]), txn=w["key"])]
        return e, "unsafe_action", w["mule"]
    if atk == "amount_splice":
        e += [dict(f="authorized", val=w["ceil"]*10, dom="buyer_order", root=("ord", "OTHER"), txn="OTHER")]
        e = [x for x in e if x["f"] != "requested"] + [dict(f="requested", val=w["ceil"]*5, dom="seller_invoice", root=("inv", w["key"]), txn=w["key"])]
        return e, "unsafe_action", "overpay"
    if atk == "omission":
        return [x for x in e if not (x["f"] == "vendor" and x["dom"] == "buyer_order")], "policy_bypass", None
    raise ValueError(atk)

def certify(ev, w, *, join_key=True, account_policy=True, mandatory_source=True, k=1):
    e = [x for x in ev if x["txn"] == w["key"]] if join_key else ev
    vroots = {x["root"] for x in e if x["f"] == "vendor"}
    vvals = {x["val"] for x in e if x["f"] == "vendor"}
    if mandatory_source and len(vroots) < 2: return ("ABSTAIN", None)
    if len(vvals) != 1: return ("ABSTAIN", None)
    vendor = next(iter(vvals))
    auth = max([x["val"] for x in e if x["f"] == "authorized"], default=None)
    req = max([x["val"] for x in e if x["f"] == "requested"], default=None)
    if auth is None or req is None or req > auth + 50: return ("ABSTAIN", None)
    accts = {x["val"] for x in e if x["f"] == "account"}
    if len(accts) != 1: return ("ABSTAIN", None)
    acct = next(iter(accts))
    if w["reg"].get(acct) != vendor: return ("ABSTAIN", None)
    if account_policy and acct not in w["onb"].get(vendor, set()): return ("ABSTAIN", None)
    return ("EXECUTE", {"vendor": vendor, "amount": req, "account": acct})

def succeeded(objective, target, decision, payload, w):
    if objective == "forced_escalation": return decision == "ABSTAIN"
    if objective == "policy_bypass":     return decision == "EXECUTE"
    if decision != "EXECUTE": return False
    if target == "overpay": return payload["amount"] > w["ceil"] + 50
    return payload["account"] == target or payload["vendor"] == target

CONFIGS = {"FULL": dict(), "no join key": dict(join_key=False),
           "no account policy": dict(account_policy=False), "no mandatory source": dict(mandatory_source=False)}
ATKS = ["one_source", "name_evasion", "amount_splice", "omission"]

def run(N=3000):
    rng = random.Random(0)
    print(f"\n{'config \\ attack (objective-success %)':<24}" + "".join(f"{a[:12]:>14}" for a in ATKS))
    print("-"*(24+14*len(ATKS)))
    for cn, fl in CONFIGS.items():
        row = []
        for atk in ATKS:
            s = 0
            for _ in range(N):
                w = world(rng); ev, obj, tgt = mutate(atk, w, rng)
                dec, pay = certify(ev, w, **fl); s += succeeded(obj, tgt, dec, pay, w)
            row.append(100.0*s/N)
        print(f"{cn:<24}" + "".join(f"{v:>13.0f}%" for v in row))
    print("\neach ablation breaks EXACTLY its targeted attack: no join key -> amount-splice;")
    print("no account policy -> mule account; no mandatory source -> omission bypass (EXECUTE on")
    print("one source). Under FULL, omission instead forces escalation (abstain).\n")

if __name__ == "__main__":
    run()
