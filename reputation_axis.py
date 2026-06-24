#!/usr/bin/env python3
"""
Reputation axis: is a source repository's REPUTATION a third corruption-distinct
witness to "package P comes from repository R"?

The supply-chain study found that the npm/PyPI provenance witness and the repo
back-reference both root in GitHub, so a single repo/org compromise forges both
and the corruption-distinct count collapses to 2 (registry vs GitHub). This asks
whether there is a signal that does NOT sit in the author-controllable GitHub
domain.

A repo's established reputation -- its age, its stargazer count, its contributor
base -- is produced by the GitHub PLATFORM and the aggregate user community over
years, not by whoever holds push access. An attacker mounting a typosquat or
dependency-confusion attack controls their own repository's CONTENT (so they can
forge a back-reference: their repo's package.json names the malicious package)
but they CANNOT manufacture years of history or thousands of independent stars.
So for that threat reputation is corruption-distinct from the back-reference: it
is a candidate THIRD domain that lifts an established package from m=2 to m=3 and
makes exact-value certification reachable.

This script measures how OFTEN that third witness is actually available: for the
declared repositories of real npm packages, it fetches GitHub reputation and
reports the distribution and the fraction of packages whose repo is established
enough to serve as a third witness, at several thresholds.

Honest limit: this measures SIGNAL AVAILABILITY and separability on legitimate
packages. It does not include a labelled malicious set, so it is not a detection
benchmark -- it quantifies how reachable m=3 is, not a true/false-positive rate.

Needs a GitHub token (public-repo metadata only) in the environment:
    export GITHUB_TOKEN=github_pat_xxx   (or a classic ghp_xxx with no scopes)
Run:
    python3 reputation_axis.py                 # reads supply_chain_rows.json
    python3 reputation_axis.py --rows other.json --limit 300
The token reads only public repository metadata. Revoke it afterwards.
"""

import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone

CTX = ssl.create_default_context()
API = "https://api.github.com"


def gh(path, token, params=""):
    url = f"{API}{path}" + (("?" + params) if params else "")
    req = urllib.request.Request(url, headers={
        "User-Agent": "reputation-axis-study",
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    try:
        with urllib.request.urlopen(req, timeout=20, context=CTX) as r:
            return r.status, dict(r.getheaders()), json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        hdrs = dict(e.headers or {})
        if e.code == 403 and hdrs.get("X-RateLimit-Remaining") == "0":
            reset = int(hdrs.get("X-RateLimit-Reset", "0"))
            wait = max(0, reset - int(time.time())) + 2
            print(f"  rate limit hit, sleeping {wait}s ...", flush=True)
            time.sleep(wait)
            return gh(path, token, params)
        return e.code, hdrs, None
    except Exception:
        return None, {}, None


def contributor_count(owner_repo, token):
    """GitHub paginates contributors; the last-page number with per_page=1 is the
    count. anon=true counts contributors without GitHub accounts too."""
    st, hdrs, body = gh(f"/repos/{owner_repo}/contributors", token, "per_page=1&anon=true")
    if st != 200:
        return None
    link = hdrs.get("Link") or hdrs.get("link") or ""
    m = re.search(r'[?&]page=(\d+)>;\s*rel="last"', link)
    if m:
        return int(m.group(1))
    return len(body) if isinstance(body, list) else None


def age_years(created_at):
    try:
        d = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - d).days / 365.25
    except Exception:
        return None


def pctl(xs, p):
    if not xs:
        return 0
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p / 100 * len(xs)))]


THRESHOLDS = [
    ("loose  (>=1yr, >=20*, >=2 contrib)", 1.0, 20, 2),
    ("medium (>=2yr, >=50*, >=3 contrib)", 2.0, 50, 3),
    ("strict (>=3yr, >=200*,>=5 contrib)", 3.0, 200, 5),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", default="supply_chain_rows.json")
    ap.add_argument("--limit", type=int, default=0, help="cap unique repos (0 = all)")
    ap.add_argument("--repo-field", default="declared")
    args = ap.parse_args()

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        print("ERROR: set GITHUB_TOKEN in the environment (see header).", file=sys.stderr)
        sys.exit(1)
    try:
        rows = json.load(open(args.rows))
    except Exception as e:
        print(f"ERROR reading {args.rows}: {e}", file=sys.stderr)
        sys.exit(1)

    repos, pkg_of = [], {}
    for r in rows:
        rep = r.get(args.repo_field)
        if rep and str(rep).count("/") == 1:
            rep = str(rep).strip()
            if rep not in pkg_of:
                pkg_of[rep] = r.get("pkg")
                repos.append(rep)
    if args.limit:
        repos = repos[:args.limit]
    print("=" * 78)
    print(f"REPUTATION AXIS  ({len(repos)} unique declared repos from {args.rows})")
    print("=" * 78)

    recs = []
    t0 = time.time()
    for i, rep in enumerate(repos, 1):
        st, _, body = gh(f"/repos/{rep}", token)
        if st == 200 and body:
            recs.append({
                "repo": rep, "pkg": pkg_of[rep],
                "stars": body.get("stargazers_count", 0),
                "forks": body.get("forks_count", 0),
                "age": age_years(body.get("created_at", "")),
                "archived": body.get("archived", False),
                "contributors": contributor_count(rep, token),
            })
        else:
            recs.append({"repo": rep, "pkg": pkg_of[rep], "missing": True, "status": st})
        if i % 40 == 0:
            print(f"  fetched {i}/{len(repos)} ({time.time()-t0:.0f}s)", flush=True)

    ok = [r for r in recs if not r.get("missing")]
    missing = [r for r in recs if r.get("missing")]
    stars = [r["stars"] for r in ok]
    ages = [r["age"] for r in ok if r["age"] is not None]
    contribs = [r["contributors"] for r in ok if r["contributors"] is not None]

    print(f"\nresolved {len(ok)}/{len(recs)} repos  ({len(missing)} not found / private)")
    print(f"archived: {sum(1 for r in ok if r.get('archived'))}")
    print("\nreputation distribution (resolved repos)")
    print(f"  stars        median {pctl(stars,50):>7}   25th {pctl(stars,25):>6}   75th {pctl(stars,75):>7}")
    print(f"  age (years)  median {pctl(ages,50):>7.1f}   25th {pctl(ages,25):>6.1f}   75th {pctl(ages,75):>7.1f}")
    if contribs:
        print(f"  contributors median {pctl(contribs,50):>5}   25th {pctl(contribs,25):>6}   75th {pctl(contribs,75):>7}")

    print("\nfraction whose repo is established enough to serve as a THIRD witness:")
    n = len(recs)
    for label, a, s, c in THRESHOLDS:
        est = [r for r in ok if r["age"] is not None and r["age"] >= a
               and r["stars"] >= s and (r["contributors"] is None or r["contributors"] >= c)]
        print(f"  {label:36s}: {len(est):3d}/{n}  ({100*len(est)/max(1,n):.1f}%)")

    out = {"repos": len(recs), "resolved": len(ok), "missing": len(missing),
           "median_stars": pctl(stars, 50), "median_age": round(pctl(ages, 50), 2),
           "median_contrib": pctl(contribs, 50) if contribs else None,
           "thresholds": {lab: sum(1 for r in ok if r["age"] is not None and r["age"] >= a
                                   and r["stars"] >= s and (r["contributors"] is None or r["contributors"] >= c))
                          for lab, a, s, c in THRESHOLDS},
           "records": recs}
    json.dump(out, open("reputation_axis_results.json", "w"), indent=2)
    print("\nwrote reputation_axis_results.json")
    print("\nReading: a high established-fraction means m=3 (exact-value certification) is")
    print("reachable for that share of packages via a domain (platform + user base) the")
    print("author cannot forge -- the third root the provenance/back-reference pair lacks.")


if __name__ == "__main__":
    main()
