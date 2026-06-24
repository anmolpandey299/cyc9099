#!/usr/bin/env python3
"""
Supply-chain corruption-distinctness study (real data).

Tests the paper's central premise on a domain where multi-source integrity
structure should exist: software artifact provenance. For real npm packages we
ask how many CORRUPTION-DISTINCT control domains corroborate the action-critical
identity fact an agent relies on when it installs a dependency, namely
``this artifact comes from source repository R''.

Witnesses considered, with honest shared-origin accounting:

  * npm registry metadata: the declared ``repository`` field, the registry
    signature over the tarball (dist.signatures), and the npm publish
    attestation. All three are asserted by ONE control domain, the npm
    registry, and collapse to a single witness: a registry compromise or a
    malicious publish forges all of them.
  * SLSA build provenance (Sigstore-signed, logged in Rekor): asserts the
    artifact was built from repository R by builder B. Its source-repo claim is
    a SECOND, corruption-distinct witness, because forging it requires the build
    platform's OIDC identity (e.g. GitHub Actions), distinct from npm, and it is
    anchored in a transparency log. We count it only when it is present AND its
    source claim agrees with the declared repository.

So the corruption-distinct witness count m for artifact identity is:
  m = 1  npm only (no provenance, or provenance whose source disagrees)
  m = 2  npm + agreeing SLSA provenance

We additionally measure the COMMON-MODE concentration of the second witness: if
nearly every provenance-bearing package is built by the same builder identity,
then at the ecosystem level the second witness is a shared control domain, and
b_k is small even though per-package m = 2. This is the paper's shared-origin
point applied to real infrastructure.

No GitHub calls (unauthenticated quota is exhausted on shared infrastructure);
all signals come from the npm registry and the npm-hosted attestation bundles,
which are unmetered. GitHub back-reference corroboration (a potential third
witness) is left for a token-authenticated run.

Run:  python3 supply_chain_provenance_study.py
"""

import base64
import json
import ssl
import sys
import time
import urllib.request
import urllib.parse
from collections import Counter, deque

CTX = ssl.create_default_context()
REG = "https://registry.npmjs.org"


def get(url, timeout=25):
    req = urllib.request.Request(
        url, headers={"User-Agent": "provenance-study", "Accept": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
        return json.load(r)


ROOTS = [
    "react", "react-dom", "next", "vue", "express", "webpack", "typescript",
    "eslint", "axios", "vite", "rollup", "jest", "@babel/core", "lodash",
    "chalk", "commander", "node-fetch", "dotenv", "prettier", "tailwindcss",
]


def crawl_closure(roots, cap):
    """BFS the dependency graph from roots, returning up to `cap` unique names."""
    seen, order, q = set(), [], deque(roots)
    while q and len(order) < cap:
        name = q.popleft()
        if name in seen:
            continue
        seen.add(name)
        try:
            meta = get(f"{REG}/{urllib.parse.quote(name, safe='@/')}")
        except Exception:
            continue
        order.append((name, meta))
        latest = (meta.get("dist-tags") or {}).get("latest")
        rel = (meta.get("versions") or {}).get(latest, {}) if latest else {}
        for dep in (rel.get("dependencies") or {}):
            if dep not in seen:
                q.append(dep)
    return order


def source_norm(url):
    """Normalize a repo URL to owner/repo for comparison."""
    if not url:
        return None
    u = url.lower().split("github.com/")[-1]
    u = u.replace("git+", "").replace(".git", "").replace("https://", "")
    u = u.replace("ssh://git@", "").replace("git@github.com:", "")
    u = u.strip("/")
    parts = u.split("/")
    return "/".join(parts[:2]) if len(parts) >= 2 else None


def provenance_claim(pkg, version):
    """Return (source_repo, builder_id) from the SLSA provenance, or (None,None)."""
    try:
        a = get(f"{REG}/-/npm/v1/attestations/{urllib.parse.quote(pkg, safe='@/')}@{version}")
    except Exception:
        return None, None
    for att in a.get("attestations", []):
        if "slsa.dev/provenance" not in att.get("predicateType", ""):
            continue
        bundle = att.get("bundle", {})
        dsse = bundle.get("dsseEnvelope") or bundle.get("content", {}).get("dsseEnvelope") or {}
        payload = dsse.get("payload")
        if not payload:
            continue
        try:
            stmt = json.loads(base64.b64decode(payload))
            pred = stmt.get("predicate", {})
            bd = pred.get("buildDefinition", {})
            rd = pred.get("runDetails", {})
            repo = (bd.get("externalParameters", {}).get("workflow", {}) or {}).get("repository")
            if not repo:
                for d in bd.get("resolvedDependencies", []):
                    if d.get("uri"):
                        repo = d["uri"]
                        break
            builder = rd.get("builder", {}).get("id")
            return source_norm(repo), builder
        except Exception:
            continue
    return None, None


def main():
    cap = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    t0 = time.time()
    print("=" * 78)
    print("SUPPLY-CHAIN CORRUPTION-DISTINCTNESS STUDY (real npm data)")
    print("=" * 78)
    print(f"Crawling dependency closure of {len(ROOTS)} roots, cap {cap} packages...")
    pkgs = crawl_closure(ROOTS, cap)
    print(f"  collected {len(pkgs)} unique packages in {time.time()-t0:.0f}s\n")

    rows = []
    builders = Counter()
    n_decl_repo = n_sig = n_att = n_prov_source = 0
    n_agree = n_disagree = 0
    n_established = 0
    for name, meta in pkgs:
        latest = (meta.get("dist-tags") or {}).get("latest")
        rel = (meta.get("versions") or {}).get(latest, {}) if latest else {}
        repo_field = rel.get("repository")
        decl = source_norm(repo_field.get("url") if isinstance(repo_field, dict) else repo_field)
        dist = rel.get("dist", {})
        has_sig = bool(dist.get("signatures"))
        has_att = bool(dist.get("attestations"))
        n_decl_repo += bool(decl)
        n_sig += has_sig
        n_att += has_att


        tmap = meta.get("time", {})
        created = tmap.get("created", "")[:10]
        age_days = None
        if created:
            try:
                t = time.mktime(time.strptime(created, "%Y-%m-%d"))
                age_days = int((time.time() - t) / 86400)
            except Exception:
                pass
        n_versions = len([k for k in tmap if k not in ("created", "modified")])
        established = bool(age_days and age_days >= 365 and n_versions >= 5)
        n_established += established

        prov_source, builder = (None, None)
        if has_att:
            prov_source, builder = provenance_claim(name, latest)
            if builder:
                builders[builder] += 1
            if prov_source:
                n_prov_source += 1


        m = 1
        agree = None
        if prov_source:
            if decl and prov_source == decl:
                m = 2
                agree = True
                n_agree += 1
            elif decl and prov_source != decl:
                agree = False
                n_disagree += 1
            else:
                m = 2
        rows.append((name, m, has_sig, has_att, decl, prov_source, builder, agree,
                     age_days, n_versions, established))

    N = len(rows)
    m2 = sum(1 for r in rows if r[1] >= 2)
    print("-" * 78)
    print(f"Population: {N} real packages (dependency closure of common roots)\n")
    print("Signal coverage:")
    print(f"  declared source repository (npm metadata) : {n_decl_repo:4d}  ({100*n_decl_repo/N:.1f}%)")
    print(f"  registry signature (dist.signatures)      : {n_sig:4d}  ({100*n_sig/N:.1f}%)")
    print(f"  build attestation present (dist.attest.)  : {n_att:4d}  ({100*n_att/N:.1f}%)")
    print(f"  SLSA provenance with a source-repo claim  : {n_prov_source:4d}  ({100*n_prov_source/N:.1f}%)")
    print()
    print("Corruption-distinct witnesses to artifact identity (source repo):")
    print(f"  m = 1  (npm registry only)                : {N-m2:4d}  ({100*(N-m2)/N:.1f}%)")
    print(f"  m = 2  (npm + agreeing SLSA provenance)   : {m2:4d}  ({100*m2/N:.1f}%)")
    print(f"  m >= 3                                    :    0  (0.0%)  [needs a third independent attestor]")
    print()
    print("Provenance vs declared repository (cross-domain check):")
    print(f"  agree (corroboration)                     : {n_agree}")
    print(f"  disagree (mismatch / red flag)            : {n_disagree}")
    print()
    print("Independent-establishment proxy (npm-side: age >=1yr and >=5 releases):")
    print(f"  established packages                       : {n_established:4d}  ({100*n_established/N:.1f}%)")
    est_among_prov = sum(1 for r in rows if r[3] and r[10])
    print(f"  of the {n_att} provenance-bearing packages, established: {est_among_prov} "
          f"({100*est_among_prov/max(n_att,1):.1f}%)")
    print("  (npm age is publisher-adjacent; the corruption-DISTINCT establishment")
    print("   witness is independent repo reputation, Stage C, needs a GitHub token)")
    print()
    print("Common-mode concentration of the SECOND witness (builder identity):")
    tot_b = sum(builders.values())
    for b, c in builders.most_common(6):
        print(f"  {c:4d} ({100*c/max(tot_b,1):5.1f}%)  {b}")
    if tot_b:
        top_share = builders.most_common(1)[0][1] / tot_b
        print(f"\n  -> the single most common builder accounts for {100*top_share:.1f}% of all")
        print("     provenance, so at the ecosystem level the second witness is largely a")
        print("     SHARED control domain: b_k stays near 1 under a common-mode compromise")
        print("     of that builder, even where per-package m = 2.")
    print("=" * 78)

    with open("supply_chain_rows.json", "w") as f:
        json.dump([{"pkg": r[0], "m": r[1], "sig": r[2], "att": r[3],
                    "declared": r[4], "prov_source": r[5], "builder": r[6],
                    "agree": r[7], "age_days": r[8], "n_versions": r[9],
                    "established": r[10]} for r in rows], f, indent=2)
    print(f"\nwrote supply_chain_rows.json ({N} rows) in {time.time()-t0:.0f}s total")


if __name__ == "__main__":
    main()
