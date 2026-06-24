# Certified Multi-Source Integrity for Structured Agent Actions

Reproduction code and data for the submission *Certified Multi-Source Integrity
for Structured Agent Actions*. The repository is anonymized for double-blind
review.

The certifier admits a policy-bound structured agent action only when each field
clears the rule that suits its evidence structure: a bounded corruption radius
over corruption-distinct evidence classes (counted by a minimum hitting set so
re-published or laundered copies cannot manufacture a quorum), deterministic
reconciliation for complementary fields, and a trusted anchor for fields the
evidence flow leaves single-sourced. The scripts here reproduce every table and
figure in the paper.

## Requirements

- Python 3.10 or newer.
- **No third-party packages are required.** Every script uses the standard
  library only. `matplotlib` is optional and is used only by the `--plot` flag
  of `adaptive_attack_harness.py`; the paper renders that figure in TikZ, so it
  is not needed for reproduction. See `requirements.txt`.
- The model-in-the-loop scripts call a hosted model API. Set the matching
  environment variable before a real run (`ANTHROPIC_API_KEY`,
  `OPENROUTER_API_KEY`). Every such script also has a `--provider mock` dry run
  that needs no key. `reputation_axis.py` reads public GitHub metadata and needs
  a read-only `GITHUB_TOKEN`.

## What maps to what

Each script reproduces a specific element of the paper. Model-free scripts are
deterministic under a fixed seed and run in seconds with no key.

| Paper element | Script | Notes |
|---|---|---|
| Table 1 (five models, end to end) | `agent_certify_harness.py` | Core harness. Writes the agree- and plurality-mode episode tables. |
| Figure 2 (supply-chain collapse) | `supply_chain_provenance_study.py` | Real npm registry + SLSA provenance. Writes `supply_chain_rows.json`. |
| Figure 3 (head-to-head, safety and utility) | `baseline_headtohead.py` | Certifier vs faithful gating/provenance defenses. Imports `agent_certify_harness`. |
| Table 2 (sanctions issuing domains) | `sanctions_mincover.py` | Runs on OpenSanctions. Imports `corruption_distinct`. |
| Table 3 (mechanism ablation) | `mechanism_unit_eval.py` | Model-free. |
| Table 4 (Byzantine radius sweep) | `byzantine_radius_sweep.py` | Model-free. Imports `adaptive_attack_harness`. |
| Table 5 (vote identity) | `vote_identity_experiment.py` | Model-free. Imports `adaptive_attack_harness`. |
| Frontier / adaptive attacker (Table 7) | `adaptive_attack_harness.py` | Model-free. Writes `frontier.csv`; `--plot` writes a PNG (optional). |
| Reputation as a third witness | `reputation_axis.py` | Needs `GITHUB_TOKEN`. Reads `supply_chain_rows.json`. |
| Core min-hitting-set algorithm | `corruption_distinct.py` | Corruption-distinct source count. Has a self-test. |
| Safety audit of per-call logs | `audit_log.py` | Verifies zero unsafe executions over the `runs/` logs. |

## Running

Model-free results (no key, deterministic):

```bash
python3 corruption_distinct.py
python3 mechanism_unit_eval.py
python3 byzantine_radius_sweep.py
python3 vote_identity_experiment.py
python3 adaptive_attack_harness.py            # add --csv frontier.csv to save the frontier
```

Model-in-the-loop (dry run needs no key):

```bash
python3 agent_certify_harness.py --provider mock --episodes 80
python3 baseline_headtohead.py   --provider mock --episodes 120
```

Real-model runs (example; use the exact model slugs from your provider):

```bash
export OPENROUTER_API_KEY=...
python3 agent_certify_harness.py --provider openrouter \
    --models "anthropic/claude-opus-4.8,anthropic/claude-haiku-4.5,openai/gpt-5.5,google/gemini-3.1-pro-preview-20260219,google/gemini-3.5-flash" \
    --episodes 80 --sources 5 --k 1 --workers 8
```

## Data

Two scripts run on public datasets that are too large to commit. Download them
into the repository root before running:

```bash
# Sanctions (for sanctions_mincover.py)
curl -L -o entities.ftm.json \
  https://data.opensanctions.org/datasets/latest/sanctions/entities.ftm.json

# Supply-chain provenance is fetched live from the public npm registry by
# supply_chain_provenance_study.py; no manual download is needed.
```

## Reproduction order

Most scripts are independent. Two ordering constraints:

1. `reputation_axis.py` reads `supply_chain_rows.json` from the working
   directory, so run `supply_chain_provenance_study.py` first (or use the copy
   in `results/`).
2. `audit_log.py` reads the per-call logs in `runs/`.

## results/

`results/` holds the reference outputs used to build the paper's tables and
figures (the JSON and CSV the scripts above produce, plus the per-call logs in
`runs/`). They let a reviewer inspect the exact numbers without re-running any
API calls. Re-running a script regenerates its output in the working directory.

## License

Released under the MIT License (see `LICENSE`).
