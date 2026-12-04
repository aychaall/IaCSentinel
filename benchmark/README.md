# IaCSentinel Benchmark Corpus

This directory contains the evaluation benchmark corpus built from pinned open-source sources, filtered to AWS Terraform configurations (`R-01` through `R-10`) and validated with `python-hcl2`.

## Structure

- `datasets/terragoat/`: Version-pinned AWS Terraform files from `bridgecrewio/terragoat` (commit `729f8da`).
- `datasets/train_or_dev/`: Curated development split (18 cases) for tuning recipes and prompts.
- `datasets/held_out/`: Unseen evaluation split (18 cases) for final A/B/C/D ablation runs.
- `ground_truth/cases.json`: Per-case metadata mapping each `.tf` file to its rule key, source, expected AVD rule IDs, intent contract, and prohibited changes.
- `MANIFEST.json`: Exact source URLs, pinned commit hashes, and per-rule case counts.

## Per-Rule Harvested Counts

- **R-01**: 4 cases
- **R-02**: 4 cases
- **R-03**: 4 cases
- **R-04**: 4 cases
- **R-05**: 4 cases
- **R-06**: 4 cases
- **R-07**: 4 cases
- **R-08**: 4 cases
- **R-09**: 4 cases
- **R-10**: 0 cases
