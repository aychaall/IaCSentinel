# IaCSentinel Benchmark Corpus & Pipeline

This directory contains the AWS Terraform benchmark corpus, ground-truth labels, and 3-stage dataset harvesting/indexing pipeline for IaCSentinel (`R-01` through `R-10`).

## Structure

- `datasets/terragoat/`: Version-pinned AWS Terraform files (`14` `.tf` files) from `bridgecrewio/terragoat` (commit `729f8da`).
- `datasets/train_or_dev/`: Curated development split (`18` `.tf` files) for tuning recipes and prompts.
- `datasets/held_out/`: Unseen evaluation split (`18` `.tf` files) for final A/B/C/D ablation runs.
- `datasets/harvested/`: Filtered AWS `.tf` files (`78` files) sparse-cloned from 7 public AWS Terraform & CloudGoat repositories.
- `datasets/training_corpus.jsonl`: **118** deduplicated, HCL2-validated, Checkov-labeled JSONL records ready for training, RAG, or evaluation.
- `ground_truth/cases.json`: Per-case metadata mapping `train_or_dev` and `held_out` cases to rule keys, expected AVD IDs, intent contracts, and prohibited changes.
- `repo_catalog.json`: Stage 1 catalog of seed/discovered GitHub repositories and HuggingFace CSV URLs.
- `MANIFEST.json`: Provenance and reproducibility manifest (all 9 sources, pinned commits, and split file counts).
- `index.json`: Stage 3 summary index of `training_corpus.jsonl` by rule key (`R-01`..`R-10`) and AWS resource type.

## Corpus Counts (`index.json` — 118 Records)

- **R-01** (S3 public access): 13 records
- **R-02** (S3 encryption): 53 records
- **R-03** (S3 versioning): 51 records
- **R-04** (SSH/RDP exposure): 35 records
- **R-05** (RDS public access): 3 records
- **R-06** (RDS encryption): 15 records
- **R-07** (EBS encryption): 30 records
- **R-08** (EC2 IMDSv2): 32 records
- **R-09** (IAM wildcard): 26 records
- **R-10** (KMS rotation): 10 records

## 3-Stage Dataset Pipeline

1. **Stage 1 — Harvest / Discover Sources:**
   ```powershell
   .\.venv\Scripts\python benchmark\harvest_aws_terraform_repos_enhanced.py --search-github --hf-csv "https://huggingface.co/datasets/<owner>/<repo>/resolve/main/data.csv"
   ```
2. **Stage 2 — Sparse-Clone `.tf` Files Only:**
   ```powershell
   .\.venv\Scripts\python benchmark\sparse_clone_tf_repos.py
   ```
3. **Stage 3 — Scan with Checkov & Export Training JSONL:**
   ```powershell
   .\.venv\Scripts\python benchmark\scan_and_index_tf_repos.py --run-checkov
   ```

*(Alternatively, `benchmark/build_dataset.py` provides a single-command CSV/TerraGoat builder supporting `--hf-csv` and `--local-csv`.)*
