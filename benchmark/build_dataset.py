"""Reusable dataset harvester and builder for IaCSentinel benchmark corpus.

Pulls AWS Terraform configurations from:
1. bridgecrewio/terragoat (pinned GitHub repository)
2. ManassehV2/IaC_Violation_Detection (GitHub CSV datasets)
3. Optional HuggingFace dataset CSV URLs or local CSV files (--hf-csv / --local-csv)

Filters strictly to AWS resources matching rules R-01 through R-10,
validates HCL2 syntax with python-hcl2, deduplicates by SHA-256 content hash,
splits into train_or_dev/ and held_out/, and writes ground_truth/cases.json + MANIFEST.json.
"""

from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import hcl2
import requests

csv.field_size_limit(10_000_000)

TERRGOAT_REPO = "https://github.com/bridgecrewio/terragoat.git"
MANASSEH_REPO = "https://github.com/ManassehV2/IaC_Violation_Detection.git"

# Default HuggingFace / external CSV URLs can be passed via --hf-csv
DEFAULT_HF_CSVS: list[str] = []

RULE_TARGETS: dict[str, dict[str, Any]] = {
    "R-01": {
        "resource": "aws_s3_bucket",
        "avd_ids": {"AVD-AWS-0086", "AVD-AWS-0087", "AVD-AWS-0091", "AVD-AWS-0093"},
        "intent_ref": "contracts/examples/example.intent.yaml",
    },
    "R-02": {
        "resource": "aws_s3_bucket",
        "avd_ids": {"AVD-AWS-0088", "AVD-AWS-0132"},
        "intent_ref": "contracts/examples/example.intent.yaml",
    },
    "R-03": {
        "resource": "aws_s3_bucket",
        "avd_ids": {"AVD-AWS-0090"},
        "intent_ref": "contracts/examples/example.intent.yaml",
    },
    "R-04": {
        "resource": "aws_security_group",
        "avd_ids": {"AVD-AWS-0107", "AVD-AWS-0104"},
        "intent_ref": "contracts/examples/example.intent.yaml",
    },
    "R-05": {
        "resource": "aws_db_instance",
        "avd_ids": {"AVD-AWS-0080", "AVD-AWS-0180"},
        "intent_ref": "contracts/examples/example.intent.yaml",
    },
    "R-06": {
        "resource": "aws_db_instance",
        "avd_ids": {"AVD-AWS-0079", "AVD-AWS-0080"},
        "intent_ref": "contracts/examples/example.intent.yaml",
    },
    "R-07": {
        "resource": "aws_ebs_volume",
        "avd_ids": {"AVD-AWS-0026", "AVD-AWS-0027", "AVD-AWS-0131"},
        "intent_ref": "contracts/examples/example.intent.yaml",
    },
    "R-08": {
        "resource": "aws_instance",
        "avd_ids": {"AVD-AWS-0028", "AVD-AWS-0131"},
        "intent_ref": "contracts/examples/example.intent.yaml",
    },
    "R-09": {
        "resource": "aws_iam_policy",
        "avd_ids": {"AVD-AWS-0057", "AVD-AWS-0058"},
        "intent_ref": "contracts/examples/example.intent.yaml",
    },
    "R-10": {
        "resource": "aws_kms_key",
        "avd_ids": {"AVD-AWS-0065"},
        "intent_ref": "contracts/examples/example.intent.yaml",
    },
}


def _git_clone_shallow(repo_url: str, dest: Path) -> str:
    """Shallow-clone a git repo and return its HEAD commit SHA."""
    subprocess.run(
        ["git", "clone", "--depth", "1", repo_url, str(dest)],
        check=True,
        capture_output=True,
        text=True,
    )
    res = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    return res.stdout.strip()


def _parse_rule_list(raw_rules: str | None) -> set[str]:
    """Parse violated_rules from Python-list string, JSON list, or comma-separated text."""
    if not raw_rules:
        return set()
    raw = raw_rules.strip()
    try:
        parsed = ast.literal_eval(raw)
        if isinstance(parsed, (list, set, tuple)):
            return {str(x).strip() for x in parsed if str(x).strip()}
    except Exception:
        pass
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return {str(x).strip() for x in parsed if str(x).strip()}
    except Exception:
        pass
    return {part.strip() for part in raw.split(",") if part.strip()}


def harvest_csv_file(
    csv_path: Path,
    source_label: str,
    harvested: dict[str, list[dict[str, Any]]],
    seen_hashes: set[str],
    max_per_rule: int = 4,
    code_column: str = "tf_code",
    rules_column: str = "violated_rules",
) -> int:
    """Read a CSV dataset, filter to valid HCL2 AWS R-01..R-10 cases, and append to harvested."""
    added = 0
    with csv_path.open("r", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            tf_code = (row.get(code_column) or row.get("code") or row.get("terraform") or "").strip()
            if not tf_code or len(tf_code) > 4000:
                continue
            digest = hashlib.sha256(tf_code.encode("utf-8")).hexdigest()
            if digest in seen_hashes:
                continue

            rules = _parse_rule_list(row.get(rules_column) or row.get("rules") or row.get("labels"))
            for r_key, cfg in RULE_TARGETS.items():
                if len(harvested[r_key]) >= max_per_rule:
                    continue
                if f'"{cfg["resource"]}"' not in tf_code:
                    continue
                matched_avd = sorted(rules & cfg["avd_ids"]) if rules else []
                if rules and not matched_avd:
                    continue
                try:
                    hcl2.loads(tf_code)
                except Exception:
                    continue

                seen_hashes.add(digest)
                harvested[r_key].append(
                    {
                        "source": source_label,
                        "matched_avd_rules": matched_avd,
                        "all_avd_rules": sorted(rules),
                        "tf_code": tf_code,
                    }
                )
                added += 1
                break
    return added


def download_hf_csv(url: str, dest: Path, timeout: int = 30) -> Path:
    """Download a CSV dataset from HuggingFace or another HTTP source."""
    resp = requests.get(url, timeout=timeout)
    resp.raise_for_status()
    dest.write_bytes(resp.content)
    return dest


def materialize_benchmark(
    bench_dir: Path,
    harvested: dict[str, list[dict[str, Any]]],
    sources_metadata: list[dict[str, Any]],
    train_ratio_count: int = 2,
) -> dict[str, Any]:
    """Write split .tf files, ground_truth/cases.json, MANIFEST.json, and README.md."""
    train_dest = bench_dir / "datasets" / "train_or_dev"
    held_out_dest = bench_dir / "datasets" / "held_out"
    gt_dest = bench_dir / "ground_truth"

    for d in (train_dest, held_out_dest, gt_dest):
        d.mkdir(parents=True, exist_ok=True)

    ground_truth_cases: list[dict[str, Any]] = []
    for r_key, items in sorted(harvested.items()):
        for idx, item in enumerate(items, start=1):
            split = "train_or_dev" if idx <= train_ratio_count else "held_out"
            target_dir = train_dest if split == "train_or_dev" else held_out_dest
            filename = f"{r_key}_case_{idx:02d}.tf"
            (target_dir / filename).write_text(item["tf_code"] + "\n", encoding="utf-8")

            ground_truth_cases.append(
                {
                    "case_id": f"{r_key}_case_{idx:02d}",
                    "rule_key": r_key,
                    "split": split,
                    "file": f"benchmark/datasets/{split}/{filename}",
                    "source": item["source"],
                    "expected_avd_rules": item["matched_avd_rules"],
                    "all_reported_avd_rules": item["all_avd_rules"],
                    "intent_contract": RULE_TARGETS[r_key]["intent_ref"],
                    "prohibited_changes": [
                        "delete_resource",
                        "modify_unrelated_resources",
                        "modify_provider_configuration",
                    ],
                    "human_reviewed": False,
                }
            )

    (gt_dest / "cases.json").write_text(
        json.dumps(ground_truth_cases, indent=2),
        encoding="utf-8",
    )

    per_rule_counts = {r: len(items) for r, items in sorted(harvested.items())}
    train_count = sum(1 for c in ground_truth_cases if c["split"] == "train_or_dev")
    held_count = sum(1 for c in ground_truth_cases if c["split"] == "held_out")

    manifest = {
        "benchmark_version": "1.0",
        "sources": sources_metadata,
        "harvested_total": len(ground_truth_cases),
        "train_or_dev_count": train_count,
        "held_out_count": held_count,
        "per_rule_counts": per_rule_counts,
    }
    (bench_dir / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2),
        encoding="utf-8",
    )

    readme = (
        "# IaCSentinel Benchmark Corpus\n\n"
        "This directory contains the evaluation benchmark corpus built by "
        "`benchmark/build_dataset.py` from pinned open-source sources, filtered to "
        "AWS Terraform configurations (`R-01` through `R-10`) and validated with `python-hcl2`.\n\n"
        "## Structure\n\n"
        "- `datasets/terragoat/`: Version-pinned AWS Terraform files from `bridgecrewio/terragoat`.\n"
        f"- `datasets/train_or_dev/`: Curated development split ({train_count} cases).\n"
        f"- `datasets/held_out/`: Unseen evaluation split ({held_count} cases).\n"
        "- `ground_truth/cases.json`: Per-case metadata mapping each `.tf` file to its rule key, "
        "source, expected AVD rule IDs, intent contract, and prohibited changes.\n"
        "- `MANIFEST.json`: Exact source URLs, pinned commit hashes, and per-rule case counts.\n\n"
        "## Per-Rule Harvested Counts\n\n"
        + "\n".join(f"- **{r}**: {cnt} cases" for r, cnt in per_rule_counts.items())
        + "\n"
    )
    (bench_dir / "README.md").write_text(readme, encoding="utf-8")
    return manifest


def build_all(
    bench_dir: Path,
    max_per_rule: int = 4,
    hf_csv_urls: list[str] | None = None,
    local_csvs: list[Path] | None = None,
    include_github: bool = True,
) -> dict[str, Any]:
    """Run the full dataset harvesting and benchmark materialization pipeline."""
    harvested: dict[str, list[dict[str, Any]]] = {r: [] for r in RULE_TARGETS}
    seen_hashes: set[str] = set()
    sources_metadata: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="iacsentinel_harvest_") as tmp_str:
        tmp = Path(tmp_str)

        if include_github:
            tg_tmp = tmp / "terragoat"
            tg_commit = _git_clone_shallow(TERRGOAT_REPO, tg_tmp)
            tg_dest = bench_dir / "datasets" / "terragoat"
            tg_dest.mkdir(parents=True, exist_ok=True)
            tg_files = []
            for f in sorted((tg_tmp / "terraform" / "aws").glob("*.tf")):
                shutil.copy2(f, tg_dest / f.name)
                tg_files.append(f.name)
            sources_metadata.append(
                {
                    "name": "bridgecrewio/terragoat",
                    "url": TERRGOAT_REPO,
                    "commit": tg_commit,
                    "files_copied": tg_files,
                    "destination": "benchmark/datasets/terragoat/",
                }
            )

            mn_tmp = tmp / "manasseh"
            mn_commit = _git_clone_shallow(MANASSEH_REPO, mn_tmp)
            mn_added = 0
            for csv_name in ("aws_gold.csv", "aws_eval.csv", "aws_train.csv"):
                csv_path = mn_tmp / "dataset" / csv_name
                if csv_path.exists():
                    mn_added += harvest_csv_file(
                        csv_path,
                        f"ManassehV2/IaC_Violation_Detection ({csv_name})",
                        harvested,
                        seen_hashes,
                        max_per_rule=max_per_rule,
                    )
            sources_metadata.append(
                {
                    "name": "ManassehV2/IaC_Violation_Detection",
                    "url": MANASSEH_REPO,
                    "commit": mn_commit,
                    "harvested_count": mn_added,
                }
            )

        for idx, url in enumerate(hf_csv_urls or [], start=1):
            hf_file = tmp / f"hf_source_{idx}.csv"
            download_hf_csv(url, hf_file)
            cnt = harvest_csv_file(
                hf_file,
                f"HuggingFace ({url})",
                harvested,
                seen_hashes,
                max_per_rule=max_per_rule,
            )
            sources_metadata.append(
                {
                    "name": f"huggingface_csv_{idx}",
                    "url": url,
                    "harvested_count": cnt,
                }
            )

        for csv_path in local_csvs or []:
            cnt = harvest_csv_file(
                csv_path,
                f"LocalCSV ({csv_path.name})",
                harvested,
                seen_hashes,
                max_per_rule=max_per_rule,
            )
            sources_metadata.append(
                {
                    "name": csv_path.name,
                    "path": str(csv_path),
                    "harvested_count": cnt,
                }
            )

    return materialize_benchmark(bench_dir, harvested, sources_metadata)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build IaCSentinel benchmark dataset.")
    parser.add_argument(
        "--bench-dir",
        type=Path,
        default=Path("benchmark"),
        help="Target benchmark directory (default: benchmark)",
    )
    parser.add_argument(
        "--max-per-rule",
        type=int,
        default=4,
        help="Maximum harvested cases per rule R-01..R-10 (default: 4)",
    )
    parser.add_argument(
        "--hf-csv",
        action="append",
        default=[],
        help="Additional HuggingFace (or HTTP) CSV URL to harvest from (repeatable).",
    )
    parser.add_argument(
        "--local-csv",
        action="append",
        type=Path,
        default=[],
        help="Additional local CSV file path to harvest from (repeatable).",
    )
    parser.add_argument(
        "--no-github",
        action="store_true",
        help="Skip cloning GitHub sources (useful when testing with --local-csv or --hf-csv).",
    )
    args = parser.parse_args()

    manifest = build_all(
        bench_dir=args.bench_dir,
        max_per_rule=args.max_per_rule,
        hf_csv_urls=args.hf_csv,
        local_csvs=args.local_csv,
        include_github=not args.no_github,
    )
    print(
        f"Benchmark built: {manifest['harvested_total']} cases "
        f"(train_or_dev={manifest['train_or_dev_count']}, held_out={manifest['held_out_count']})"
    )


if __name__ == "__main__":
    main()
