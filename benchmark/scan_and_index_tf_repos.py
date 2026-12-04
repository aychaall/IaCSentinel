"""Stage 3: Scan, map to R-01..R-10, and index Terraform files for training & evaluation.

Extracts AWS resource blocks via python-hcl2, optionally runs Checkov to label
misconfigurations (CKV_AWS_*), maps findings to IaCSentinel rules R-01..R-10,
and exports:
  - `benchmark/datasets/training_corpus.jsonl` (JSONL records for training / RAG / eval)
  - `benchmark/index.json` (summary index by rule and resource type)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import hcl2

# Checkov rule IDs -> IaCSentinel rule keys (R-01 .. R-10)
CHECKOV_TO_RULE: dict[str, str] = {
    "CKV_AWS_53": "R-01",
    "CKV_AWS_54": "R-01",
    "CKV_AWS_55": "R-01",
    "CKV_AWS_56": "R-01",
    "CKV_AWS_19": "R-02",
    "CKV_AWS_145": "R-02",
    "CKV_AWS_21": "R-03",
    "CKV_AWS_24": "R-04",
    "CKV_AWS_25": "R-04",
    "CKV_AWS_260": "R-04",
    "CKV_AWS_17": "R-05",
    "CKV_AWS_16": "R-06",
    "CKV_AWS_3": "R-07",
    "CKV_AWS_189": "R-07",
    "CKV_AWS_79": "R-08",
    "CKV_AWS_62": "R-09",
    "CKV_AWS_63": "R-09",
    "CKV_AWS_7": "R-10",
}

RESOURCE_TO_DEFAULT_RULES: dict[str, list[str]] = {
    "aws_s3_bucket": ["R-01", "R-02", "R-03"],
    "aws_s3_bucket_public_access_block": ["R-01"],
    "aws_security_group": ["R-04"],
    "aws_db_instance": ["R-05", "R-06"],
    "aws_ebs_volume": ["R-07"],
    "aws_instance": ["R-08"],
    "aws_iam_policy": ["R-09"],
    "aws_kms_key": ["R-10"],
}


def run_checkov_scan(target_dir: Path) -> list[dict[str, Any]]:
    """Run Checkov in JSON mode on target_dir and return failed check records."""
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "checkov.main",
            "-d",
            str(target_dir),
            "--framework",
            "terraform",
            "-o",
            "json",
            "--quiet",
            "--compact",
        ],
        capture_output=True,
        text=True,
    )
    if not proc.stdout.strip():
        return []
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []

    if isinstance(payload, dict):
        payload = [payload]

    failed: list[dict[str, Any]] = []
    for report in payload:
        results = report.get("results", {})
        for check in results.get("failed_checks", []):
            failed.append(
                {
                    "check_id": check.get("check_id"),
                    "check_name": check.get("check_name"),
                    "file_path": check.get("file_path", "").lstrip("/\\"),
                    "resource": check.get("resource"),
                    "file_line_range": check.get("file_line_range", []),
                }
            )
    return failed


_IDENTIFIER_KEYS = {"bucket", "name", "identifier", "description", "tags"}


def _normalize_ast_value(value: Any, key_name: str | None = None) -> Any:
    """Normalize parsed HCL2 structures for structural deduplication."""
    if key_name in _IDENTIFIER_KEYS and isinstance(value, str):
        return "<ID>"
    if isinstance(value, dict):
        return {
            k: _normalize_ast_value(v, key_name=k)
            for k, v in sorted(value.items())
        }
    if isinstance(value, list):
        normalized = [_normalize_ast_value(v, key_name=key_name) for v in value]
        return sorted(normalized, key=lambda item: json.dumps(item, sort_keys=True))
    return value


def compute_structural_hash(content: str) -> str | None:
    """Compute a SHA-256 hash of normalized AWS resource AST blocks."""
    try:
        parsed = hcl2.loads(content)
    except Exception:
        return None

    normalized_resources: list[dict[str, Any]] = []
    for block in parsed.get("resource", []):
        if not isinstance(block, dict):
            continue
        for res_type, res_instances in sorted(block.items()):
            if res_type not in RESOURCE_TO_DEFAULT_RULES:
                continue
            if isinstance(res_instances, dict):
                for _res_name, attrs in sorted(res_instances.items()):
                    normalized_resources.append(
                        {
                            "resource_type": res_type,
                            "attributes": _normalize_ast_value(attrs),
                        }
                    )
    if not normalized_resources:
        return None
    canonical = json.dumps(normalized_resources, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _resolve_eval_split(split_name: str, tf_path: Path) -> str:
    """Assign repository-level eval_split ('train_or_dev' or 'held_out') to prevent leakage."""
    path_str = str(tf_path).replace("\\", "/")
    if split_name == "held_out" or "RhinoSecurityLabs__cloudgoat" in path_str:
        return "held_out"
    return "train_or_dev"


def extract_aws_resources(tf_path: Path) -> list[dict[str, Any]]:
    """Parse a .tf file with python-hcl2 and return target AWS resource metadata."""
    content = tf_path.read_text(encoding="utf-8", errors="replace")
    try:
        parsed = hcl2.loads(content)
    except Exception:
        return []

    resources: list[dict[str, Any]] = []
    for block in parsed.get("resource", []):
        if not isinstance(block, dict):
            continue
        for res_type, res_instances in block.items():
            if res_type not in RESOURCE_TO_DEFAULT_RULES:
                continue
            if isinstance(res_instances, dict):
                for res_name in res_instances:
                    resources.append(
                        {
                            "resource_type": res_type,
                            "resource_address": f"{res_type}.{res_name}",
                            "candidate_rules": RESOURCE_TO_DEFAULT_RULES[res_type],
                        }
                    )
    return resources


def index_and_export(
    scan_dirs: list[Path],
    output_jsonl: Path,
    output_index: Path,
    use_checkov: bool = False,
    dedup_mode: str = "structural",
) -> dict[str, Any]:
    """Index .tf files across scan_dirs and export training JSONL + summary index."""
    records: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    by_rule: dict[str, int] = {f"R-{i:02d}": 0 for i in range(1, 11)}
    by_resource: dict[str, int] = {}
    by_eval_split: dict[str, int] = {"train_or_dev": 0, "held_out": 0}
    duplicates_skipped = 0

    checkov_by_file: dict[str, list[dict[str, Any]]] = {}
    if use_checkov:
        for d in scan_dirs:
            if d.exists():
                for finding in run_checkov_scan(d):
                    fname = Path(finding["file_path"]).name
                    checkov_by_file.setdefault(fname, []).append(finding)

    for scan_dir in scan_dirs:
        if not scan_dir.exists():
            continue
        split = scan_dir.name
        for tf_file in sorted(scan_dir.rglob("*.tf")):
            content = tf_file.read_text(encoding="utf-8", errors="replace").strip()
            if not content:
                continue
            exact_digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
            struct_digest = compute_structural_hash(content)

            dedup_key = (
                struct_digest if (dedup_mode == "structural" and struct_digest) else exact_digest
            )
            if dedup_key in seen_hashes:
                duplicates_skipped += 1
                continue

            resources = extract_aws_resources(tf_file)
            if not resources:
                continue
            seen_hashes.add(dedup_key)

            eval_split = _resolve_eval_split(split, tf_file)
            by_eval_split[eval_split] = by_eval_split.get(eval_split, 0) + 1

            file_findings = checkov_by_file.get(tf_file.name, [])
            mapped_rules = sorted(
                {
                    CHECKOV_TO_RULE[f["check_id"]]
                    for f in file_findings
                    if f.get("check_id") in CHECKOV_TO_RULE
                }
            )
            if not mapped_rules:
                mapped_rules = sorted(
                    {r for res in resources for r in res["candidate_rules"]}
                )

            for r_key in mapped_rules:
                by_rule[r_key] = by_rule.get(r_key, 0) + 1
            for res in resources:
                rt = res["resource_type"]
                by_resource[rt] = by_resource.get(rt, 0) + 1

            records.append(
                {
                    "id": exact_digest[:12],
                    "structural_hash": (struct_digest or exact_digest)[:12],
                    "split": split,
                    "eval_split": eval_split,
                    "file": str(tf_file).replace("\\", "/"),
                    "rule_keys": mapped_rules,
                    "resources": [r["resource_address"] for r in resources],
                    "resource_types": sorted({r["resource_type"] for r in resources}),
                    "checkov_findings": file_findings,
                    "tf_code": content,
                }
            )

    output_jsonl.parent.mkdir(parents=True, exist_ok=True)
    with output_jsonl.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")

    index_data = {
        "total_records": len(records),
        "duplicates_skipped": duplicates_skipped,
        "dedup_mode": dedup_mode,
        "checkov_enabled": use_checkov,
        "counts_by_eval_split": by_eval_split,
        "counts_by_rule": by_rule,
        "counts_by_resource_type": by_resource,
        "jsonl_path": str(output_jsonl).replace("\\", "/"),
    }
    output_index.parent.mkdir(parents=True, exist_ok=True)
    output_index.write_text(json.dumps(index_data, indent=2), encoding="utf-8")
    return index_data


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Stage 3: Scan and index Terraform repositories for training & evaluation."
    )
    parser.add_argument(
        "--scan-dir",
        action="append",
        type=Path,
        default=None,
        help="Directory to scan/index (repeatable; defaults to benchmark/datasets/train_or_dev, held_out, terragoat, harvested)",
    )
    parser.add_argument(
        "--output-jsonl",
        type=Path,
        default=Path("benchmark/datasets/training_corpus.jsonl"),
        help="Output JSONL training corpus path",
    )
    parser.add_argument(
        "--output-index",
        type=Path,
        default=Path("benchmark/index.json"),
        help="Output summary index JSON path",
    )
    parser.add_argument(
        "--run-checkov",
        action="store_true",
        help="Run Checkov scanner to attach CKV_AWS_* labels to each record",
    )
    parser.add_argument(
        "--dedup-mode",
        choices=["exact", "structural"],
        default="structural",
        help="Deduplication strategy: 'structural' (AST-normalized, default) or 'exact' (SHA-256).",
    )
    args = parser.parse_args()

    scan_dirs = args.scan_dir or [
        Path("benchmark/datasets/train_or_dev"),
        Path("benchmark/datasets/held_out"),
        Path("benchmark/datasets/terragoat"),
        Path("benchmark/datasets/harvested"),
    ]
    summary = index_and_export(
        scan_dirs=scan_dirs,
        output_jsonl=args.output_jsonl,
        output_index=args.output_index,
        use_checkov=args.run_checkov,
        dedup_mode=args.dedup_mode,
    )
    print(
        f"Indexed {summary['total_records']} records (skipped {summary['duplicates_skipped']} duplicates) "
        f"-> {args.output_jsonl} (index: {args.output_index})"
    )


if __name__ == "__main__":
    main()
