import csv
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from benchmark.build_dataset import (
    RULE_TARGETS,
    build_all,
    download_hf_csv,
    harvest_csv_file,
)


def _write_sample_csv(path: Path, rows: list[dict[str, str]]) -> Path:
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["tf_code", "violated_rules"])
        writer.writeheader()
        writer.writerows(rows)
    return path


def test_harvest_csv_filters_valid_aws_rules_and_rejects_bad_hcl(tmp_path: Path):
    csv_path = _write_sample_csv(
        tmp_path / "sample.csv",
        [
            # Valid R-01 S3 bucket
            {
                "tf_code": 'resource "aws_s3_bucket" "b1" {\n  bucket = "demo-1"\n}',
                "violated_rules": "['AVD-AWS-0086']",
            },
            # Duplicate of b1 (should be skipped)
            {
                "tf_code": 'resource "aws_s3_bucket" "b1" {\n  bucket = "demo-1"\n}',
                "violated_rules": "['AVD-AWS-0086']",
            },
            # Invalid HCL2 (should be rejected)
            {
                "tf_code": 'resource "aws_s3_bucket" "broken" { bucket = ',
                "violated_rules": "['AVD-AWS-0086']",
            },
            # Out-of-scope resource (EKS) -> skipped
            {
                "tf_code": 'resource "aws_eks_cluster" "eks" {\n  name = "x"\n}',
                "violated_rules": "['AVD-AWS-0039']",
            },
            # Valid R-10 KMS key
            {
                "tf_code": 'resource "aws_kms_key" "k1" {\n  enable_key_rotation = false\n}',
                "violated_rules": "['AVD-AWS-0065']",
            },
        ],
    )

    harvested = {r: [] for r in RULE_TARGETS}
    seen: set[str] = set()
    added = harvest_csv_file(csv_path, "test-source", harvested, seen, max_per_rule=4)

    assert added == 2
    assert len(harvested["R-01"]) == 1
    assert len(harvested["R-10"]) == 1
    assert harvested["R-01"][0]["matched_avd_rules"] == ["AVD-AWS-0086"]


def test_build_all_with_local_csv_creates_splits_and_manifest(tmp_path: Path):
    rows = [
        {
            "tf_code": f'resource "aws_s3_bucket" "b{i}" {{\n  bucket = "demo-{i}"\n}}',
            "violated_rules": "['AVD-AWS-0086']",
        }
        for i in range(1, 5)
    ]
    csv_path = _write_sample_csv(tmp_path / "hf_export.csv", rows)
    bench_out = tmp_path / "benchmark"

    manifest = build_all(
        bench_dir=bench_out,
        max_per_rule=4,
        local_csvs=[csv_path],
        include_github=False,
    )

    assert manifest["harvested_total"] == 4
    assert manifest["train_or_dev_count"] == 2
    assert manifest["held_out_count"] == 2
    assert (bench_out / "MANIFEST.json").exists()
    assert (bench_out / "README.md").exists()
    assert (bench_out / "ground_truth" / "cases.json").exists()

    cases = json.loads((bench_out / "ground_truth" / "cases.json").read_text(encoding="utf-8"))
    assert len(cases) == 4
    assert (bench_out / "datasets" / "train_or_dev" / "R-01_case_01.tf").exists()
    assert (bench_out / "datasets" / "held_out" / "R-01_case_04.tf").exists()


def test_download_hf_csv_writes_response_bytes(tmp_path: Path):
    mock_resp = MagicMock()
    mock_resp.content = b'tf_code,violated_rules\n"resource ""aws_kms_key"" ""k"" {}","[\'AVD-AWS-0065\']"\n'
    mock_resp.raise_for_status.return_value = None

    with patch("benchmark.build_dataset.requests.get", return_value=mock_resp) as mock_get:
        out_file = download_hf_csv("https://huggingface.co/datasets/example/resolve/main/data.csv", tmp_path / "hf.csv")
        mock_get.assert_called_once()
        assert out_file.exists()
        assert b"aws_kms_key" in out_file.read_bytes()


def test_committed_benchmark_manifest_and_ground_truth_valid():
    bench_dir = Path(__file__).resolve().parents[2] / "benchmark"
    manifest = json.loads((bench_dir / "MANIFEST.json").read_text(encoding="utf-8"))
    cases = json.loads((bench_dir / "ground_truth" / "cases.json").read_text(encoding="utf-8"))

    assert manifest["benchmark_version"] in {"1.0", "1.1"}
    assert len(manifest["sources"]) == 9
    assert len(cases) >= 30
    for c in cases:
        assert (Path(__file__).resolve().parents[2] / c["file"]).exists()
