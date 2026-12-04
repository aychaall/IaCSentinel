import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from benchmark.harvest_aws_terraform_repos_enhanced import (
    build_catalog,
    search_github_aws_tf_repos,
)
from benchmark.scan_and_index_tf_repos import (
    extract_aws_resources,
    index_and_export,
)
from benchmark.sparse_clone_tf_repos import (
    clone_from_catalog,
    validate_and_collect_tf_files,
)


def test_harvest_build_catalog_offline(tmp_path: Path):
    out = tmp_path / "repo_catalog.json"
    catalog = build_catalog(
        output_path=out,
        search_github=False,
        hf_csv_urls=["https://huggingface.co/datasets/demo/resolve/main/aws.csv"],
    )

    assert out.exists()
    assert len(catalog["repositories"]) >= 2
    assert len(catalog["huggingface_csvs"]) == 1


def test_search_github_aws_tf_repos_mocked():
    mock_resp = MagicMock()
    mock_resp.json.return_value = {
        "items": [
            {
                "full_name": "org/aws-tf-demo",
                "clone_url": "https://github.com/org/aws-tf-demo.git",
                "stargazers_count": 42,
                "default_branch": "main",
                "description": "Demo AWS TF",
            }
        ]
    }
    mock_resp.raise_for_status.return_value = None

    with patch("benchmark.harvest_aws_terraform_repos_enhanced.requests.get", return_value=mock_resp):
        repos = search_github_aws_tf_repos(max_results=5)
        assert len(repos) == 1
        assert repos[0]["name"] == "org/aws-tf-demo"


def test_sparse_clone_validate_and_collect_tf_files(tmp_path: Path):
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "main.tf").write_text(
        'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n',
        encoding="utf-8",
    )
    (repo_dir / "dup.tf").write_text(
        'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n',
        encoding="utf-8",
    )
    (repo_dir / "invalid.tf").write_text(
        'resource "aws_s3_bucket" "bad" { bucket = ',
        encoding="utf-8",
    )

    collected = validate_and_collect_tf_files(repo_dir)
    assert len(collected) == 1
    assert collected[0]["path"].endswith("dup.tf")


def test_clone_from_catalog_mocked(tmp_path: Path):
    catalog_path = tmp_path / "catalog.json"
    catalog_path.write_text(
        json.dumps(
            {
                "repositories": [
                    {
                        "name": "demo/repo",
                        "url": "https://github.com/demo/repo.git",
                        "subpaths": ["*.tf"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    workspace = tmp_path / "cloned"

    def fake_sparse_clone(repo_url: str, dest_dir: Path, subpaths=None) -> str:
        dest_dir.mkdir(parents=True, exist_ok=True)
        (dest_dir / "s3.tf").write_text(
            'resource "aws_s3_bucket" "x" {\n  bucket = "y"\n}\n',
            encoding="utf-8",
        )
        return "abc123def"

    with patch("benchmark.sparse_clone_tf_repos.sparse_clone_repo", side_effect=fake_sparse_clone):
        summary = clone_from_catalog(catalog_path, workspace)

    assert summary["repos_cloned"] == 1
    assert summary["total_unique_valid_tf"] == 1
    assert (workspace / "clone_summary.json").exists()


def test_extract_and_index_training_corpus(tmp_path: Path):
    tf_dir = tmp_path / "train_or_dev"
    tf_dir.mkdir()
    tf_file = tf_dir / "kms.tf"
    tf_file.write_text(
        'resource "aws_kms_key" "k" {\n  enable_key_rotation = false\n}\n',
        encoding="utf-8",
    )

    resources = extract_aws_resources(tf_file)
    assert len(resources) == 1
    assert resources[0]["resource_type"] == "aws_kms_key"

    jsonl_out = tmp_path / "training_corpus.jsonl"
    idx_out = tmp_path / "index.json"
    summary = index_and_export([tf_dir], jsonl_out, idx_out, use_checkov=False)

    assert summary["total_records"] == 1
    assert summary["counts_by_rule"]["R-10"] == 1
    lines = jsonl_out.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["rule_keys"] == ["R-10"]
    assert rec["split"] == "train_or_dev"


def test_structural_deduplication_and_eval_split(tmp_path: Path):
    train_dir = tmp_path / "train_or_dev"
    held_dir = tmp_path / "held_out"
    train_dir.mkdir()
    held_dir.mkdir()

    # Two trivial clones (only bucket name & resource label differ) -> should collapse to 1
    (train_dir / "s3_a.tf").write_text(
        'resource "aws_s3_bucket" "bucket_a" {\n  bucket = "name-alpha"\n}\n',
        encoding="utf-8",
    )
    (train_dir / "s3_b.tf").write_text(
        'resource "aws_s3_bucket" "bucket_b" {\n  bucket = "name-beta"\n}\n',
        encoding="utf-8",
    )
    # Different security configuration in held_out -> must NOT collapse
    (held_dir / "ebs_safe.tf").write_text(
        'resource "aws_ebs_volume" "v1" {\n  size = 20\n  encrypted = true\n}\n',
        encoding="utf-8",
    )
    (held_dir / "ebs_vuln.tf").write_text(
        'resource "aws_ebs_volume" "v2" {\n  size = 20\n  encrypted = false\n}\n',
        encoding="utf-8",
    )

    jsonl_out = tmp_path / "corpus.jsonl"
    idx_out = tmp_path / "index.json"
    summary = index_and_export(
        [train_dir, held_dir],
        jsonl_out,
        idx_out,
        use_checkov=False,
        dedup_mode="structural",
    )

    assert summary["total_records"] == 3
    assert summary["duplicates_skipped"] == 1
    assert summary["counts_by_eval_split"] == {"train_or_dev": 1, "held_out": 2}
