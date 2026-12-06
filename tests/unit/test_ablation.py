"""Unit tests for the FR-25 A/B/C/D ablation evaluation runner."""

from unittest.mock import patch

from benchmark.evaluate_ablation import run_ablation
from iacsentinel.contracts import Finding


def test_run_ablation_produces_all_four_configs(tmp_path):
    tf = tmp_path / "R-01.tf"
    tf.write_text('resource "aws_s3_bucket" "demo_bucket" {\n  bucket = "demo"\n}\n', encoding="utf-8")

    finding = Finding(
        finding_id="f-1",
        tool="checkov",
        rule_id="CKV_AWS_54",
        severity="HIGH",
        file="R-01.tf",
        line_range=(1, 3),
        resource_address="aws_s3_bucket.demo_bucket",
        title="S3 public access",
        evidence="Missing block",
        scanner_version="3.4.11",
    )

    valid_diff = (
        "--- a/R-01.tf\n"
        "+++ b/R-01.tf\n"
        "@@ -1,3 +1,10 @@\n"
        ' resource "aws_s3_bucket" "demo_bucket" {\n'
        '   bucket = "demo"\n'
        " }\n"
        "+\n"
        '+resource "aws_s3_bucket_public_access_block" "demo_bucket" {\n'
        "+  bucket                  = aws_s3_bucket.demo_bucket.id\n"
        "+  block_public_acls       = true\n"
        "+  block_public_policy     = true\n"
        "+  ignore_public_acls      = true\n"
        "+  restrict_public_buckets = true\n"
        "+}\n"
    )

    analyst_out = {
        "finding_id": "f-1",
        "applicability": "APPLICABLE",
        "evidence_refs": ["f-1"],
        "impact": "Exposure",
        "assumptions": [],
        "required_constraints": [],
        "missing_information": [],
        "recommendation": "Add block",
    }
    proposal_out = {
        "proposal_id": "p-1",
        "finding_id": "f-1",
        "target_path": "R-01.tf",
        "target_resource": "aws_s3_bucket.demo_bucket",
        "unified_diff": valid_diff,
        "rationale": "Add block",
        "assumptions": [],
        "touched_resources": ["aws_s3_bucket.demo_bucket"],
    }
    reviewer_out = {
        "proposal_id": "p-1",
        "verdict": "APPROVED",
        "issues": [],
        "evidence_refs": ["f-1"],
        "required_revision": [],
        "missing_information": [],
    }

    out_dir = tmp_path / "ablation_out"
    with (
        patch("benchmark.evaluate_ablation.scan", return_value=[finding]),
        patch("iacsentinel.orchestration.pipeline.scan", return_value=[finding]),
        patch("iacsentinel.verification.verifier.scan", return_value=[]),
        patch("benchmark.evaluate_ablation.llm_call", return_value=proposal_out),
        patch("iacsentinel.agents.analyst.agent.llm_call", return_value=analyst_out),
        patch("iacsentinel.agents.remediator.agent.llm_call", return_value=proposal_out),
        patch("iacsentinel.agents.reviewer.agent.llm_call", return_value=reviewer_out),
    ):
        res = run_ablation(str(tmp_path), output_dir=str(out_dir))

    assert set(res["configs"].keys()) == {
        "A_scanners_only",
        "B_single_agent",
        "C_three_agents_no_verify",
        "D_full_governed",
    }
    assert (out_dir / "ablation_results.json").exists()
