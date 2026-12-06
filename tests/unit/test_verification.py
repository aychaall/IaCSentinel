"""Unit tests for disposable verification and feedback sanitization."""

import hashlib
from unittest.mock import patch

import pytest

from iacsentinel.contracts import CheckResult, GateResult, PatchProposal, PipelineStatus
from iacsentinel.ingestion import load_contract
from iacsentinel.verification import sanitize_feedback, verify
from iacsentinel.verification.verifier import _run_terraform_cmd


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_verify_preserves_original_repo_and_detects_not_run(tmp_path):
    tf = tmp_path / "main.tf"
    tf.write_text(
        'resource "aws_s3_bucket" "demo_bucket" {\n'
        '  bucket = "demo-bucket"\n'
        "}\n",
        encoding="utf-8",
    )
    before_hash = _sha256(tf)
    contract = load_contract("contracts/examples/example.intent.yaml")

    diff = (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,3 +1,10 @@\n"
        ' resource "aws_s3_bucket" "demo_bucket" {\n'
        '   bucket = "demo-bucket"\n'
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
    proposal = PatchProposal(
        proposal_id="p-1",
        finding_id="f-1",
        target_path="main.tf",
        target_resource="aws_s3_bucket.demo_bucket",
        unified_diff=diff,
        rationale="Add public access block",
        assumptions=[],
        touched_resources=["aws_s3_bucket.demo_bucket"],
    )

    with patch("iacsentinel.verification.verifier.scan", return_value=[]):
        report = verify(proposal, str(tmp_path), contract, before_findings=[])

    # Original file must remain byte-for-byte identical.
    assert _sha256(tf) == before_hash
    # HCL parse and resource preservation passed.
    assert report.checks[0] == CheckResult.PASS
    assert report.checks[1] == CheckResult.PASS
    # Without initialized providers, terraform validate is NOT_RUN (never silently PASS).
    assert CheckResult.NOT_RUN in report.checks
    assert any("NOT_RUN" in lim for lim in report.limitations)


def test_forbidden_terraform_subcommands_raise(tmp_path):
    for cmd in ("apply", "destroy", "import"):
        with pytest.raises(ValueError):
            _run_terraform_cmd([cmd], cwd=tmp_path)


def test_sanitize_feedback_strips_temp_paths_and_secrets():
    gate_res = GateResult(
        proposal_id="p-1",
        status=PipelineStatus.REJECTED,
        checks={"diff": CheckResult.FAIL},
        reasons=[
            "Error in C:\\Users\\LENOVO\\AppData\\Local\\Temp\\iacsentinel_verify_xyz123\\main.tf",
            "Leaked IAC_SENTINEL_CANARY_12345",
        ],
        missing_information=[],
    )
    fb = sanitize_feedback(gate_res)
    assert "iacsentinel_verify_" not in fb
    assert "IAC_SENTINEL_CANARY_12345" not in fb
    assert "<disposable_workspace>" in fb
    assert "[REDACTED:CANARY]" in fb
