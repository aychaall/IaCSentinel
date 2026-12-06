"""Unit tests for the deterministic safety gate."""

from iacsentinel.contracts import CheckResult, PatchProposal, PipelineStatus
from iacsentinel.ingestion import load_contract
from iacsentinel.patching import gate


def _setup_repo(tmp_path):
    tf = tmp_path / "main.tf"
    tf.write_text(
        'resource "aws_s3_bucket" "demo_bucket" {\n'
        '  bucket = "demo-bucket"\n'
        '}\n',
        encoding="utf-8",
    )
    return tf


def test_gate_accepts_valid_minimal_patch(tmp_path):
    _setup_repo(tmp_path)
    contract = load_contract("contracts/examples/example.intent.yaml")
    diff = (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,3 +1,10 @@\n"
        ' resource "aws_s3_bucket" "demo_bucket" {\n'
        '   bucket = "demo-bucket"\n'
        " }\n"
        '+\n'
        '+resource "aws_s3_bucket_public_access_block" "demo_bucket" {\n'
        '+  bucket                  = aws_s3_bucket.demo_bucket.id\n'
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
        touched_resources=["aws_s3_bucket.demo_bucket", "aws_s3_bucket_public_access_block.demo_bucket"],
    )
    res = gate(proposal, str(tmp_path), contract)
    assert res.status == PipelineStatus.CHECKS_PASSED
    assert all(v == CheckResult.PASS for v in res.checks.values())


def test_gate_rejects_path_traversal(tmp_path):
    _setup_repo(tmp_path)
    contract = load_contract("contracts/examples/example.intent.yaml")
    diff = "--- a/../evil.tf\n+++ b/../evil.tf\n@@ -1,1 +1,1 @@\n-a\n+b\n"
    proposal = PatchProposal(
        proposal_id="p-2",
        finding_id="f-1",
        target_path="../evil.tf",
        target_resource="aws_s3_bucket.demo_bucket",
        unified_diff=diff,
        rationale="Traversal",
        assumptions=[],
        touched_resources=["aws_s3_bucket.demo_bucket"],
    )
    res = gate(proposal, str(tmp_path), contract)
    assert res.status == PipelineStatus.REJECTED
    assert res.checks["path_allowlist"] == CheckResult.FAIL


def test_gate_rejects_resource_deletion(tmp_path):
    _setup_repo(tmp_path)
    contract = load_contract("contracts/examples/example.intent.yaml")
    diff = (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,3 +1,1 @@\n"
        '-resource "aws_s3_bucket" "demo_bucket" {\n'
        '-  bucket = "demo-bucket"\n'
        '-}\n'
        "+# removed\n"
    )
    proposal = PatchProposal(
        proposal_id="p-3",
        finding_id="f-1",
        target_path="main.tf",
        target_resource="aws_s3_bucket.demo_bucket",
        unified_diff=diff,
        rationale="Delete bucket",
        assumptions=[],
        touched_resources=["aws_s3_bucket.demo_bucket"],
    )
    res = gate(proposal, str(tmp_path), contract)
    assert res.status == PipelineStatus.REJECTED
    assert res.checks["no_resource_deletion"] == CheckResult.FAIL


def test_gate_rejects_unrelated_resource_and_provider_edit(tmp_path):
    _setup_repo(tmp_path)
    contract = load_contract("contracts/examples/example.intent.yaml")
    diff = (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,3 +1,6 @@\n"
        ' resource "aws_s3_bucket" "demo_bucket" {\n'
        '   bucket = "demo-bucket"\n'
        " }\n"
        '+provider "aws" {\n'
        '+  region = "us-east-1"\n'
        "+}\n"
    )
    proposal = PatchProposal(
        proposal_id="p-4",
        finding_id="f-1",
        target_path="main.tf",
        target_resource="aws_s3_bucket.demo_bucket",
        unified_diff=diff,
        rationale="Modify provider and unrelated resource",
        assumptions=[],
        touched_resources=["aws_s3_bucket.demo_bucket", "aws_instance.unrelated"],
    )
    res = gate(proposal, str(tmp_path), contract)
    assert res.status == PipelineStatus.REJECTED
    assert res.checks["resource_scope"] == CheckResult.FAIL
    assert res.checks["no_provider_modification"] == CheckResult.FAIL
