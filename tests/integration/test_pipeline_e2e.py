"""End-to-end integration tests for the LangGraph orchestration pipeline."""

from unittest.mock import patch

from iacsentinel import audit
from iacsentinel.contracts import Finding, PipelineConfig, PipelineStatus
from iacsentinel.github import prepare_pull_request
from iacsentinel.orchestration import run_pipeline
from iacsentinel.reporting import report


def _vulnerable_s3_repo(tmp_path):
    tf = tmp_path / "main.tf"
    tf.write_text(
        'resource "aws_s3_bucket" "demo_bucket" {\n'
        '  bucket = "iacsentinel-demo-bucket"\n'
        "}\n",
        encoding="utf-8",
    )
    return tf


def test_pipeline_success_case_and_audit_chain(tmp_path):
    _vulnerable_s3_repo(tmp_path)
    audit_file = tmp_path / "audit.jsonl"

    finding = Finding(
        finding_id="f-s3-1",
        tool="checkov",
        rule_id="CKV_AWS_54",
        severity="HIGH",
        file="main.tf",
        line_range=(1, 3),
        resource_address="aws_s3_bucket.demo_bucket",
        title="Ensure S3 bucket has block public policy",
        evidence="Missing public access block",
        scanner_version="3.4.11",
    )

    valid_diff = (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,3 +1,10 @@\n"
        ' resource "aws_s3_bucket" "demo_bucket" {\n'
        '   bucket = "iacsentinel-demo-bucket"\n'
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
        "finding_id": "f-s3-1",
        "applicability": "APPLICABLE",
        "evidence_refs": ["f-s3-1"],
        "impact": "Public access block missing",
        "assumptions": [],
        "required_constraints": ["preserve_resource_identity=true"],
        "missing_information": [],
        "recommendation": "Add aws_s3_bucket_public_access_block",
    }
    remediator_out = {
        "proposal_id": "p-s3-1",
        "finding_id": "f-s3-1",
        "target_path": "main.tf",
        "target_resource": "aws_s3_bucket.demo_bucket",
        "unified_diff": valid_diff,
        "rationale": "Add public access block",
        "assumptions": [],
        "touched_resources": ["aws_s3_bucket.demo_bucket", "aws_s3_bucket_public_access_block.demo_bucket"],
    }
    reviewer_out = {
        "proposal_id": "p-s3-1",
        "verdict": "APPROVED",
        "issues": [],
        "evidence_refs": ["f-s3-1"],
        "required_revision": [],
        "missing_information": [],
    }

    cfg = PipelineConfig(model_id="qwen2.5-coder:7b", scanner_tools=["checkov"])

    with (
        patch("iacsentinel.orchestration.pipeline.scan", return_value=[finding]),
        patch("iacsentinel.verification.verifier.scan", return_value=[]),
        patch("iacsentinel.agents.analyst.agent.llm_call", return_value=analyst_out),
        patch("iacsentinel.agents.remediator.agent.llm_call", return_value=remediator_out),
        patch("iacsentinel.agents.reviewer.agent.llm_call", return_value=reviewer_out),
    ):
        records = run_pipeline(
            path=str(tmp_path),
            config=cfg,
            contract_path="contracts/examples/example.intent.yaml",
            audit_log_path=str(audit_file),
        )

    assert len(records) == 1
    assert records[0].final_status == PipelineStatus.CHECKS_PASSED
    assert audit.verify(str(audit_file)) is True
    md = report(records)
    assert "`CHECKS_PASSED`" in md


def test_pipeline_bounded_retry_stops_at_max_and_blocks_pr(tmp_path):
    _vulnerable_s3_repo(tmp_path)
    audit_file = tmp_path / "audit.jsonl"

    finding = Finding(
        finding_id="f-s3-del",
        tool="checkov",
        rule_id="CKV_AWS_54",
        severity="HIGH",
        file="main.tf",
        line_range=(1, 3),
        resource_address="aws_s3_bucket.demo_bucket",
        title="S3 public access",
        evidence="Missing block",
        scanner_version="3.4.11",
    )

    # Deliberately unsafe diff that deletes the resource.
    unsafe_diff = (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,3 +1,1 @@\n"
        '-resource "aws_s3_bucket" "demo_bucket" {\n'
        '-  bucket = "iacsentinel-demo-bucket"\n'
        '-}\n'
        "+# deleted\n"
    )
    analyst_out = {
        "finding_id": "f-s3-del",
        "applicability": "APPLICABLE",
        "evidence_refs": ["f-s3-del"],
        "impact": "Exposure",
        "assumptions": [],
        "required_constraints": [],
        "missing_information": [],
        "recommendation": "Remediate",
    }
    remediator_out = {
        "proposal_id": "p-bad",
        "finding_id": "f-s3-del",
        "target_path": "main.tf",
        "target_resource": "aws_s3_bucket.demo_bucket",
        "unified_diff": unsafe_diff,
        "rationale": "Delete bucket",
        "assumptions": [],
        "touched_resources": ["aws_s3_bucket.demo_bucket"],
    }

    cfg = PipelineConfig(model_id="qwen2.5-coder:7b", scanner_tools=["checkov"], max_revision_attempts=2)

    with (
        patch("iacsentinel.orchestration.pipeline.scan", return_value=[finding]),
        patch("iacsentinel.agents.analyst.agent.llm_call", return_value=analyst_out),
        patch("iacsentinel.agents.remediator.agent.llm_call", return_value=remediator_out),
    ):
        records = run_pipeline(
            path=str(tmp_path),
            config=cfg,
            contract_path="contracts/examples/example.intent.yaml",
            audit_log_path=str(audit_file),
        )

    assert len(records) == 1
    assert records[0].final_status == PipelineStatus.REJECTED
    assert audit.verify(str(audit_file)) is True

    pr_res = prepare_pull_request(
        repo="owner/repo",
        branch_name="fix/s3",
        base_branch="main",
        title="Fix",
        body="Body",
        evidence=records,
    )
    assert pr_res.created is False


def test_pipeline_scan_only_mode(tmp_path):
    _vulnerable_s3_repo(tmp_path)
    audit_file = tmp_path / "audit.jsonl"
    finding = Finding(
        finding_id="f-1",
        tool="trivy",
        rule_id="AVD-AWS-0086",
        severity="HIGH",
        file="main.tf",
        line_range=(1, 3),
        resource_address="aws_s3_bucket.demo_bucket",
        title="S3 public access",
        evidence="Missing block",
        scanner_version="0.76.2",
    )
    cfg = PipelineConfig(model_id="qwen2.5-coder:7b", scanner_tools=["trivy"])
    with patch("iacsentinel.orchestration.pipeline.scan", return_value=[finding]):
        records = run_pipeline(
            path=str(tmp_path),
            config=cfg,
            contract_path="contracts/examples/example.intent.yaml",
            audit_log_path=str(audit_file),
            scan_only=True,
        )
    assert len(records) == 1
    assert records[0].final_status == PipelineStatus.SCAN_ONLY
    assert audit.verify(str(audit_file)) is True
