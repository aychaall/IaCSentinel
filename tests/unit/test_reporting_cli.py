"""Unit tests for Markdown reporting and Typer CLI."""

from unittest.mock import patch

from typer.testing import CliRunner

from iacsentinel import audit
from iacsentinel.cli import app
from iacsentinel.contracts import (
    Abstention,
    AuditEventType,
    CheckResult,
    EvidenceRecord,
    PipelineStatus,
    ReviewDecision,
    ReviewVerdict,
    VerificationReport,
)
from iacsentinel.github import PRDeliveryResult
from iacsentinel.reporting import report

runner = CliRunner()


def test_markdown_report_renders_all_sections_and_redacts():
    records = [
        EvidenceRecord(
            execution_id="exec-123",
            finding_id="f-1",
            contract_hash="abc",
            model_id="qwen2.5-coder:7b",
            prompt_template_ids=["analyst_v1", "remediator_v1", "reviewer_v1"],
            proposal_hash="def",
            review=ReviewDecision(
                proposal_id="p-1",
                verdict=ReviewVerdict.APPROVED,
                issues=[],
                evidence_refs=["f-1"],
                required_revision=[],
                missing_information=[],
            ),
            verification=VerificationReport(
                execution_id="exec-123",
                checks=[CheckResult.PASS, CheckResult.NOT_RUN],
                before_findings=[],
                after_findings=[],
                invariants=["hcl_parse=PASS"],
                status=PipelineStatus.CHECKS_PASSED,
                limitations=["terraform validate NOT_RUN"],
            ),
            final_status=PipelineStatus.CHECKS_PASSED,
        ),
        EvidenceRecord(
            execution_id="exec-123",
            finding_id="f-2",
            contract_hash="abc",
            model_id="qwen2.5-coder:7b",
            prompt_template_ids=["analyst_v1"],
            final_status=PipelineStatus.NEEDS_CONTEXT,
            abstentions=[
                Abstention(
                    reason="Missing CIDR IAC_SENTINEL_CANARY_999",
                    missing_information=["approved_cidr_ranges"],
                    evidence_refs=["f-2"],
                )
            ],
        ),
    ]
    md = report(records)
    assert "# IaCSentinel Remediation Evidence Report" in md
    assert "`CHECKS_PASSED`" in md
    assert "`NEEDS_CONTEXT`" in md
    assert "IAC_SENTINEL_CANARY_999" not in md
    assert "[REDACTED:CANARY]" in md


def test_cli_verify_audit_command(tmp_path):
    log_file = tmp_path / "audit.jsonl"
    ev = audit.build_event("cli", AuditEventType.PIPELINE_STARTED, "e-1", {"ok": True}, file=log_file)
    audit.log(ev, file=str(log_file))

    res = runner.invoke(app, ["verify-audit", str(log_file)])
    assert res.exit_code == 0
    assert "verified OK" in res.stdout


def test_cli_human_in_the_loop_approve_and_create_pr(tmp_path):
    passed_record = EvidenceRecord(
        execution_id="exec-hitl",
        finding_id="f-1",
        contract_hash="abc",
        model_id="qwen2.5-coder:7b",
        prompt_template_ids=["analyst_v1", "remediator_v1", "reviewer_v1"],
        proposal_hash="p-hash",
        final_status=PipelineStatus.CHECKS_PASSED,
    )
    pr_result = PRDeliveryResult(
        created=True,
        branch_name="iacsentinel/remediation",
        pr_url="https://github.com/owner/repo/pull/42",
        reason="Created",
    )

    with (
        patch("iacsentinel.cli.main.run_pipeline", return_value=[passed_record]),
        patch("iacsentinel.cli.main.prepare_pull_request", return_value=pr_result) as mock_pr,
    ):
        # Decline human approval -> PR must NOT be created
        declined = runner.invoke(
            app,
            ["run", str(tmp_path), "--interactive", "--create-pr", "--repo", "owner/repo"],
            input="n\n",
        )
        assert declined.exit_code == 0
        assert "Human reviewer declined delivery" in declined.stdout
        mock_pr.assert_not_called()

        # Approve human review -> PR IS created
        approved = runner.invoke(
            app,
            ["run", str(tmp_path), "--interactive", "--create-pr", "--repo", "owner/repo"],
            input="y\n",
        )
        assert approved.exit_code == 0
        assert "Pull request created for human merge: https://github.com/owner/repo/pull/42" in approved.stdout
        mock_pr.assert_called_once()
