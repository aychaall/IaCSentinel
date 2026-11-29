import pytest
from pydantic import ValidationError

from src.iacsentinel.contracts import (
    Finding,
    PipelineConfig,
    ResourceContext,
    SecurityAssessment,
)


def test_finding_rejects_missing_required_field():
    with pytest.raises(ValidationError):
        Finding(
            finding_id="F-001",
            tool="Checkov",
            rule_id="CKV_AWS_18",
            severity="HIGH",
            file="main.tf",
            line_range=(10, 15),
            resource_address="aws_s3_bucket.example",
            title="Logging disabled",
            evidence="Missing logging configuration",
            # scanner_version intentionally omitted
        )


def test_finding_rejects_invalid_line_range():
    with pytest.raises(ValidationError):
        Finding(
            finding_id="F-001",
            tool="Checkov",
            rule_id="CKV_AWS_18",
            severity="HIGH",
            file="main.tf",
            line_range=(10,),
            resource_address="aws_s3_bucket.example",
            title="Logging disabled",
            evidence="Missing logging configuration",
            scanner_version="3.2.0",
        )


def test_pipeline_config_rejects_zero_timeout():
    with pytest.raises(ValidationError):
        PipelineConfig(
            model_id="local-model",
            scanner_tools=["checkov"],
            timeout_seconds=0,
        )


def test_pipeline_config_rejects_negative_timeout():
    with pytest.raises(ValidationError):
        PipelineConfig(
            model_id="local-model",
            scanner_tools=["checkov"],
            timeout_seconds=-10,
        )


def test_pipeline_config_rejects_negative_revision_attempts():
    with pytest.raises(ValidationError):
        PipelineConfig(
            model_id="local-model",
            scanner_tools=["checkov"],
            max_revision_attempts=-1,
        )


def test_resource_context_rejects_missing_resource_type():
    with pytest.raises(ValidationError):
        ResourceContext(
            resource_address="aws_s3_bucket.example",
            file_path="main.tf",
            code_snippet="resource example {}",
            attributes={},
        )


def test_security_assessment_rejects_invalid_applicability():
    with pytest.raises(ValidationError):
        SecurityAssessment(
            finding_id="F-001",
            applicability="UNKNOWN",
            evidence_refs=[],
            impact="Unknown",
            assumptions=[],
            required_constraints=[],
            missing_information=[],
            recommendation="Investigate",
        )


def test_patch_proposal_rejects_missing_unified_diff():
    from src.iacsentinel.contracts import PatchProposal

    with pytest.raises(ValidationError):
        PatchProposal(
            proposal_id="P-001",
            finding_id="F-001",
            target_path="main.tf",
            target_resource="aws_s3_bucket.example",
            # unified_diff missing
            rationale="Fix issue",
            assumptions=[],
            touched_resources=[],
        )


def test_verification_report_rejects_invalid_check_result(sample_finding):
    from src.iacsentinel.contracts import VerificationReport, PipelineStatus

    with pytest.raises(ValidationError):
        VerificationReport(
            execution_id="E-001",
            checks=["INVALID_CHECK"],
            before_findings=[sample_finding],
            after_findings=[],
            invariants=[],
            status=PipelineStatus.CHECKS_PASSED,
            limitations=[],
        )


def test_audit_event_rejects_missing_event_hash():
    from datetime import datetime, timezone
    from src.iacsentinel.contracts import AuditEvent, AuditEventType

    with pytest.raises(ValidationError):
        AuditEvent(
            event_id="EVT-001",
            timestamp=datetime.now(timezone.utc),
            actor="orchestrator",
            event_type=AuditEventType.PIPELINE_STARTED,
            execution_id="E-001",
            payload_hash="hash123",
            previous_hash="GENESIS",
            # event_hash missing
        )


def test_rule_recipe_rejects_missing_scanner_ids():
    from src.iacsentinel.contracts import RuleRecipe

    with pytest.raises(ValidationError):
        RuleRecipe(
            recipe_version="1.0",
            rule_key="R-01",
            # scanner_ids missing
            tested_versions={"Checkov": "3.4.11"},
            resource_types=["aws_s3_bucket"],
            vulnerable_fixture="vulnerable.tf",
            safe_fixture="safe.tf",
            rationale="rationale",
            severity_source="source",
            applicability_conditions=[],
            known_false_positives=[],
            remediation_pattern="pattern",
            intent_constraints=[],
            resource_preservation_assertions=[],
            regression_tests=[],
            official_documentation_references=[],
            known_limitations=[],
        )
