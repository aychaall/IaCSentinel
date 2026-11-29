import pytest
from pydantic import ValidationError

from src.iacsentinel.contracts import (
    Applicability,
    AuditEventType,
    CheckResult,
    PipelineStatus,
    ReviewVerdict,
    ReviewDecision,
)


def test_pipeline_status_values():
    assert {item.value for item in PipelineStatus} == {
        "CHECKS_PASSED",
        "NEEDS_CONTEXT",
        "UNSAFE_TO_AUTOMATE",
        "REVISION_REQUIRED",
        "REJECTED",
        "NOT_RUN",
        "SCAN_ONLY",
    }


def test_check_result_values():
    assert {item.value for item in CheckResult} == {
        "PASS",
        "FAIL",
        "NOT_RUN",
    }


def test_applicability_values():
    assert {item.value for item in Applicability} == {
        "APPLICABLE",
        "NOT_APPLICABLE",
        "NEEDS_CONTEXT",
        "UNSUPPORTED",
    }


def test_review_verdict_values():
    assert {item.value for item in ReviewVerdict} == {
        "APPROVED",
        "REJECTED",
        "REVISION_REQUIRED",
        "NEEDS_CONTEXT",
    }


def test_audit_event_type_values():
    assert {item.value for item in AuditEventType} == {
        "PIPELINE_STARTED",
        "SCAN_COMPLETED",
        "CONTRACT_LOADED",
        "ANALYSIS_COMPLETED",
        "REMEDIATION_PROPOSED",
        "GATE_COMPLETED",
        "REVIEW_COMPLETED",
        "VERIFICATION_COMPLETED",
        "ABSTENTION_RECORDED",
        "PIPELINE_COMPLETED",
        "PIPELINE_FAILED",
    }


def test_review_decision_accepts_valid_verdict():
    decision = ReviewDecision(
        proposal_id="P-001",
        verdict="APPROVED",
        issues=[],
        evidence_refs=["main.tf:10"],
        required_revision=[],
        missing_information=[],
    )

    assert decision.verdict == ReviewVerdict.APPROVED


def test_review_decision_rejects_invalid_verdict():
    with pytest.raises(ValidationError):
        ReviewDecision(
            proposal_id="P-001",
            verdict="MAYBE",
            issues=[],
            evidence_refs=[],
            required_revision=[],
            missing_information=[],
        )


def test_enums_json_serialization():
    import json
    from src.iacsentinel.contracts import GateResult, SecurityAssessment

    # Test individual enum serialization
    assert json.dumps(PipelineStatus.CHECKS_PASSED) == '"CHECKS_PASSED"'
    assert json.dumps(CheckResult.PASS) == '"PASS"'
    assert json.dumps(Applicability.APPLICABLE) == '"APPLICABLE"'
    assert json.dumps(ReviewVerdict.APPROVED) == '"APPROVED"'
    assert json.dumps(AuditEventType.PIPELINE_STARTED) == '"PIPELINE_STARTED"'

    # Test nested enum serialization in models
    gate = GateResult(
        proposal_id="P-001",
        status=PipelineStatus.CHECKS_PASSED,
        checks={"policy": CheckResult.PASS},
        reasons=[],
        missing_information=[],
    )
    dumped = gate.model_dump(mode="json")
    assert dumped["status"] == "CHECKS_PASSED"
    assert dumped["checks"]["policy"] == "PASS"

    assessment = SecurityAssessment(
        finding_id="F-001",
        applicability=Applicability.APPLICABLE,
        evidence_refs=["main.tf:1"],
        impact="Low",
        assumptions=[],
        required_constraints=[],
        missing_information=[],
        recommendation="Fix",
    )
    dumped_sa = assessment.model_dump(mode="json")
    assert dumped_sa["applicability"] == "APPLICABLE"
