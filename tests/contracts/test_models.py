from datetime import datetime, timezone

from src.iacsentinel.contracts import (
    Abstention,
    AuditEvent,
    AuditEventType,
    CheckResult,
    EvidenceRecord,
    Finding,
    GateResult,
    IntentContract,
    PatchProposal,
    PipelineConfig,
    PipelineStatus,
    ResourceContext,
    ReviewDecision,
    ReviewVerdict,
    RuleRecipe,
    SecurityAssessment,
    Applicability,
    VerificationReport,
)


def make_finding():
    return Finding(
        finding_id="F-001",
        tool="Checkov",
        rule_id="CKV_AWS_18",
        severity="HIGH",
        file="main.tf",
        line_range=(10, 15),
        resource_address="aws_s3_bucket.example",
        title="S3 bucket logging is disabled",
        evidence="Logging is not configured",
        scanner_version="3.2.0",
    )


def test_finding_creation():
    finding = make_finding()

    assert finding.finding_id == "F-001"
    assert finding.severity == "HIGH"
    assert finding.line_range == (10, 15)


def test_resource_context_creation():
    context = ResourceContext(
        resource_address="aws_s3_bucket.example",
        resource_type="aws_s3_bucket",
        file_path="main.tf",
        code_snippet='resource "aws_s3_bucket" "example" {}',
        attributes={},
    )

    assert context.resource_address == "aws_s3_bucket.example"
    assert context.related_resources == []


def test_pipeline_config_defaults():
    config = PipelineConfig(
        model_id="local-model",
        scanner_tools=["checkov"],
    )

    assert config.timeout_seconds == 120
    assert config.max_revision_attempts == 2
    assert config.verification_enabled is True
    assert config.report_format == "markdown"


def test_abstention_creation():
    abstention = Abstention(
        reason="Insufficient context",
        missing_information=["Bucket purpose"],
        evidence_refs=["main.tf:10"],
    )

    assert abstention.reason == "Insufficient context"


def test_evidence_record_supports_early_abstention():
    record = EvidenceRecord(
        execution_id="E-001",
        finding_id="F-001",
        contract_hash="abc123",
        model_id="local-model",
        prompt_template_ids=[],
        final_status=PipelineStatus.NEEDS_CONTEXT,
        abstentions=[
            Abstention(
                reason="Missing context",
                missing_information=["Bucket purpose"],
                evidence_refs=[],
            )
        ],
    )

    assert record.proposal_hash is None
    assert record.review is None
    assert record.verification is None
    assert len(record.abstentions) == 1


def test_gate_result_creation():
    result = GateResult(
        proposal_id="P-001",
        status=PipelineStatus.CHECKS_PASSED,
        checks={
            "policy": CheckResult.PASS,
            "resource_preservation": CheckResult.PASS,
        },
        reasons=[],
        missing_information=[],
    )

    assert result.status == PipelineStatus.CHECKS_PASSED
    assert result.checks["policy"] == CheckResult.PASS


def test_security_assessment_creation():
    assessment = SecurityAssessment(
        finding_id="F-001",
        applicability=Applicability.APPLICABLE,
        evidence_refs=["main.tf:10-15"],
        impact="Bucket access logging is disabled",
        assumptions=[],
        required_constraints=["Preserve existing bucket"],
        missing_information=[],
        recommendation="Configure access logging",
    )

    assert assessment.applicability == Applicability.APPLICABLE


def test_review_decision_creation():
    decision = ReviewDecision(
        proposal_id="P-001",
        verdict=ReviewVerdict.APPROVED,
        issues=[],
        evidence_refs=["main.tf:10"],
        required_revision=[],
        missing_information=[],
    )

    assert decision.verdict == ReviewVerdict.APPROVED


def test_verification_report_creation():
    report = VerificationReport(
        execution_id="E-001",
        checks=[CheckResult.PASS, CheckResult.PASS],
        before_findings=[make_finding()],
        after_findings=[],
        invariants=["Existing bucket preserved"],
        status=PipelineStatus.CHECKS_PASSED,
        limitations=[],
    )

    assert len(report.before_findings) == 1
    assert report.after_findings == []


def test_audit_event_creation():
    event = AuditEvent(
        event_id="A-001",
        timestamp=datetime.now(timezone.utc),
        actor="system",
        event_type=AuditEventType.PIPELINE_STARTED,
        execution_id="E-001",
        payload_hash="payload123",
        previous_hash="GENESIS",
        event_hash="event123",
    )

    assert event.event_type == AuditEventType.PIPELINE_STARTED
    assert event.timestamp.tzinfo is not None


def test_intent_contract_creation():
    contract = IntentContract(
        contract_version="1.0",
        project="demo-project",
        security_requirements={"aws_s3_bucket": {"encryption": True}},
        operational_constraints={},
        change_constraints={},
        automation={"enabled": False},
    )

    assert contract.contract_version == "1.0"


def test_patch_proposal_creation():
    proposal = PatchProposal(
        proposal_id="P-001",
        finding_id="F-001",
        target_path="main.tf",
        target_resource="aws_s3_bucket.example",
        unified_diff="--- a/main.tf\n+++ b/main.tf",
        rationale="Configure access logging",
        assumptions=[],
        touched_resources=["aws_s3_bucket.example"],
    )

    assert proposal.finding_id == "F-001"


def test_rule_recipe_creation():
    recipe = RuleRecipe(
        recipe_version="1.0",
        rule_key="CKV_AWS_18",
        scanner_ids=["Checkov"],
        tested_versions={"Checkov": "3.2.0"},
        resource_types=["aws_s3_bucket"],
        vulnerable_fixture="fixtures/vulnerable.tf",
        safe_fixture="fixtures/safe.tf",
        rationale="Access logging improves auditability",
        severity_source="Internal policy",
        applicability_conditions=["Production bucket"],
        known_false_positives=[],
        remediation_pattern="Configure logging",
        intent_constraints=["Preserve existing bucket"],
        resource_preservation_assertions=["Bucket identity unchanged"],
        regression_tests=["test_logging_enabled"],
        official_documentation_references=["https://docs.aws.amazon.com/"],
        known_limitations=[],
    )

    assert recipe.rule_key == "CKV_AWS_18"


def test_evidence_record_serialization():
    record = EvidenceRecord(
        execution_id="E-001",
        finding_id="F-001",
        contract_hash="abc123",
        model_id="local-model",
        prompt_template_ids=[],
        final_status=PipelineStatus.NEEDS_CONTEXT,
    )

    data = record.model_dump(mode="json")

    assert data["final_status"] == "NEEDS_CONTEXT"
    assert data["review"] is None
    assert data["verification"] is None
    assert data["abstentions"] == []