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