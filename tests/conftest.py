
from pathlib import Path
import pytest
import yaml

from src.iacsentinel.contracts import (
    Applicability,
    Finding,
    IntentContract,
    PipelineConfig,
    ResourceContext,
    RuleRecipe,
)


@pytest.fixture
def example_intent_contract() -> IntentContract:
    project_root = Path(__file__).resolve().parent.parent
    contract_path = (
        project_root / "contracts" / "examples" / "example.intent.yaml"
    )
    data = yaml.safe_load(contract_path.read_text(encoding="utf-8"))
    return IntentContract.model_validate(data)


@pytest.fixture
def sample_finding():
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


@pytest.fixture
def sample_intent_contract():
    return IntentContract(
        contract_version="1.0",
        project="iacsentinel-test",
        security_requirements={
            "aws_s3_bucket": {
                "encryption": {
                    "required": True,
                    "allowed_algorithms": ["AES256", "aws:kms"],
                },
                "public_access": {"allowed": False},
            }
        },
        operational_constraints={
            "preserve_resource_identity": True,
            "downtime_allowed": False,
        },
        change_constraints={
            "forbidden_operations": [
                "delete_resource",
                "modify_unrelated_resources",
            ],
            "require_minimal_patch": True,
        },
        automation={
            "mode": "propose_only",
            "allow_terraform_apply": False,
            "allow_terraform_destroy": False,
            "require_human_approval": True,
        },
    )


@pytest.fixture
def sample_resource_context():
    return ResourceContext(
        resource_address="aws_s3_bucket.example",
        resource_type="aws_s3_bucket",
        file_path="main.tf",
        code_snippet='resource "aws_s3_bucket" "example" {}',
        attributes={},
        related_resources=[],
    )


@pytest.fixture
def sample_pipeline_config():
    return PipelineConfig(
        model_id="local-model",
        scanner_tools=["checkov"],
    )


@pytest.fixture
def sample_rule_recipe():
    return RuleRecipe(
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
        remediation_pattern="Configure access logging",
        intent_constraints=["Preserve existing bucket"],
        resource_preservation_assertions=[
            "Bucket identity unchanged"
        ],
        regression_tests=["test_logging_enabled"],
        official_documentation_references=[
            "https://docs.aws.amazon.com/"
        ],
        known_limitations=[],
    )
