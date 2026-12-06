"""Unit tests for IntentContract loading, HCL context extraction, and policy checks."""

import pytest

from iacsentinel.contracts import ContractValidationError, Finding, IntentContract, ResourceContext
from iacsentinel.ingestion import discover_tf_files, extract_resource_context, get_recipe, load_contract
from iacsentinel.policy import evaluate_policy


def test_load_example_intent_contract():
    contract = load_contract("contracts/examples/example.intent.yaml")
    assert isinstance(contract, IntentContract)
    assert contract.contract_version == "1.0"
    assert contract.project == "iacsentinel-demo"


def test_load_contract_missing_file():
    with pytest.raises(ContractValidationError):
        load_contract("contracts/does_not_exist.yaml")


def test_load_contract_invalid_yaml(tmp_path):
    bad = tmp_path / "bad.intent.yaml"
    bad.write_text(":::invalid_yaml:::\n  - [", encoding="utf-8")
    with pytest.raises(ContractValidationError):
        load_contract(str(bad))


def test_load_contract_missing_required_fields(tmp_path):
    incomplete = tmp_path / "incomplete.intent.yaml"
    incomplete.write_text("contract_version: '1.0'\n", encoding="utf-8")
    with pytest.raises(ContractValidationError):
        load_contract(str(incomplete))


def test_discover_tf_files_excludes_state_and_terraform_dir(tmp_path):
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n', encoding="utf-8")
    (tmp_path / "terraform.tfstate").write_text("{}", encoding="utf-8")
    tf_dir = tmp_path / ".terraform"
    tf_dir.mkdir()
    (tf_dir / "cached.tf").write_text("# ignored", encoding="utf-8")

    files = discover_tf_files(str(tmp_path))
    assert [f.name for f in files] == ["main.tf"]


def test_extract_resource_context_from_fixture():
    ctx = extract_resource_context(
        "fixtures/terraform/vulnerable",
        "R-01.tf",
        "aws_s3_bucket.demo_bucket",
    )
    assert ctx.resource_type == "aws_s3_bucket"
    assert "aws_s3_bucket" in ctx.code_snippet


def test_policy_r04_missing_cidr_triggers_missing_info():
    contract = load_contract("contracts/examples/example.intent.yaml")
    recipe = get_recipe("R-04")
    finding = Finding(
        finding_id="f-1",
        tool="checkov",
        rule_id="CKV_AWS_24",
        severity="HIGH",
        file="R-04.tf",
        line_range=(1, 10),
        resource_address="aws_security_group.demo_sg",
        title="SSH open",
        evidence="0.0.0.0/0",
        scanner_version="3.4.11",
    )
    ctx = ResourceContext(
        resource_address="aws_security_group.demo_sg",
        resource_type="aws_security_group",
        file_path="R-04.tf",
        code_snippet='resource "aws_security_group" "demo_sg" {}',
        attributes={},
    )
    res = evaluate_policy(finding, ctx, recipe, contract)
    assert any("approved_cidr_ranges" in m for m in res.missing_information)


def test_policy_r10_asymmetric_kms_not_applicable():
    contract = load_contract("contracts/examples/example.intent.yaml")
    recipe = get_recipe("R-10")
    finding = Finding(
        finding_id="f-10",
        tool="checkov",
        rule_id="CKV_AWS_7",
        severity="MEDIUM",
        file="R-10.tf",
        line_range=(1, 5),
        resource_address="aws_kms_key.asym",
        title="KMS rotation",
        evidence="missing rotation",
        scanner_version="3.4.11",
    )
    ctx = ResourceContext(
        resource_address="aws_kms_key.asym",
        resource_type="aws_kms_key",
        file_path="R-10.tf",
        code_snippet='resource "aws_kms_key" "asym" { customer_master_key_spec = "RSA_2048" }',
        attributes={"customer_master_key_spec": "RSA_2048"},
    )
    res = evaluate_policy(finding, ctx, recipe, contract)
    assert res.not_applicable_reason is not None
