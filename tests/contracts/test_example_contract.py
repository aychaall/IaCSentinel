from pathlib import Path
import pytest
import yaml
from pydantic import ValidationError

from src.iacsentinel.contracts import IntentContract


def test_example_intent_contract_loads_and_validates():
    project_root = Path(__file__).resolve().parents[2]
    contract_path = (
        project_root / "contracts" / "examples" / "example.intent.yaml"
    )

    data = yaml.safe_load(contract_path.read_text(encoding="utf-8"))

    contract = IntentContract.model_validate(data)

    assert contract.contract_version == "1.0"
    assert contract.project == "iacsentinel-demo"
    assert "aws_s3_bucket" in contract.security_requirements
    assert contract.operational_constraints["preserve_resource_identity"] is True
    assert contract.change_constraints["require_minimal_patch"] is True
    assert contract.automation["mode"] == "propose_only"


def test_example_intent_contract_fixture(example_intent_contract):
    assert example_intent_contract.contract_version == "1.0"
    assert example_intent_contract.project == "iacsentinel-demo"


def test_example_intent_contract_safety_constraints_preserved(example_intent_contract):
    auto = example_intent_contract.automation
    assert auto["allow_terraform_apply"] is False
    assert auto["allow_terraform_destroy"] is False
    assert auto["require_human_approval"] is True

    ops = example_intent_contract.operational_constraints
    assert ops["preserve_resource_identity"] is True

    changes = example_intent_contract.change_constraints
    assert "delete_resource" in changes["forbidden_operations"]
    assert "modify_unrelated_resources" in changes["forbidden_operations"]
    assert changes["require_minimal_patch"] is True


def test_intent_contract_rejects_missing_required_section():
    with pytest.raises(ValidationError):
        IntentContract.model_validate({
            "contract_version": "1.0",
            "project": "demo",
            # security_requirements missing
            "operational_constraints": {},
            "change_constraints": {},
            "automation": {},
        })


def test_intent_contract_rejects_non_dict_section():
    with pytest.raises(ValidationError):
        IntentContract.model_validate({
            "contract_version": "1.0",
            "project": "demo",
            "security_requirements": "invalid-string",
            "operational_constraints": {},
            "change_constraints": {},
            "automation": {},
        })


def test_intent_contract_rejects_invalid_yaml():
    invalid_yaml = "contract_version: [unclosed list"
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load(invalid_yaml)
