import importlib
import sys
import pytest

import src.iacsentinel.contracts as contracts


def test_public_all_exports_present():
    expected_exports = {
        # Enums
        "PipelineStatus",
        "CheckResult",
        "Applicability",
        "ReviewVerdict",
        "AuditEventType",
        # Models
        "Finding",
        "RuleRecipe",
        "IntentContract",
        "ResourceContext",
        "PipelineConfig",
        "SecurityAssessment",
        "PatchProposal",
        "ReviewDecision",
        "GateResult",
        "VerificationReport",
        "EvidenceRecord",
        "AuditEvent",
        "Abstention",
        # Exceptions
        "IaCSentinelError",
        "ScannerError",
        "ContractValidationError",
        "UnsupportedRuleError",
        "ModelCallError",
        "PatchValidationError",
        "VerificationError",
        "AuditIntegrityError",
    }

    assert set(contracts.__all__) == expected_exports
    for name in expected_exports:
        assert hasattr(contracts, name), f"Missing public export: {name}"


def test_no_circular_imports_in_contracts():
    # Remove and re-import contracts submodules to ensure clean import paths
    modules_to_test = [
        "src.iacsentinel.contracts.enums",
        "src.iacsentinel.contracts.exceptions",
        "src.iacsentinel.contracts.models",
        "src.iacsentinel.contracts",
    ]
    for mod_name in modules_to_test:
        if mod_name in sys.modules:
            del sys.modules[mod_name]

    mod = importlib.import_module("src.iacsentinel.contracts")
    assert hasattr(mod, "Finding")
    assert hasattr(mod, "PipelineStatus")
    assert hasattr(mod, "IaCSentinelError")
