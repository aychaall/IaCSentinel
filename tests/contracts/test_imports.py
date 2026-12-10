import importlib
import sys
import pytest

import src.iacguard.contracts as contracts


def test_public_all_exports_present():
    expected_exports = {
        "PipelineStatus",
        "CheckResult",
        "Applicability",
        "ReviewVerdict",
        "AuditEventType",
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
        "IaCGuardError",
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
    modules_to_test = [
        "src.iacguard.contracts.enums",
        "src.iacguard.contracts.exceptions",
        "src.iacguard.contracts.models",
        "src.iacguard.contracts",
    ]
    for mod_name in modules_to_test:
        if mod_name in sys.modules:
            del sys.modules[mod_name]

    mod = importlib.import_module("src.iacguard.contracts")
    assert hasattr(mod, "Finding")
    assert hasattr(mod, "PipelineStatus")
    assert hasattr(mod, "IaCGuardError")
