import pytest

from src.iacguard.contracts import (
    IaCGuardError,
    ScannerError,
    ContractValidationError,
    UnsupportedRuleError,
    ModelCallError,
    PatchValidationError,
    VerificationError,
    AuditIntegrityError,
)


def test_all_custom_exceptions_inherit_from_base():
    exception_classes = [
        ScannerError,
        ContractValidationError,
        UnsupportedRuleError,
        ModelCallError,
        PatchValidationError,
        VerificationError,
        AuditIntegrityError,
    ]

    for exception_class in exception_classes:
        assert issubclass(exception_class, IaCGuardError)


@pytest.mark.parametrize(
    "exception_class",
    [
        ScannerError,
        ContractValidationError,
        UnsupportedRuleError,
        ModelCallError,
        PatchValidationError,
        VerificationError,
        AuditIntegrityError,
    ],
)
def test_custom_exceptions_can_be_raised(exception_class):
    with pytest.raises(IaCGuardError):
        raise exception_class("Test error")