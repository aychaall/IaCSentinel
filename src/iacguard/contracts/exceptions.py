class IaCGuardError(Exception):
    pass


class ScannerError(IaCGuardError):
    pass


class ContractValidationError(IaCGuardError):
    pass


class UnsupportedRuleError(IaCGuardError):
    pass


class ModelCallError(IaCGuardError):
    pass


class PatchValidationError(IaCGuardError):
    pass


class VerificationError(IaCGuardError):
    pass


class AuditIntegrityError(IaCGuardError):
    pass
