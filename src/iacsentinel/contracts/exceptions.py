class IaCSentinelError(Exception):
    pass


class ScannerError(IaCSentinelError):
    pass


class ContractValidationError(IaCSentinelError):
    pass


class UnsupportedRuleError(IaCSentinelError):
    pass


class ModelCallError(IaCSentinelError):
    pass


class PatchValidationError(IaCSentinelError):
    pass


class VerificationError(IaCSentinelError):
    pass


class AuditIntegrityError(IaCSentinelError):
    pass
