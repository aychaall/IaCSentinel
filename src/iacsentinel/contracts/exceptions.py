class IaCSentinelError(Exception):
    """Base exception for IaCSentinel."""


class ScannerError(IaCSentinelError):
    """Raised when a scanner fails."""


class ContractValidationError(IaCSentinelError):
    """Raised when an intent contract is invalid."""


class UnsupportedRuleError(IaCSentinelError):
    """Raised when a security rule is not supported."""


class ModelCallError(IaCSentinelError):
    """Raised when an LLM call fails or returns invalid output."""


class PatchValidationError(IaCSentinelError):
    """Raised when a proposed patch is invalid."""


class VerificationError(IaCSentinelError):
    """Raised when verification cannot be completed correctly."""


class AuditIntegrityError(IaCSentinelError):
    """Raised when audit-log integrity cannot be established."""