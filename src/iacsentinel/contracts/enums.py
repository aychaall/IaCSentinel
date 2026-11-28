
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"


class Applicability(str, Enum):
    APPLICABLE = "APPLICABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NEEDS_CONTEXT = "NEEDS_CONTEXT"


class Recommendation(str, Enum):
    REMEDIATE = "REMEDIATE"
    REPORT_ONLY = "REPORT_ONLY"
    NO_ACTION = "NO_ACTION"


class ReviewVerdict(str, Enum):
    APPROVED = "APPROVED"
    REVISION_REQUIRED = "REVISION_REQUIRED"
    REJECTED = "REJECTED"
    NEEDS_CONTEXT = "NEEDS_CONTEXT"


class CheckStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_RUN = "NOT_RUN"


class GateStatus(str, Enum):
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    NEEDS_CONTEXT = "NEEDS_CONTEXT"


class VerificationStatus(str, Enum):
    CHECKS_PASSED = "CHECKS_PASSED"
    FAILED = "FAILED"
    NOT_RUN = "NOT_RUN"
    NEEDS_CONTEXT = "NEEDS_CONTEXT"


class AbstentionReason(str, Enum):
    NEEDS_CONTEXT = "NEEDS_CONTEXT"
    UNSAFE_TO_AUTOMATE = "UNSAFE_TO_AUTOMATE"
    UNSUPPORTED_RULE = "UNSUPPORTED_RULE"
    MISSING_INFORMATION = "MISSING_INFORMATION"
    TOOL_FAILURE = "TOOL_FAILURE"
