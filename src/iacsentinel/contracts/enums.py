
from enum import Enum


class PipelineStatus(str, Enum):
    """Overall status of an IaCSentinel execution."""

    CHECKS_PASSED = "CHECKS_PASSED"
    NEEDS_CONTEXT = "NEEDS_CONTEXT"
    UNSAFE_TO_AUTOMATE = "UNSAFE_TO_AUTOMATE"
    REVISION_REQUIRED = "REVISION_REQUIRED"
    REJECTED = "REJECTED"
    NOT_RUN = "NOT_RUN"
    SCAN_ONLY = "SCAN_ONLY"


class CheckResult(str, Enum):
    """Result of an individual verification check."""

    PASS = "PASS"
    FAIL = "FAIL"
    NOT_RUN = "NOT_RUN"


class Applicability(str, Enum):
    """Whether a security finding applies to a resource."""

    APPLICABLE = "APPLICABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NEEDS_CONTEXT = "NEEDS_CONTEXT"
    UNSUPPORTED = "UNSUPPORTED"


class ReviewVerdict(str, Enum):
    """Reviewer's decision on a remediation proposal."""

    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    REVISION_REQUIRED = "REVISION_REQUIRED"
    NEEDS_CONTEXT = "NEEDS_CONTEXT"


class AuditEventType(str, Enum):
    """Types of events recorded in the audit log."""

    PIPELINE_STARTED = "PIPELINE_STARTED"
    SCAN_COMPLETED = "SCAN_COMPLETED"
    CONTRACT_LOADED = "CONTRACT_LOADED"
    ANALYSIS_COMPLETED = "ANALYSIS_COMPLETED"
    REMEDIATION_PROPOSED = "REMEDIATION_PROPOSED"
    GATE_COMPLETED = "GATE_COMPLETED"
    REVIEW_COMPLETED = "REVIEW_COMPLETED"
    VERIFICATION_COMPLETED = "VERIFICATION_COMPLETED"
    ABSTENTION_RECORDED = "ABSTENTION_RECORDED"
    PIPELINE_COMPLETED = "PIPELINE_COMPLETED"
    PIPELINE_FAILED = "PIPELINE_FAILED"
