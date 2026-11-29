from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from .enums import (
    Applicability,
    AuditEventType,
    CheckResult,
    PipelineStatus,
    ReviewVerdict,
)


class Finding(BaseModel):
    """Normalized security finding from a scanner."""

    finding_id: str
    tool: str
    rule_id: str
    severity: str
    file: str
    line_range: tuple[int, int]
    resource_address: str
    title: str
    evidence: str
    scanner_version: str


class RuleRecipe(BaseModel):
    """Versioned remediation guidance for a security rule."""

    recipe_version: str
    rule_key: str
    scanner_ids: list[str]
    tested_versions: dict[str, str]
    resource_types: list[str]
    vulnerable_fixture: str
    safe_fixture: str
    rationale: str
    severity_source: str
    applicability_conditions: list[str]
    known_false_positives: list[str]
    remediation_pattern: str
    intent_constraints: list[str]
    resource_preservation_assertions: list[str]
    regression_tests: list[str]
    official_documentation_references: list[str]
    known_limitations: list[str]


class IntentContract(BaseModel):
    """Developer-defined security and operational requirements."""

    contract_version: str
    project: str
    security_requirements: dict[str, Any]
    operational_constraints: dict[str, Any]
    change_constraints: dict[str, Any]
    automation: dict[str, Any]


class SecurityAssessment(BaseModel):
    """Security analysis of a finding."""

    finding_id: str
    applicability: Applicability
    evidence_refs: list[str]
    impact: str
    assumptions: list[str]
    required_constraints: list[str]
    missing_information: list[str]
    recommendation: str


class PatchProposal(BaseModel):
    """Proposed infrastructure remediation patch."""

    proposal_id: str
    finding_id: str
    target_path: str
    target_resource: str
    unified_diff: str
    rationale: str
    assumptions: list[str]
    touched_resources: list[str]


class ReviewDecision(BaseModel):
    """Reviewer decision on a proposed patch."""

    proposal_id: str
    verdict: ReviewVerdict
    issues: list[str]
    evidence_refs: list[str]
    required_revision: list[str]
    missing_information: list[str]


class GateResult(BaseModel):
    """Result of the safety gate."""

    proposal_id: str
    status: PipelineStatus
    checks: dict[str, CheckResult]
    reasons: list[str]
    missing_information: list[str]


class VerificationReport(BaseModel):
    """Results of patch verification."""

    execution_id: str
    checks: list[CheckResult]
    before_findings: list[Finding]
    after_findings: list[Finding]
    invariants: list[str]
    status: PipelineStatus
    limitations: list[str]

class Abstention(BaseModel):
    """Structured explanation of an agent abstaining."""

    reason: str
    missing_information: list[str]
    evidence_refs: list[str]

class EvidenceRecord(BaseModel):
    """Traceable evidence from a pipeline execution."""

    execution_id: str
    finding_id: str
    contract_hash: str
    model_id: str
    prompt_template_ids: list[str]
    proposal_hash: str | None = None
    review: ReviewDecision | None = None
    verification: VerificationReport | None = None
    final_status: PipelineStatus
    abstentions: list[Abstention] = Field(default_factory=list)


class AuditEvent(BaseModel):
    """One event in the audit hash chain."""

    event_id: str
    timestamp: datetime
    actor: str
    event_type: AuditEventType
    execution_id: str
    payload_hash: str
    previous_hash: str
    event_hash: str

class ResourceContext(BaseModel):
    """Context extracted for one infrastructure resource."""

    resource_address: str
    resource_type: str
    file_path: str
    code_snippet: str
    attributes: dict[str, Any]
    related_resources: list[str] = Field(default_factory=list)

class PipelineConfig(BaseModel):
    """Configuration for a pipeline execution."""

    model_id: str
    scanner_tools: list[str]
    timeout_seconds: int = Field(default=120, gt=0)
    max_revision_attempts: int = Field(default=2, ge=0)
    verification_enabled: bool = True
    report_format: str = "markdown"
