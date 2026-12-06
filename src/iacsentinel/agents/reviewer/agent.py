"""Security Reviewer agent implementation."""

from __future__ import annotations

from iacsentinel.contracts import (
    Finding,
    IntentContract,
    PatchProposal,
    ReviewDecision,
    RuleRecipe,
    SecurityAssessment,
)
from iacsentinel.llm import llm_call, load_prompt
from iacsentinel.redaction import redact


def run_reviewer(
    original_code: str,
    finding: Finding,
    assessment: SecurityAssessment,
    contract: IntentContract,
    proposal: PatchProposal,
    recipe: RuleRecipe,
) -> ReviewDecision:
    """Independently critique proposed patch against original code, finding, and intent."""
    payload = {
        "original_code": redact(original_code),
        "finding": {
            "finding_id": finding.finding_id,
            "tool": finding.tool,
            "rule_id": finding.rule_id,
            "severity": finding.severity,
            "file": finding.file,
            "resource_address": finding.resource_address,
            "title": finding.title,
            "evidence": redact(finding.evidence),
        },
        "security_assessment": assessment.model_dump(),
        "intent_contract": contract.model_dump(),
        "patch_proposal": {
            "proposal_id": proposal.proposal_id,
            "finding_id": proposal.finding_id,
            "target_path": proposal.target_path,
            "target_resource": proposal.target_resource,
            "unified_diff": redact(proposal.unified_diff),
            "rationale": redact(proposal.rationale),
            "assumptions": proposal.assumptions,
            "touched_resources": proposal.touched_resources,
        },
        "recipe": {
            "rule_key": recipe.rule_key,
            "intent_constraints": recipe.intent_constraints,
            "resource_preservation_assertions": recipe.resource_preservation_assertions,
        },
    }

    system_prompt = load_prompt("reviewer_v1")
    raw_result = llm_call("reviewer", system_prompt, payload, ReviewDecision)
    return ReviewDecision.model_validate(raw_result)
