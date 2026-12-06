"""Security Analyst agent implementation."""

from __future__ import annotations

from iacsentinel.contracts import (
    Abstention,
    Applicability,
    Finding,
    IntentContract,
    ResourceContext,
    RuleRecipe,
    SecurityAssessment,
)
from iacsentinel.llm import llm_call, load_prompt
from iacsentinel.policy import evaluate_policy
from iacsentinel.redaction import redact


def run_analyst(
    finding: Finding,
    resource_ctx: ResourceContext,
    recipe: RuleRecipe,
    contract: IntentContract,
) -> SecurityAssessment | Abstention:
    """Analyze finding applicability and required constraints. Returns Abstention if context is missing."""
    policy_eval = evaluate_policy(finding, resource_ctx, recipe, contract)

    if policy_eval.not_applicable_reason:
        return SecurityAssessment(
            finding_id=finding.finding_id,
            applicability=Applicability.NOT_APPLICABLE,
            evidence_refs=[finding.finding_id, f"recipe:{recipe.rule_key}"],
            impact="Not applicable under declared IntentContract or resource attributes.",
            assumptions=[],
            required_constraints=policy_eval.required_constraints,
            missing_information=[],
            recommendation=policy_eval.not_applicable_reason,
        )

    if policy_eval.missing_information:
        return Abstention(
            reason="Missing required operational or intent context to safely remediate.",
            missing_information=policy_eval.missing_information,
            evidence_refs=[finding.finding_id, f"recipe:{recipe.rule_key}"],
        )

    payload = {
        "finding": {
            "finding_id": finding.finding_id,
            "tool": finding.tool,
            "rule_id": finding.rule_id,
            "severity": finding.severity,
            "file": finding.file,
            "line_range": list(finding.line_range),
            "resource_address": finding.resource_address,
            "title": finding.title,
            "evidence": redact(finding.evidence),
        },
        "resource_context": {
            "resource_address": resource_ctx.resource_address,
            "resource_type": resource_ctx.resource_type,
            "file_path": resource_ctx.file_path,
            "code_snippet": redact(resource_ctx.code_snippet),
            "attributes": resource_ctx.attributes,
            "related_resources": resource_ctx.related_resources,
        },
        "recipe": {
            "rule_key": recipe.rule_key,
            "rationale": recipe.rationale,
            "applicability_conditions": recipe.applicability_conditions,
            "known_false_positives": recipe.known_false_positives,
            "intent_constraints": policy_eval.required_constraints,
        },
        "intent_contract": contract.model_dump(),
    }

    system_prompt = load_prompt("analyst_v1")
    raw_result = llm_call("analyst", system_prompt, payload, SecurityAssessment)
    assessment = SecurityAssessment.model_validate(raw_result)

    if assessment.applicability == Applicability.NEEDS_CONTEXT or assessment.missing_information:
        return Abstention(
            reason="Security Analyst abstained due to insufficient context.",
            missing_information=assessment.missing_information or ["Unspecified operational context"],
            evidence_refs=assessment.evidence_refs or [finding.finding_id],
        )

    return assessment
