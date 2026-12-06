"""Remediation Engineer agent implementation."""

from __future__ import annotations

from iacsentinel.contracts import (
    Abstention,
    Applicability,
    IntentContract,
    PatchProposal,
    RuleRecipe,
    SecurityAssessment,
)
from iacsentinel.llm import llm_call, load_prompt
from iacsentinel.redaction import redact


def run_remediator(
    assessment: SecurityAssessment,
    snippet: str,
    recipe: RuleRecipe,
    contract: IntentContract,
    feedback: str | None = None,
) -> PatchProposal | Abstention:
    """Generate a minimal unified-diff patch proposal. Returns Abstention if no safe patch is possible."""
    if assessment.applicability in (Applicability.NEEDS_CONTEXT, Applicability.UNSUPPORTED):
        return Abstention(
            reason=f"Cannot propose patch when assessment applicability is {assessment.applicability.value}.",
            missing_information=assessment.missing_information or ["Valid applicable assessment"],
            evidence_refs=assessment.evidence_refs,
        )

    if assessment.applicability == Applicability.NOT_APPLICABLE:
        return Abstention(
            reason="Finding is not applicable under declared IntentContract.",
            missing_information=[],
            evidence_refs=assessment.evidence_refs,
        )

    redacted_snippet = redact(snippet)
    numbered_snippet = "\n".join(
        f"{idx}: {line}" for idx, line in enumerate(redacted_snippet.splitlines(), start=1)
    )
    payload = {
        "assessment": assessment.model_dump(),
        "original_snippet": redacted_snippet,
        "numbered_snippet": numbered_snippet,
        "recipe": {
            "rule_key": recipe.rule_key,
            "resource_types": recipe.resource_types,
            "remediation_pattern": recipe.remediation_pattern,
            "intent_constraints": recipe.intent_constraints,
            "resource_preservation_assertions": recipe.resource_preservation_assertions,
        },
        "intent_contract": contract.model_dump(),
        "sanitized_feedback": redact(feedback) if feedback else None,
    }

    system_prompt = load_prompt("remediator_v1")
    raw_result = llm_call("remediator", system_prompt, payload, PatchProposal)
    proposal = PatchProposal.model_validate(raw_result)

    diff_text = proposal.unified_diff.strip()
    if not diff_text:
        return Abstention(
            reason="Remediation Engineer could not produce a non-empty unified diff.",
            missing_information=["Actionable remediation diff"],
            evidence_refs=assessment.evidence_refs,
        )

    # If the model omitted the --- / +++ file headers before @@, prepend them using target_path.
    if diff_text.startswith("@@ ") and proposal.target_path:
        diff_text = f"--- a/{proposal.target_path}\n+++ b/{proposal.target_path}\n{diff_text}\n"
        proposal = proposal.model_copy(update={"unified_diff": diff_text})

    return proposal
