"""LangGraph deterministic multi-agent orchestration pipeline."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, TypedDict
from uuid import uuid4

from langgraph.graph import END, StateGraph

from iacsentinel import audit
from iacsentinel.agents.analyst import run_analyst
from iacsentinel.agents.remediator import run_remediator
from iacsentinel.agents.reviewer import run_reviewer
from iacsentinel.contracts import (
    Abstention,
    Applicability,
    AuditEventType,
    EvidenceRecord,
    Finding,
    GateResult,
    IntentContract,
    PatchProposal,
    PipelineConfig,
    PipelineStatus,
    ResourceContext,
    ReviewDecision,
    ReviewVerdict,
    RuleRecipe,
    SecurityAssessment,
    UnsupportedRuleError,
    VerificationReport,
)
from iacsentinel.ingestion import extract_resource_context, get_recipe, load_contract
from iacsentinel.llm import configure_llm
from iacsentinel.patching import gate
from iacsentinel.scanners import scan
from iacsentinel.verification import sanitize_feedback, verify

DEFAULT_CONTRACT_PATH = "contracts/examples/example.intent.yaml"
_LAST_PASSED_PROPOSALS: list[PatchProposal] = []


def get_last_passed_proposals() -> list[PatchProposal]:
    """Return the PatchProposal objects that reached CHECKS_PASSED in the last run_pipeline() call."""
    return list(_LAST_PASSED_PROPOSALS)


class FindingGraphState(TypedDict, total=False):
    execution_id: str
    repo_path: str
    config: PipelineConfig
    contract: IntentContract
    contract_hash: str
    finding: Finding
    all_findings: list[Finding]
    recipe: RuleRecipe
    resource_ctx: ResourceContext
    assessment: SecurityAssessment | None
    proposal: PatchProposal | None
    gate_result: GateResult | None
    review: ReviewDecision | None
    verification: VerificationReport | None
    abstentions: list[Abstention]
    prompt_template_ids: list[str]
    feedback: str | None
    last_feedback: str | None
    retry_count: int
    final_status: PipelineStatus
    audit_file: str | None


def _hash_obj(obj: Any) -> str:
    return hashlib.sha256(str(obj).encode("utf-8")).hexdigest()


def _emit_audit(
    actor: str,
    event_type: AuditEventType,
    execution_id: str,
    payload: Any,
    audit_file: str | None,
) -> None:
    ev = audit.build_event(
        actor=actor,
        event_type=event_type,
        execution_id=execution_id,
        payload=payload,
        file=audit_file,
    )
    audit.log(ev, file=audit_file)


def _node_analyst(state: FindingGraphState) -> FindingGraphState:
    result = run_analyst(
        finding=state["finding"],
        resource_ctx=state["resource_ctx"],
        recipe=state["recipe"],
        contract=state["contract"],
    )
    prompt_ids = list(state.get("prompt_template_ids", []))
    if "analyst_v1" not in prompt_ids:
        prompt_ids.append("analyst_v1")

    if isinstance(result, Abstention):
        abstentions = list(state.get("abstentions", []))
        abstentions.append(result)
        _emit_audit(
            "analyst",
            AuditEventType.ABSTENTION_RECORDED,
            state["execution_id"],
            result.model_dump(),
            state.get("audit_file"),
        )
        return {
            "assessment": None,
            "abstentions": abstentions,
            "prompt_template_ids": prompt_ids,
            "final_status": PipelineStatus.NEEDS_CONTEXT,
        }

    _emit_audit(
        "analyst",
        AuditEventType.ANALYSIS_COMPLETED,
        state["execution_id"],
        result.model_dump(),
        state.get("audit_file"),
    )
    status = PipelineStatus.SCAN_ONLY if result.applicability == Applicability.NOT_APPLICABLE else state.get("final_status", PipelineStatus.NOT_RUN)
    return {
        "assessment": result,
        "prompt_template_ids": prompt_ids,
        "final_status": status,
    }


def _route_after_analyst(state: FindingGraphState) -> str:
    assessment = state.get("assessment")
    if assessment is None:
        return END
    if assessment.applicability in (Applicability.NOT_APPLICABLE, Applicability.UNSUPPORTED):
        return END
    return "remediator"


def _node_remediator(state: FindingGraphState) -> FindingGraphState:
    assessment = state["assessment"]
    assert assessment is not None
    result = run_remediator(
        assessment=assessment,
        snippet=state["resource_ctx"].code_snippet,
        recipe=state["recipe"],
        contract=state["contract"],
        feedback=state.get("feedback"),
    )
    prompt_ids = list(state.get("prompt_template_ids", []))
    if "remediator_v1" not in prompt_ids:
        prompt_ids.append("remediator_v1")

    if isinstance(result, Abstention):
        abstentions = list(state.get("abstentions", []))
        abstentions.append(result)
        _emit_audit(
            "remediator",
            AuditEventType.ABSTENTION_RECORDED,
            state["execution_id"],
            result.model_dump(),
            state.get("audit_file"),
        )
        return {
            "proposal": None,
            "abstentions": abstentions,
            "prompt_template_ids": prompt_ids,
            "final_status": PipelineStatus.UNSAFE_TO_AUTOMATE,
        }

    _emit_audit(
        "remediator",
        AuditEventType.REMEDIATION_PROPOSED,
        state["execution_id"],
        result.model_dump(),
        state.get("audit_file"),
    )
    return {
        "proposal": result,
        "prompt_template_ids": prompt_ids,
    }


def _route_after_remediator(state: FindingGraphState) -> str:
    return END if state.get("proposal") is None else "gate"


def _node_gate(state: FindingGraphState) -> FindingGraphState:
    proposal = state["proposal"]
    assert proposal is not None
    res = gate(proposal=proposal, repo_path=state["repo_path"], contract=state["contract"])
    _emit_audit(
        "gate",
        AuditEventType.GATE_COMPLETED,
        state["execution_id"],
        res.model_dump(),
        state.get("audit_file"),
    )
    if res.status == PipelineStatus.CHECKS_PASSED:
        return {"gate_result": res}

    fb = sanitize_feedback(res)
    if fb == state.get("last_feedback") or state.get("retry_count", 0) >= state["config"].max_revision_attempts:
        return {
            "gate_result": res,
            "final_status": PipelineStatus.REJECTED,
        }
    return {
        "gate_result": res,
        "last_feedback": state.get("feedback"),
        "feedback": fb,
        "retry_count": state.get("retry_count", 0) + 1,
        "final_status": PipelineStatus.REVISION_REQUIRED,
    }


def _route_after_gate(state: FindingGraphState) -> str:
    gr = state["gate_result"]
    assert gr is not None
    if gr.status == PipelineStatus.CHECKS_PASSED:
        return "reviewer"
    if state.get("final_status") == PipelineStatus.REVISION_REQUIRED:
        return "remediator"
    return END


def _node_reviewer(state: FindingGraphState) -> FindingGraphState:
    assessment = state["assessment"]
    proposal = state["proposal"]
    assert assessment is not None and proposal is not None
    decision = run_reviewer(
        original_code=state["resource_ctx"].code_snippet,
        finding=state["finding"],
        assessment=assessment,
        contract=state["contract"],
        proposal=proposal,
        recipe=state["recipe"],
    )
    prompt_ids = list(state.get("prompt_template_ids", []))
    if "reviewer_v1" not in prompt_ids:
        prompt_ids.append("reviewer_v1")

    _emit_audit(
        "reviewer",
        AuditEventType.REVIEW_COMPLETED,
        state["execution_id"],
        decision.model_dump(),
        state.get("audit_file"),
    )

    if decision.verdict == ReviewVerdict.APPROVED:
        next_status = PipelineStatus.CHECKS_PASSED if not state["config"].verification_enabled else state.get("final_status", PipelineStatus.NOT_RUN)
        return {"review": decision, "prompt_template_ids": prompt_ids, "final_status": next_status}

    if decision.verdict == ReviewVerdict.NEEDS_CONTEXT:
        abstentions = list(state.get("abstentions", []))
        abstentions.append(
            Abstention(
                reason="Security Reviewer requested missing context.",
                missing_information=decision.missing_information or ["Additional operational context"],
                evidence_refs=decision.evidence_refs or [state["finding"].finding_id],
            )
        )
        return {
            "review": decision,
            "abstentions": abstentions,
            "prompt_template_ids": prompt_ids,
            "final_status": PipelineStatus.NEEDS_CONTEXT,
        }

    if decision.verdict == ReviewVerdict.REVISION_REQUIRED:
        fb = "; ".join(decision.required_revision or decision.issues) or "Reviewer requested revision."
        if fb != state.get("last_feedback") and state.get("retry_count", 0) < state["config"].max_revision_attempts:
            return {
                "review": decision,
                "prompt_template_ids": prompt_ids,
                "last_feedback": state.get("feedback"),
                "feedback": fb,
                "retry_count": state.get("retry_count", 0) + 1,
                "final_status": PipelineStatus.REVISION_REQUIRED,
            }

    return {
        "review": decision,
        "prompt_template_ids": prompt_ids,
        "final_status": PipelineStatus.REJECTED,
    }


def _route_after_reviewer(state: FindingGraphState) -> str:
    rev = state["review"]
    assert rev is not None
    if rev.verdict == ReviewVerdict.APPROVED:
        return "verify" if state["config"].verification_enabled else END
    if state.get("final_status") == PipelineStatus.REVISION_REQUIRED:
        return "remediator"
    return END


def _node_verify(state: FindingGraphState) -> FindingGraphState:
    proposal = state["proposal"]
    assert proposal is not None
    report = verify(
        proposal=proposal,
        repo_path=state["repo_path"],
        contract=state["contract"],
        before_findings=state["all_findings"],
        execution_id=state["execution_id"],
    )
    _emit_audit(
        "verifier",
        AuditEventType.VERIFICATION_COMPLETED,
        state["execution_id"],
        report.model_dump(),
        state.get("audit_file"),
    )

    if report.status == PipelineStatus.REVISION_REQUIRED:
        fb = sanitize_feedback(report)
        if fb != state.get("last_feedback") and state.get("retry_count", 0) < state["config"].max_revision_attempts:
            return {
                "verification": report,
                "last_feedback": state.get("feedback"),
                "feedback": fb,
                "retry_count": state.get("retry_count", 0) + 1,
                "final_status": PipelineStatus.REVISION_REQUIRED,
            }
        return {"verification": report, "final_status": PipelineStatus.REJECTED}

    return {"verification": report, "final_status": report.status}


def _route_after_verify(state: FindingGraphState) -> str:
    if state.get("final_status") == PipelineStatus.REVISION_REQUIRED:
        return "remediator"
    return END


def _build_finding_graph():
    builder = StateGraph(FindingGraphState)
    builder.add_node("analyst", _node_analyst)
    builder.add_node("remediator", _node_remediator)
    builder.add_node("gate", _node_gate)
    builder.add_node("reviewer", _node_reviewer)
    builder.add_node("verify", _node_verify)

    builder.set_entry_point("analyst")
    builder.add_conditional_edges("analyst", _route_after_analyst, {"remediator": "remediator", END: END})
    builder.add_conditional_edges("remediator", _route_after_remediator, {"gate": "gate", END: END})
    builder.add_conditional_edges("gate", _route_after_gate, {"reviewer": "reviewer", "remediator": "remediator", END: END})
    builder.add_conditional_edges("reviewer", _route_after_reviewer, {"verify": "verify", "remediator": "remediator", END: END})
    builder.add_conditional_edges("verify", _route_after_verify, {"remediator": "remediator", END: END})
    return builder.compile()


_FINDING_GRAPH = _build_finding_graph()


def run_pipeline(
    path: str,
    config: PipelineConfig,
    contract_path: str | None = None,
    audit_log_path: str | None = None,
    scan_only: bool = False,
) -> list[EvidenceRecord]:
    """Execute end-to-end multi-agent workflow over all findings, returning one EvidenceRecord per finding."""
    execution_id = str(uuid4())
    _LAST_PASSED_PROPOSALS.clear()
    configure_llm(model_id=config.model_id, timeout_seconds=config.timeout_seconds)

    if audit_log_path:
        audit.set_audit_log_path(audit_log_path)

    _emit_audit(
        "orchestrator",
        AuditEventType.PIPELINE_STARTED,
        execution_id,
        {"path": path, "model_id": config.model_id, "scan_only": scan_only},
        audit_log_path,
    )

    try:
        resolved_contract_path = contract_path or DEFAULT_CONTRACT_PATH
        contract = load_contract(resolved_contract_path)
        contract_hash = _hash_obj(contract.model_dump())
        _emit_audit(
            "orchestrator",
            AuditEventType.CONTRACT_LOADED,
            execution_id,
            {"contract_path": resolved_contract_path, "contract_hash": contract_hash},
            audit_log_path,
        )

        findings = scan(path, tools=config.scanner_tools, timeout_seconds=config.timeout_seconds)
        _emit_audit(
            "orchestrator",
            AuditEventType.SCAN_COMPLETED,
            execution_id,
            {"finding_count": len(findings)},
            audit_log_path,
        )

        evidence_records: list[EvidenceRecord] = []

        if scan_only:
            for f in findings:
                evidence_records.append(
                    EvidenceRecord(
                        execution_id=execution_id,
                        finding_id=f.finding_id,
                        contract_hash=contract_hash,
                        model_id=config.model_id,
                        prompt_template_ids=[],
                        final_status=PipelineStatus.SCAN_ONLY,
                    )
                )
            _emit_audit(
                "orchestrator",
                AuditEventType.PIPELINE_COMPLETED,
                execution_id,
                {"records": len(evidence_records)},
                audit_log_path,
            )
            return evidence_records

        for f in findings:
            try:
                recipe = get_recipe(f.rule_id)
            except UnsupportedRuleError as exc:
                abst = Abstention(
                    reason=str(exc),
                    missing_information=[f"Supported RuleRecipe for {f.rule_id}"],
                    evidence_refs=[f.finding_id],
                )
                _emit_audit(
                    "orchestrator",
                    AuditEventType.ABSTENTION_RECORDED,
                    execution_id,
                    abst.model_dump(),
                    audit_log_path,
                )
                evidence_records.append(
                    EvidenceRecord(
                        execution_id=execution_id,
                        finding_id=f.finding_id,
                        contract_hash=contract_hash,
                        model_id=config.model_id,
                        prompt_template_ids=[],
                        final_status=PipelineStatus.UNSAFE_TO_AUTOMATE,
                        abstentions=[abst],
                    )
                )
                continue

            resource_ctx = extract_resource_context(path, f.file, f.resource_address)
            initial_state: FindingGraphState = {
                "execution_id": execution_id,
                "repo_path": path,
                "config": config,
                "contract": contract,
                "contract_hash": contract_hash,
                "finding": f,
                "all_findings": findings,
                "recipe": recipe,
                "resource_ctx": resource_ctx,
                "abstentions": [],
                "prompt_template_ids": [],
                "retry_count": 0,
                "final_status": PipelineStatus.NOT_RUN,
                "audit_file": audit_log_path,
            }

            final_state = _FINDING_GRAPH.invoke(initial_state)
            proposal = final_state.get("proposal")
            proposal_hash = _hash_obj(proposal.model_dump()) if proposal else None
            status = final_state.get("final_status", PipelineStatus.NOT_RUN)
            if status == PipelineStatus.CHECKS_PASSED and proposal is not None:
                _LAST_PASSED_PROPOSALS.append(proposal)

            evidence_records.append(
                EvidenceRecord(
                    execution_id=execution_id,
                    finding_id=f.finding_id,
                    contract_hash=contract_hash,
                    model_id=config.model_id,
                    prompt_template_ids=final_state.get("prompt_template_ids", []),
                    proposal_hash=proposal_hash,
                    review=final_state.get("review"),
                    verification=final_state.get("verification"),
                    final_status=status,
                    abstentions=final_state.get("abstentions", []),
                )
            )

        _emit_audit(
            "orchestrator",
            AuditEventType.PIPELINE_COMPLETED,
            execution_id,
            {"records": len(evidence_records)},
            audit_log_path,
        )
        return evidence_records

    except Exception as exc:
        _emit_audit(
            "orchestrator",
            AuditEventType.PIPELINE_FAILED,
            execution_id,
            {"error": str(exc)},
            audit_log_path,
        )
        raise
