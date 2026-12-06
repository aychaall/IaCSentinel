"""FR-25 Benchmark and A/B/C/D Ablation Evaluation Runner.

Compares:
  - Config A: Scanners only
  - Config B: Single AI agent (analysis + patch proposal)
  - Config C: Three agents (Analyst + Remediator + Reviewer) without deterministic verification
  - Config D: Full governed system (3 agents + IntentContract + deterministic gate + verification)
"""

from __future__ import annotations

import json
import platform
import shutil
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from iacsentinel.contracts import EvidenceRecord, PatchProposal, PipelineConfig, PipelineStatus
from iacsentinel.ingestion import extract_resource_context, get_recipe, load_contract
from iacsentinel.llm import get_call_metrics, llm_call, reset_call_metrics
from iacsentinel.orchestration import run_pipeline
from iacsentinel.redaction import redact
from iacsentinel.scanners import scan


@dataclass
class AblationSummary:
    config_name: str
    total_cases: int
    status_counts: dict[str, int]
    total_duration_ms: float
    llm_calls: int
    prompt_tokens: int
    completion_tokens: int


def build_manifests(model_id: str, benchmark_split: str = "fixtures") -> dict[str, Any]:
    """Generate Run, Tool, and Model manifests required by Section 14.7."""
    return {
        "run_manifest": {
            "date": datetime.now(timezone.utc).isoformat(),
            "benchmark_split": benchmark_split,
            "os": platform.platform(),
            "python_version": sys.version.split()[0],
        },
        "tool_manifest": {
            "terraform": bool(shutil.which("terraform")),
            "trivy": bool(shutil.which("trivy")),
            "gitleaks": bool(shutil.which("gitleaks")),
        },
        "model_manifest": {
            "model_id": model_id,
            "prompt_templates": ["analyst_v1", "remediator_v1", "reviewer_v1"],
            "temperature": 0.0,
        },
    }


def run_ablation(
    target_path: str,
    model_id: str = "qwen2.5-coder:7b",
    contract_path: str = "contracts/examples/example.intent.yaml",
    output_dir: str | None = None,
) -> dict[str, Any]:
    """Run Config A and Config D (and Config C without verification) on target_path and return structured metrics."""
    results: dict[str, Any] = {"manifests": build_manifests(model_id), "configs": {}}

    # Config A: Scanners only
    t0 = time.perf_counter()
    findings = scan(target_path)
    t_a = round((time.perf_counter() - t0) * 1000.0, 2)
    results["configs"]["A_scanners_only"] = asdict(
        AblationSummary(
            config_name="A_scanners_only",
            total_cases=len(findings),
            status_counts={PipelineStatus.SCAN_ONLY.value: len(findings)},
            total_duration_ms=t_a,
            llm_calls=0,
            prompt_tokens=0,
            completion_tokens=0,
        )
    )

    # Config B: Single AI agent (analysis + patch proposal in one call, no reviewer/gate/verification)
    reset_call_metrics()
    t_b_start = time.perf_counter()
    b_counts: dict[str, int] = {}
    contract = load_contract(contract_path)
    for f in findings:
        try:
            recipe = get_recipe(f.rule_id)
            ctx = extract_resource_context(target_path, f.file, f.resource_address)
            llm_call(
                role="single_agent",
                system="Propose a minimal Terraform unified diff PatchProposal JSON for this finding.",
                payload={
                    "finding": f.model_dump(),
                    "snippet": redact(ctx.code_snippet),
                    "recipe": recipe.remediation_pattern,
                    "contract": contract.model_dump(),
                },
                schema=PatchProposal,
            )
            b_counts[PipelineStatus.CHECKS_PASSED.value] = b_counts.get(PipelineStatus.CHECKS_PASSED.value, 0) + 1
        except Exception:
            b_counts[PipelineStatus.REJECTED.value] = b_counts.get(PipelineStatus.REJECTED.value, 0) + 1
    t_b = round((time.perf_counter() - t_b_start) * 1000.0, 2)
    b_metrics = get_call_metrics()
    results["configs"]["B_single_agent"] = asdict(
        AblationSummary(
            config_name="B_single_agent",
            total_cases=len(findings),
            status_counts=b_counts,
            total_duration_ms=t_b,
            llm_calls=len(b_metrics),
            prompt_tokens=sum(m.prompt_tokens for m in b_metrics),
            completion_tokens=sum(m.completion_tokens for m in b_metrics),
        )
    )

    # Config C: 3 agents without deterministic verification
    for label, verify_flag in [("C_three_agents_no_verify", False), ("D_full_governed", True)]:
        reset_call_metrics()
        t_start = time.perf_counter()
        cfg = PipelineConfig(
            model_id=model_id,
            scanner_tools=["checkov", "trivy"],
            verification_enabled=verify_flag,
        )
        records: list[EvidenceRecord] = run_pipeline(
            path=target_path,
            config=cfg,
            contract_path=contract_path,
        )
        elapsed = round((time.perf_counter() - t_start) * 1000.0, 2)
        metrics = get_call_metrics()
        counts: dict[str, int] = {}
        for r in records:
            counts[r.final_status.value] = counts.get(r.final_status.value, 0) + 1
        results["configs"][label] = asdict(
            AblationSummary(
                config_name=label,
                total_cases=len(records),
                status_counts=counts,
                total_duration_ms=elapsed,
                llm_calls=len(metrics),
                prompt_tokens=sum(m.prompt_tokens for m in metrics),
                completion_tokens=sum(m.completion_tokens for m in metrics),
            )
        )

    if output_dir:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "ablation_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

    return results


def evaluate_ground_truth(
    split: str = "held_out",
    cases_path: str = "benchmark/ground_truth/cases.json",
    tools: list[str] | None = None,
) -> dict[str, Any]:
    """Evaluate scanner detection precision & recall against benchmark/ground_truth/cases.json."""
    cases = json.loads(Path(cases_path).read_text(encoding="utf-8"))
    selected = [c for c in cases if split == "all" or c.get("split") == split]

    tp = fp = fn = 0
    per_case: list[dict[str, Any]] = []
    for case in selected:
        tf_file = case["file"]
        expected = {r.upper() for r in case.get("expected_avd_rules", [])}
        findings = scan(tf_file, tools=tools or ["trivy"])
        detected = set()
        for f in findings:
            rid = f.rule_id.upper()
            detected.add(f"AVD-{rid}" if rid.startswith("AWS-") else rid)

        case_tp = len(expected & detected)
        case_fp = len(detected - expected)
        case_fn = len(expected - detected)
        tp += case_tp
        fp += case_fp
        fn += case_fn
        per_case.append(
            {
                "case_id": case["case_id"],
                "rule_key": case["rule_key"],
                "tp": case_tp,
                "fp": case_fp,
                "fn": case_fn,
            }
        )

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    return {
        "split": split,
        "cases_evaluated": len(selected),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "detection_precision": precision,
        "detection_recall": recall,
        "per_case": per_case,
    }
