"""Finding normalization and cross-scanner deduplication."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from iacsentinel.contracts import Finding
from iacsentinel.ingestion.recipes import resolve_rule_key


def _rel_path(raw_file: str, base_path: str) -> str:
    cleaned = raw_file.lstrip("/\\")
    try:
        base = Path(base_path).resolve()
        candidate = Path(raw_file)
        if candidate.is_absolute():
            return candidate.resolve().relative_to(base).as_posix()
    except Exception:
        pass
    return cleaned.replace("\\", "/")


def normalize_checkov(
    raw_json: dict[str, Any] | list[dict[str, Any]],
    base_path: str,
    scanner_version: str = "checkov",
) -> list[Finding]:
    """Normalize Checkov JSON output into a list of Finding objects."""
    if isinstance(raw_json, list):
        blocks = raw_json
    else:
        blocks = [raw_json]

    findings: list[Finding] = []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        results = block.get("results", {})
        failed_checks = results.get("failed_checks", []) if isinstance(results, dict) else []
        for idx, chk in enumerate(failed_checks):
            rule_id = str(chk.get("check_id", "CKV_UNKNOWN"))
            file_path = _rel_path(str(chk.get("file_path", "")), base_path)
            line_range_raw = chk.get("file_line_range") or [1, 1]
            start_line = int(line_range_raw[0]) if len(line_range_raw) >= 1 else 1
            end_line = int(line_range_raw[1]) if len(line_range_raw) >= 2 else start_line
            resource = str(chk.get("resource", "unknown"))
            title = str(chk.get("check_name", rule_id))
            severity = str(chk.get("severity") or "MEDIUM").upper()
            guideline = str(chk.get("guideline") or "")
            evidence = f"Checkov {rule_id} failed on {resource} ({file_path}:{start_line}-{end_line})"
            if guideline:
                evidence = f"{evidence} | {guideline}"

            findings.append(
                Finding(
                    finding_id=f"checkov-{rule_id}-{resource}-{idx}",
                    tool="checkov",
                    rule_id=rule_id,
                    severity=severity,
                    file=file_path,
                    line_range=(max(1, start_line), max(1, start_line, end_line)),
                    resource_address=resource,
                    title=title,
                    evidence=evidence,
                    scanner_version=scanner_version,
                )
            )
    return findings


def normalize_trivy(
    raw_json: dict[str, Any],
    base_path: str,
    scanner_version: str = "trivy",
) -> list[Finding]:
    """Normalize Trivy config JSON output into a list of Finding objects."""
    findings: list[Finding] = []
    results = raw_json.get("Results", []) if isinstance(raw_json, dict) else []
    for res_block in results:
        if not isinstance(res_block, dict):
            continue
        target = _rel_path(str(res_block.get("Target", "")), base_path)
        misconfigs = res_block.get("Misconfigurations", []) or []
        for idx, mc in enumerate(misconfigs):
            if str(mc.get("Status", "FAIL")).upper() == "PASS":
                continue
            rule_id = str(mc.get("ID") or mc.get("AVDID") or "TRIVY_UNKNOWN")
            cause = mc.get("CauseMetadata") or {}
            start_line = int(cause.get("StartLine", 1) or 1)
            end_line = int(cause.get("EndLine", start_line) or start_line)
            resource = str(cause.get("Resource") or target or "unknown")
            title = str(mc.get("Title") or mc.get("Message") or rule_id)
            severity = str(mc.get("Severity") or "MEDIUM").upper()
            message = str(mc.get("Message") or title)
            evidence = f"Trivy {rule_id} on {resource} ({target}:{start_line}-{end_line}): {message}"

            findings.append(
                Finding(
                    finding_id=f"trivy-{rule_id}-{resource}-{idx}",
                    tool="trivy",
                    rule_id=rule_id,
                    severity=severity,
                    file=target,
                    line_range=(max(1, start_line), max(1, start_line, end_line)),
                    resource_address=resource,
                    title=title,
                    evidence=evidence,
                    scanner_version=scanner_version,
                )
            )
    return findings


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Group equivalent findings across scanners without discarding provenance."""
    grouped: dict[tuple[str, str, str], Finding] = {}
    for f in findings:
        canonical = resolve_rule_key(f.rule_id) or f.rule_id.upper()
        key = (f.file, f.resource_address, canonical)
        if key not in grouped:
            grouped[key] = f.model_copy(deep=True)
        else:
            existing = grouped[key]
            if f.tool != existing.tool and f.evidence not in existing.evidence:
                existing.evidence = f"{existing.evidence} || Corroborated by {f.tool} ({f.rule_id}): {f.evidence}"
    return list(grouped.values())
