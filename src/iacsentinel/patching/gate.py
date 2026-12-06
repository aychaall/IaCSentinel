"""Deterministic safety gate for PatchProposal validation."""

from __future__ import annotations

import re
from pathlib import Path

from iacsentinel.contracts import (
    CheckResult,
    GateResult,
    IntentContract,
    PatchProposal,
    PatchValidationError,
    PipelineStatus,
)

from .diff_utils import DiffFile, apply_unified_diff, parse_unified_diff

_RESOURCE_HEADER_RE = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{')
_PROVIDER_HEADER_RE = re.compile(r'^\s*(?:provider\s+"[^"]+"|terraform)\s*\{')
MAX_CHANGED_LINES_MINIMAL = 80

# Companion AWS resources legitimately added alongside a primary resource without violating scope.
_COMPANION_RESOURCES: dict[str, set[str]] = {
    "aws_s3_bucket": {
        "aws_s3_bucket_public_access_block",
        "aws_s3_bucket_server_side_encryption_configuration",
        "aws_s3_bucket_versioning",
    },
    "aws_security_group": {
        "aws_security_group_rule",
        "aws_vpc_security_group_ingress_rule",
    },
}


def _is_safe_tf_path(rel_path: str, repo_root: Path) -> bool:
    if not rel_path or rel_path == "/dev/null":
        return False
    p = Path(rel_path)
    if p.is_absolute() or ".." in p.parts:
        return False
    if p.suffix != ".tf":
        return False
    if any(part.startswith(".terraform") or part == ".git" for part in p.parts):
        return False
    try:
        resolved = (repo_root / p).resolve()
        resolved.relative_to(repo_root.resolve())
    except Exception:
        return False
    return True


def _allowed_resource(touched: str, target_resource: str) -> bool:
    if touched == target_resource:
        return True
    target_type = target_resource.split(".", 1)[0]
    touched_type = touched.split(".", 1)[0]
    return touched_type in _COMPANION_RESOURCES.get(target_type, set())


def gate(
    proposal: PatchProposal,
    repo_path: str,
    contract: IntentContract,
) -> GateResult:
    """Enforce path allow-lists, diff limits, resource preservation, and deletion rejection deterministically."""
    repo_root = Path(repo_path)
    checks: dict[str, CheckResult] = {}
    reasons: list[str] = []
    missing_info: list[str] = []

    # 1. Unified diff syntax
    diff_files: list[DiffFile] = []
    try:
        diff_files = parse_unified_diff(proposal.unified_diff)
        checks["diff_syntax"] = CheckResult.PASS
    except PatchValidationError as exc:
        checks["diff_syntax"] = CheckResult.FAIL
        reasons.append(f"Invalid unified diff: {exc}")

    # 2. Path allow-list & no file deletion
    target_ok = _is_safe_tf_path(proposal.target_path, repo_root)
    diff_paths_ok = all(
        _is_safe_tf_path(df.new_path, repo_root)
        and (df.old_path == "/dev/null" or _is_safe_tf_path(df.old_path, repo_root))
        and df.new_path == proposal.target_path
        for df in diff_files
    ) if diff_files else False

    if target_ok and diff_paths_ok:
        checks["path_allowlist"] = CheckResult.PASS
    else:
        checks["path_allowlist"] = CheckResult.FAIL
        reasons.append(
            f"Path allow-list violation: target_path={proposal.target_path!r} must be a relative .tf path inside repo"
        )

    # 3. Resource scope (forbidden_operations: modify_unrelated_resources)
    forbidden = set(contract.change_constraints.get("forbidden_operations", []))
    unrelated = [r for r in proposal.touched_resources if not _allowed_resource(r, proposal.target_resource)]
    if "modify_unrelated_resources" in forbidden and unrelated:
        checks["resource_scope"] = CheckResult.FAIL
        reasons.append(f"Unrelated resources modified: {unrelated} (authorized: {proposal.target_resource})")
    else:
        checks["resource_scope"] = CheckResult.PASS

    # 4. Resource deletion rejection (forbidden_operations: delete_resource)
    deleted_resources: list[str] = []
    for df in diff_files:
        if df.new_path == "/dev/null":
            deleted_resources.append(df.old_path)
        for rem in df.removed_lines:
            m = _RESOURCE_HEADER_RE.match(rem)
            if m:
                deleted_resources.append(f"{m.group(1)}.{m.group(2)}")

    if "delete_resource" in forbidden and deleted_resources:
        checks["no_resource_deletion"] = CheckResult.FAIL
        reasons.append(f"Forbidden resource/file deletion detected: {deleted_resources}")
    else:
        checks["no_resource_deletion"] = CheckResult.PASS

    # 5. Provider configuration protection
    provider_touched = any(
        _PROVIDER_HEADER_RE.match(ln)
        for df in diff_files
        for ln in (df.added_lines + df.removed_lines)
    )
    if "modify_provider_configuration" in forbidden and provider_touched:
        checks["no_provider_modification"] = CheckResult.FAIL
        reasons.append("Forbidden modification of provider or terraform block")
    else:
        checks["no_provider_modification"] = CheckResult.PASS

    # 6. Minimal patch size check
    total_changed = sum(len(df.added_lines) + len(df.removed_lines) for df in diff_files)
    if contract.change_constraints.get("require_minimal_patch", True) and total_changed > MAX_CHANGED_LINES_MINIMAL:
        checks["minimal_patch"] = CheckResult.FAIL
        reasons.append(f"Patch exceeds minimal diff limit ({total_changed} > {MAX_CHANGED_LINES_MINIMAL} changed lines)")
    else:
        checks["minimal_patch"] = CheckResult.PASS

    # 7. Clean diff applicability check against current target file
    target_file = repo_root / proposal.target_path
    if checks["diff_syntax"] == CheckResult.PASS and checks["path_allowlist"] == CheckResult.PASS:
        if target_file.exists():
            try:
                apply_unified_diff(target_file.read_text(encoding="utf-8"), proposal.unified_diff)
                checks["diff_applicable"] = CheckResult.PASS
            except PatchValidationError as exc:
                checks["diff_applicable"] = CheckResult.FAIL
                reasons.append(f"Diff does not apply cleanly to {proposal.target_path}: {exc}")
        else:
            checks["diff_applicable"] = CheckResult.NOT_RUN
            reasons.append(f"Target file does not exist for diff check: {proposal.target_path}")
    else:
        checks["diff_applicable"] = CheckResult.NOT_RUN

    all_passed = all(v == CheckResult.PASS for v in checks.values())
    status = PipelineStatus.CHECKS_PASSED if all_passed else PipelineStatus.REJECTED

    return GateResult(
        proposal_id=proposal.proposal_id,
        status=status,
        checks=checks,
        reasons=reasons,
        missing_information=missing_info,
    )
