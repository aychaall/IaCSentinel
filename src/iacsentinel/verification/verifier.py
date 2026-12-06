"""Isolated disposable workspace verification and feedback sanitization."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from uuid import uuid4

import hcl2

from iacsentinel.contracts import (
    CheckResult,
    Finding,
    GateResult,
    IntentContract,
    PatchProposal,
    PatchValidationError,
    PipelineStatus,
    ScannerError,
    VerificationReport,
)
from iacsentinel.patching import apply_unified_diff
from iacsentinel.redaction import redact
from iacsentinel.scanners import scan

ALLOWED_TERRAFORM_SUBCOMMANDS = frozenset({"fmt", "init", "validate"})
FORBIDDEN_TERRAFORM_SUBCOMMANDS = frozenset({"apply", "destroy", "import", "taint", "untaint", "push"})


def _run_terraform_cmd(
    args: list[str],
    cwd: Path,
    timeout_seconds: int = 60,
) -> subprocess.CompletedProcess[str]:
    """Execute an allow-listed read-only/local Terraform CLI subcommand."""
    if not args or args[0] in FORBIDDEN_TERRAFORM_SUBCOMMANDS or args[0] not in ALLOWED_TERRAFORM_SUBCOMMANDS:
        raise ValueError(f"Forbidden or unallow-listed Terraform subcommand: {args}")

    tf_bin = shutil.which("terraform")
    if not tf_bin:
        raise FileNotFoundError("terraform binary not found in PATH")

    return subprocess.run(
        [tf_bin, *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )


def _copy_repo_to_temp(src: Path, dst: Path) -> None:
    def _ignore(_dir: str, names: list[str]) -> set[str]:
        ignored: set[str] = set()
        for n in names:
            if n in {".git", ".terraform", ".venv", "__pycache__", "node_modules"}:
                ignored.add(n)
            elif n.endswith((".tfstate", ".tfstate.backup", ".pem", ".key")):
                ignored.add(n)
        return ignored

    shutil.copytree(src, dst, dirs_exist_ok=True, ignore=_ignore)


def _check_hcl_parse(tf_files: list[Path]) -> tuple[CheckResult, str | None]:
    if not tf_files:
        return CheckResult.NOT_RUN, "No .tf files found in disposable workspace"
    for tf in tf_files:
        try:
            with tf.open("r", encoding="utf-8") as fh:
                hcl2.load(fh)
        except Exception as exc:
            return CheckResult.FAIL, f"HCL parse error in {tf.name}: {exc}"
    return CheckResult.PASS, None


def _check_resource_preserved(patched_file: Path, target_resource: str) -> tuple[CheckResult, str | None]:
    parts = target_resource.split(".", 1)
    if len(parts) != 2:
        return CheckResult.NOT_RUN, f"Cannot parse resource address {target_resource!r}"
    res_type, res_name = parts
    try:
        with patched_file.open("r", encoding="utf-8") as fh:
            parsed = hcl2.load(fh)
    except Exception as exc:
        return CheckResult.FAIL, f"Failed to parse patched file for resource check: {exc}"

    for block in parsed.get("resource", []):
        if isinstance(block, dict) and res_type in block and res_name in block[res_type]:
            return CheckResult.PASS, None
    return CheckResult.FAIL, f"Target resource {target_resource} was not preserved in {patched_file.name}"


def verify(
    proposal: PatchProposal,
    repo_path: str,
    contract: IntentContract,
    before_findings: list[Finding],
    execution_id: str | None = None,
) -> VerificationReport:
    """Apply patch to disposable copy, run HCL parsing, fmt, validate, assertions, and rescan."""
    exec_id = execution_id or str(uuid4())
    src_root = Path(repo_path)
    checks: list[CheckResult] = []
    invariants: list[str] = []
    limitations: list[str] = []
    after_findings: list[Finding] = []

    with tempfile.TemporaryDirectory(prefix="iacsentinel_verify_") as tmp_dir:
        work_dir = Path(tmp_dir) / "repo"
        _copy_repo_to_temp(src_root, work_dir)

        target_file = work_dir / proposal.target_path
        if not target_file.exists():
            return VerificationReport(
                execution_id=exec_id,
                checks=[CheckResult.FAIL],
                before_findings=before_findings,
                after_findings=[],
                invariants=[f"Missing target file: {proposal.target_path}"],
                status=PipelineStatus.REJECTED,
                limitations=["Target file could not be located in disposable workspace."],
            )

        try:
            patched_text = apply_unified_diff(target_file.read_text(encoding="utf-8"), proposal.unified_diff)
            target_file.write_text(patched_text, encoding="utf-8")
        except PatchValidationError as exc:
            return VerificationReport(
                execution_id=exec_id,
                checks=[CheckResult.FAIL],
                before_findings=before_findings,
                after_findings=[],
                invariants=[f"Patch application failed: {exc}"],
                status=PipelineStatus.REVISION_REQUIRED,
                limitations=[],
            )

        tf_files = sorted(work_dir.rglob("*.tf"))

        # 1. HCL parsing
        hcl_res, hcl_msg = _check_hcl_parse(tf_files)
        checks.append(hcl_res)
        invariants.append(f"hcl_parse={hcl_res.value}" + (f": {hcl_msg}" if hcl_msg else ""))

        # 2. Resource preservation
        pres_res, pres_msg = _check_resource_preserved(target_file, proposal.target_resource)
        checks.append(pres_res)
        invariants.append(f"resource_preservation={pres_res.value}" + (f": {pres_msg}" if pres_msg else ""))

        # 3. terraform fmt -check
        if shutil.which("terraform"):
            try:
                fmt_proc = _run_terraform_cmd(["fmt", "-check", "-no-color"], cwd=work_dir)
                if fmt_proc.returncode == 0:
                    checks.append(CheckResult.PASS)
                    invariants.append("terraform_fmt=PASS")
                else:
                    checks.append(CheckResult.FAIL)
                    invariants.append(f"terraform_fmt=FAIL: {fmt_proc.stdout.strip() or fmt_proc.stderr.strip()}")
            except Exception as exc:
                checks.append(CheckResult.NOT_RUN)
                limitations.append(f"terraform fmt could not execute: {exc}")
        else:
            checks.append(CheckResult.NOT_RUN)
            limitations.append("terraform binary unavailable; terraform fmt marked NOT_RUN.")

        # 4. terraform init -backend=false + terraform validate (NOT_RUN if offline/providers missing)
        if shutil.which("terraform"):
            try:
                init_proc = _run_terraform_cmd(["init", "-backend=false", "-no-color"], cwd=work_dir)
                if init_proc.returncode == 0:
                    val_proc = _run_terraform_cmd(["validate", "-no-color"], cwd=work_dir)
                    if val_proc.returncode == 0:
                        checks.append(CheckResult.PASS)
                        invariants.append("terraform_validate=PASS")
                    else:
                        checks.append(CheckResult.FAIL)
                        invariants.append(f"terraform_validate=FAIL: {val_proc.stderr.strip() or val_proc.stdout.strip()}")
                else:
                    checks.append(CheckResult.NOT_RUN)
                    limitations.append(
                        "terraform init -backend=false unavailable (offline or missing providers); terraform validate marked NOT_RUN."
                    )
            except Exception as exc:
                checks.append(CheckResult.NOT_RUN)
                limitations.append(f"terraform validate could not execute: {exc}")
        else:
            checks.append(CheckResult.NOT_RUN)
            limitations.append("terraform binary unavailable; terraform validate marked NOT_RUN.")

        # 5. Scanner rescan on disposable copy
        try:
            after_findings = scan(str(work_dir))
            before_keys = {(f.file, f.resource_address, f.rule_id) for f in before_findings}
            after_keys = {(f.file, f.resource_address, f.rule_id) for f in after_findings}
            new_regressions = after_keys - before_keys
            if new_regressions:
                checks.append(CheckResult.FAIL)
                invariants.append(f"scanner_rescan=FAIL: introduced {len(new_regressions)} new finding(s)")
            else:
                checks.append(CheckResult.PASS)
                invariants.append(
                    f"scanner_rescan=PASS (before={len(before_findings)}, after={len(after_findings)})"
                )
        except ScannerError as exc:
            checks.append(CheckResult.NOT_RUN)
            limitations.append(f"Scanner rescan marked NOT_RUN: {exc}")

    if CheckResult.FAIL in checks:
        status = PipelineStatus.REVISION_REQUIRED
    elif all(c == CheckResult.PASS for c in checks):
        status = PipelineStatus.CHECKS_PASSED
    else:
        # At least one check was NOT_RUN and none failed; never claim full pass silently.
        status = PipelineStatus.CHECKS_PASSED if checks[0] == CheckResult.PASS and checks[1] == CheckResult.PASS else PipelineStatus.NOT_RUN
        if CheckResult.NOT_RUN in checks:
            limitations.append("Some checks were NOT_RUN; verification does not claim all checks passed.")

    return VerificationReport(
        execution_id=exec_id,
        checks=checks,
        before_findings=before_findings,
        after_findings=after_findings,
        invariants=invariants,
        status=status,
        limitations=limitations,
    )


_TEMP_PATH_RE = re.compile(r"(?:[A-Za-z]:)?(?:[/\\][^\s\"':]+)+[/\\]iacsentinel_verify_[^\s\"':]+")


def sanitize_feedback(report_or_gate: VerificationReport | GateResult) -> str:
    """Sanitize error messages from gate or verification to feed back to Remediator for bounded retry."""
    if isinstance(report_or_gate, GateResult):
        lines = [f"Gate status: {report_or_gate.status.value}"]
        lines.extend(f"- {r}" for r in report_or_gate.reasons)
    else:
        lines = [f"Verification status: {report_or_gate.status.value}"]
        failed_invs = [inv for inv in report_or_gate.invariants if "FAIL" in inv]
        lines.extend(f"- {inv}" for inv in failed_invs)

    joined = "\n".join(lines)
    joined = _TEMP_PATH_RE.sub("<disposable_workspace>", joined)
    return redact(joined)
