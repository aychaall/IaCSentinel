"""Deterministic allow-listed wrappers for Checkov and Trivy scanners."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

from iacsentinel.contracts import Finding, ScannerError
from iacsentinel.normalization import deduplicate_findings, normalize_checkov, normalize_trivy


def _run_checkov(target: Path, timeout_seconds: int) -> list[Finding]:
    checkov_bin = shutil.which("checkov")
    if checkov_bin:
        base_cmd = [checkov_bin]
    else:
        # Check if checkov is installed in the active Python environment.
        probe = subprocess.run(
            [sys.executable, "-c", "import checkov.main"],
            capture_output=True,
            text=True,
            check=False,
        )
        if probe.returncode != 0:
            raise ScannerError("Checkov is not installed or not available in PATH")
        base_cmd = [sys.executable, "-m", "checkov.main"]

    flag = "-f" if target.is_file() else "-d"
    cmd = [*base_cmd, flag, str(target), "--framework", "terraform", "-o", "json", "--quiet"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScannerError(f"Checkov execution failed: {exc}") from exc

    # Checkov returns 0 (no failures) or 1 (findings found).
    if proc.returncode not in (0, 1):
        raise ScannerError(f"Checkov exited with code {proc.returncode}: {proc.stderr.strip()}")

    raw = proc.stdout.strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ScannerError(f"Invalid Checkov JSON output: {exc}") from exc

    return normalize_checkov(data, base_path=str(target if target.is_dir() else target.parent))


def _run_trivy(target: Path, timeout_seconds: int) -> list[Finding]:
    trivy_bin = shutil.which("trivy")
    if not trivy_bin:
        raise ScannerError("Trivy is not installed or not available in PATH")

    cmd = [trivy_bin, "config", "--format", "json", "--quiet", str(target)]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScannerError(f"Trivy execution failed: {exc}") from exc

    if proc.returncode != 0:
        raise ScannerError(f"Trivy exited with code {proc.returncode}: {proc.stderr.strip()}")

    raw = proc.stdout.strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ScannerError(f"Invalid Trivy JSON output: {exc}") from exc

    return normalize_trivy(data, base_path=str(target if target.is_dir() else target.parent))


def scan(
    path: str,
    tools: list[str] | None = None,
    timeout_seconds: int = 120,
) -> list[Finding]:
    """Execute configured scanners (Checkov, Trivy) on path and return normalized findings."""
    target = Path(path)
    if not target.exists():
        raise ScannerError(f"Scan target path does not exist: {path}")

    selected = [t.lower() for t in (tools or ["checkov", "trivy"])]
    all_findings: list[Finding] = []

    if "checkov" in selected:
        all_findings.extend(_run_checkov(target, timeout_seconds=timeout_seconds))
    if "trivy" in selected:
        all_findings.extend(_run_trivy(target, timeout_seconds=timeout_seconds))

    return deduplicate_findings(all_findings)
