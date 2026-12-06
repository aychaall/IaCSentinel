"""Deterministic secret and canary redaction plus optional Gitleaks scanning."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from iacsentinel.contracts import Finding, ScannerError

# Ordered from most specific (multi-line PEM, canaries) to generic key=value patterns.
_REDACTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
    ),
    (
        "CANARY",
        re.compile(r"\b(?:IAC_SENTINEL_CANARY|CANARY_SECRET)[A-Za-z0-9_=-]*\b"),
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    ),
    (
        "BEARER_TOKEN",
        re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b", re.IGNORECASE),
    ),
]

_KV_SECRET_PATTERN = re.compile(
    r"(?i)(\b(?:aws_secret_access_key|secret_access_key|secret_key|password|passwd|db_password|"
    r"api_key|apikey|auth_token|access_token|client_secret|private_key)\b\s*[:=]\s*)"
    r"([\"']?)([^\s\"'\r\n]{6,})(\2)"
)


def redact(text: str) -> str:
    """Redact sensitive values, secrets, and canaries from text before sending to LLM."""
    if not text:
        return text

    sanitized = text
    for label, pattern in _REDACTION_PATTERNS:
        sanitized = pattern.sub(f"[REDACTED:{label}]", sanitized)

    def _replace_kv(match: re.Match[str]) -> str:
        prefix, quote, value, _ = match.groups()
        # Preserve already-redacted placeholders or Terraform var references.
        if value.startswith("[REDACTED:") or value.startswith("var.") or value.startswith("${"):
            return match.group(0)
        return f"{prefix}{quote}[REDACTED:SECRET]{quote}"

    sanitized = _KV_SECRET_PATTERN.sub(_replace_kv, sanitized)
    return sanitized


def redact_payload(data: Any) -> Any:
    """Recursively redact all string values inside a JSON-serializable payload."""
    if isinstance(data, str):
        return redact(data)
    if isinstance(data, list):
        return [redact_payload(item) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_payload(item) for item in data)
    if isinstance(data, dict):
        return {k: redact_payload(v) for k, v in data.items()}
    return data


def detect_secrets(path: str, timeout_seconds: int = 60) -> list[Finding]:
    """Run Gitleaks on path and return normalized secret findings with redacted evidence."""
    target = Path(path)
    if not target.exists():
        raise ScannerError(f"Gitleaks target path does not exist: {path}")

    gitleaks_bin = shutil.which("gitleaks")
    if not gitleaks_bin:
        return []

    cmd = [
        gitleaks_bin,
        "detect",
        "--source",
        str(target),
        "--no-git",
        "--report-format",
        "json",
        "--report-path",
        "-",
        "--exit-code",
        "0",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScannerError(f"Gitleaks execution failed: {exc}") from exc

    if proc.returncode not in (0, 1):
        raise ScannerError(f"Gitleaks exited with code {proc.returncode}: {proc.stderr.strip()}")

    raw = proc.stdout.strip()
    if not raw or raw == "null":
        return []

    try:
        items = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ScannerError(f"Invalid Gitleaks JSON output: {exc}") from exc

    findings: list[Finding] = []
    for idx, item in enumerate(items or []):
        file_path = str(item.get("File", ""))
        start_line = int(item.get("StartLine", 1) or 1)
        end_line = int(item.get("EndLine", start_line) or start_line)
        rule_id = str(item.get("RuleID", "generic-secret"))
        description = str(item.get("Description", "Secret detected by Gitleaks"))
        findings.append(
            Finding(
                finding_id=f"gitleaks-{rule_id}-{idx}",
                tool="gitleaks",
                rule_id=rule_id,
                severity="HIGH",
                file=file_path,
                line_range=(start_line, max(start_line, end_line)),
                resource_address=file_path or "repository",
                title=description,
                evidence=redact(f"Gitleaks matched rule {rule_id} at line {start_line}"),
                scanner_version="gitleaks",
            )
        )
    return findings
