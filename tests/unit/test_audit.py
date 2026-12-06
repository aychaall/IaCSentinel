"""Unit tests for SHA-256 hash-chained audit logging and verification."""

import json

from iacsentinel import audit
from iacsentinel.contracts import AuditEventType


def test_audit_chain_valid_and_detects_tampering(tmp_path):
    log_file = tmp_path / "audit.jsonl"

    ev1 = audit.build_event("orchestrator", AuditEventType.PIPELINE_STARTED, "exec-1", {"step": 1}, file=log_file)
    audit.log(ev1, file=str(log_file))

    ev2 = audit.build_event("analyst", AuditEventType.ANALYSIS_COMPLETED, "exec-1", {"step": 2}, file=log_file)
    audit.log(ev2, file=str(log_file))

    assert audit.verify(str(log_file)) is True

    # Tamper with line 1 payload_hash
    lines = log_file.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["actor"] = "attacker"
    lines[0] = json.dumps(tampered)
    tampered_file = tmp_path / "tampered.jsonl"
    tampered_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert audit.verify(str(tampered_file)) is False

    # Reorder lines
    reordered_file = tmp_path / "reordered.jsonl"
    reordered_file.write_text("\n".join(reversed(lines)) + "\n", encoding="utf-8")
    assert audit.verify(str(reordered_file)) is False


def test_audit_verify_missing_file_returns_false(tmp_path):
    assert audit.verify(str(tmp_path / "missing.jsonl")) is False
