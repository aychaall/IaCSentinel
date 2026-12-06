"""Tamper-evident SHA-256 hash-chained JSONL audit logger and verifier."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from iacsentinel.contracts import AuditEvent, AuditEventType

GENESIS_HASH = "0" * 64
DEFAULT_AUDIT_LOG_PATH = "audit_log.jsonl"
_ACTIVE_AUDIT_LOG_PATH: str = DEFAULT_AUDIT_LOG_PATH


def set_audit_log_path(file: str) -> None:
    """Configure the default audit log file path for subsequent log() calls."""
    global _ACTIVE_AUDIT_LOG_PATH
    _ACTIVE_AUDIT_LOG_PATH = file


def get_audit_log_path() -> str:
    """Return the currently configured default audit log file path."""
    return _ACTIVE_AUDIT_LOG_PATH


def compute_payload_hash(payload: Any) -> str:
    """Compute a deterministic SHA-256 hex digest of a JSON-serializable payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_event_hash(
    event_id: str,
    timestamp: datetime,
    actor: str,
    event_type: AuditEventType | str,
    execution_id: str,
    payload_hash: str,
    previous_hash: str,
) -> str:
    """Compute the SHA-256 hash linking an audit event to its predecessor."""
    ev_type = event_type.value if isinstance(event_type, AuditEventType) else str(event_type)
    canonical_record = {
        "event_id": event_id,
        "timestamp": timestamp.isoformat(),
        "actor": actor,
        "event_type": ev_type,
        "execution_id": execution_id,
        "payload_hash": payload_hash,
        "previous_hash": previous_hash,
    }
    encoded = json.dumps(canonical_record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def get_last_hash(file: str | Path) -> str:
    """Return the event_hash of the last line in file, or GENESIS_HASH if empty/missing."""
    path = Path(file)
    if not path.exists():
        return GENESIS_HASH
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return GENESIS_HASH
    last = json.loads(lines[-1])
    return str(last.get("event_hash", GENESIS_HASH))


def build_event(
    actor: str,
    event_type: AuditEventType,
    execution_id: str,
    payload: Any,
    file: str | Path | None = None,
) -> AuditEvent:
    """Construct a properly hash-chained AuditEvent ready for logging."""
    target_file = str(file) if file is not None else _ACTIVE_AUDIT_LOG_PATH
    event_id = str(uuid4())
    timestamp = datetime.now(timezone.utc)
    payload_hash = compute_payload_hash(payload)
    previous_hash = get_last_hash(target_file)
    event_hash = compute_event_hash(
        event_id=event_id,
        timestamp=timestamp,
        actor=actor,
        event_type=event_type,
        execution_id=execution_id,
        payload_hash=payload_hash,
        previous_hash=previous_hash,
    )
    return AuditEvent(
        event_id=event_id,
        timestamp=timestamp,
        actor=actor,
        event_type=event_type,
        execution_id=execution_id,
        payload_hash=payload_hash,
        previous_hash=previous_hash,
        event_hash=event_hash,
    )


def log(event: AuditEvent, file: str | None = None) -> None:
    """Append a structured, hash-chained audit event to the audit log."""
    target = Path(file if file is not None else _ACTIVE_AUDIT_LOG_PATH)
    target.parent.mkdir(parents=True, exist_ok=True)
    record = event.model_dump(mode="json")
    with target.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")


def verify(file: str) -> bool:
    """Verify SHA-256 hash-chain integrity of the given audit log file. Returns False on tampering."""
    path = Path(file)
    if not path.exists():
        return False

    raw_lines = path.read_text(encoding="utf-8").splitlines()
    lines = [ln.strip() for ln in raw_lines if ln.strip()]
    if not lines:
        return True

    expected_prev = GENESIS_HASH
    for line in lines:
        try:
            data = json.loads(line)
            event = AuditEvent.model_validate(data)
        except Exception:
            return False

        if event.previous_hash != expected_prev:
            return False

        recomputed = compute_event_hash(
            event_id=event.event_id,
            timestamp=event.timestamp,
            actor=event.actor,
            event_type=event.event_type,
            execution_id=event.execution_id,
            payload_hash=event.payload_hash,
            previous_hash=event.previous_hash,
        )
        if event.event_hash != recomputed:
            return False

        expected_prev = event.event_hash

    return True
