"""Audit logging package for IaCSentinel."""

from .logger import (
    DEFAULT_AUDIT_LOG_PATH,
    GENESIS_HASH,
    build_event,
    compute_event_hash,
    compute_payload_hash,
    get_audit_log_path,
    get_last_hash,
    log,
    set_audit_log_path,
    verify,
)

__all__ = [
    "GENESIS_HASH",
    "DEFAULT_AUDIT_LOG_PATH",
    "set_audit_log_path",
    "get_audit_log_path",
    "compute_payload_hash",
    "compute_event_hash",
    "get_last_hash",
    "build_event",
    "log",
    "verify",
]
