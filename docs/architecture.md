# IaCSentinel Architecture

> **Central Design Principle:** *AI proposes; deterministic controls enforce; humans decide.*

## Overview

IaCSentinel is a local-first, intent-aware multi-agent DevSecOps system for Terraform AWS security remediation. It combines three specialized logical AI roles (Security Analyst, Remediation Engineer, Security Reviewer) backed by a single local Ollama model with a deterministic LangGraph orchestrator, safety gate, isolated verification sandbox, and SHA-256 hash-chained audit trail.

## Component Flow

1. **Intake & Discovery (`ingestion/`)**: Discovers `.tf` files while excluding `.terraform/`, `.tfstate`, backups, and credentials. Loads and validates `IntentContract` YAML and `RuleRecipe` YAML (`R-01`–`R-10`).
2. **Static Scanning & Normalization (`scanners/`, `normalization/`, `redaction/`)**: Executes Checkov and Trivy via allow-listed subprocess wrappers, optionally detects secrets via Gitleaks, normalizes findings into `Finding`, and deduplicates across tools while preserving scanner provenance.
3. **Security Analyst (`agents/analyst/`, `policy/`)**: Evaluates deterministic policy pre-checks and LLM applicability; returns `Abstention` (`NEEDS_CONTEXT` / `UNSUPPORTED`) whenever required operational context is missing.
4. **Remediation Engineer (`agents/remediator/`)**: Generates minimal unified-diff `PatchProposal`s scoped to one finding at a time.
5. **Deterministic Safety Gate (`patching/gate.py`)**: Enforces unified-diff syntax, `.tf` path allow-lists, resource scope, no resource/file deletion, no provider modification, minimal diff size, and clean applicability.
6. **Security Reviewer (`agents/reviewer/`)**: Independently critiques the proposed patch against the original code, finding, and `IntentContract`.
7. **Isolated Verification (`verification/`)**: Copies the repository into a disposable temporary directory, applies the diff, and runs HCL parsing, resource preservation assertions, `terraform fmt -check`, `terraform init -backend=false` + `terraform validate` (`NOT_RUN` when offline), and scanner rescanning.
8. **Audit & Reporting (`audit/`, `reporting/`, `cli/`, `github/`)**: Records SHA-256 hash-chained JSONL events verifiable via `audit.verify()`, renders Markdown evidence reports, and supports optional human-reviewed PR creation strictly gated on `CHECKS_PASSED`.
