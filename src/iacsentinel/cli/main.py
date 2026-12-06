"""Typer CLI entry point for IaCSentinel."""

from __future__ import annotations

import json
from pathlib import Path

import typer
import yaml

from iacsentinel import audit
from iacsentinel.contracts import IaCSentinelError, PipelineConfig
from iacsentinel.orchestration import run_pipeline
from iacsentinel.reporting import report
from iacsentinel.scanners import scan

app = typer.Typer(name="iacsentinel", help="Intent-Aware, Governed Multi-Agent Terraform Remediation")


def _load_config(config_path: str) -> tuple[PipelineConfig, dict]:
    p = Path(config_path)
    if not p.exists():
        return PipelineConfig(model_id="qwen2.5-coder:7b", scanner_tools=["checkov", "trivy"]), {}
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    cfg = PipelineConfig(
        model_id=raw.get("model_id", "qwen2.5-coder:7b"),
        scanner_tools=raw.get("scanner_tools", ["checkov", "trivy"]),
        timeout_seconds=int(raw.get("timeout_seconds", 120)),
        max_revision_attempts=int(raw.get("max_revision_attempts", 2)),
        verification_enabled=bool(raw.get("verification_enabled", True)),
        report_format=raw.get("report_format", "markdown"),
    )
    return cfg, raw


@app.command("scan")
def cmd_scan(
    path: str = typer.Argument(..., help="Path to Terraform file or directory"),
    tools: str = typer.Option("checkov,trivy", help="Comma-separated scanner tools"),
    output: str | None = typer.Option(None, "--output", "-o", help="Optional JSON output path"),
) -> None:
    """Scan a Terraform repository and print normalized findings."""
    selected = [t.strip() for t in tools.split(",") if t.strip()]
    try:
        findings = scan(path, tools=selected)
    except IaCSentinelError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    payload = json.dumps([f.model_dump() for f in findings], indent=2)
    if output:
        Path(output).write_text(payload, encoding="utf-8")
        typer.echo(f"Wrote {len(findings)} findings to {output}")
    else:
        typer.echo(payload)


@app.command("run")
def cmd_run(
    path: str = typer.Argument(..., help="Path to Terraform repository"),
    config: str = typer.Option("configs/default.yaml", "--config", "-c", help="Pipeline config YAML"),
    contract: str | None = typer.Option(None, "--contract", help="IntentContract YAML path"),
    audit_log: str | None = typer.Option(None, "--audit-log", help="Audit JSONL output path"),
    output: str | None = typer.Option(None, "--output", "-o", help="Markdown report output path"),
    scan_only: bool = typer.Option(False, "--scan-only", help="Run scanners only without LLM remediation"),
    no_verify: bool = typer.Option(False, "--no-verify", help="Disable isolated verification step"),
) -> None:
    """Run the end-to-end IaCSentinel pipeline."""
    cfg, raw = _load_config(config)
    if no_verify:
        cfg.verification_enabled = False

    contract_path = contract or raw.get("intent_contract_path", "contracts/examples/example.intent.yaml")
    audit_path = audit_log or raw.get("audit_log_path", "audit_log.jsonl")

    try:
        records = run_pipeline(
            path=path,
            config=cfg,
            contract_path=contract_path,
            audit_log_path=audit_path,
            scan_only=scan_only,
        )
    except IaCSentinelError as exc:
        typer.echo(f"Pipeline error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    md = report(records)
    if output:
        Path(output).write_text(md, encoding="utf-8")
        typer.echo(f"Report written to {output}")
    else:
        typer.echo(md)


@app.command("verify-audit")
def cmd_verify_audit(
    file: str = typer.Argument("audit_log.jsonl", help="Path to audit JSONL file"),
) -> None:
    """Verify SHA-256 hash-chain integrity of an audit log file."""
    ok = audit.verify(file)
    if ok:
        typer.echo(f"Audit log verified OK: {file}")
        raise typer.Exit(code=0)
    typer.echo(f"Audit log integrity FAILED: {file}", err=True)
    raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
