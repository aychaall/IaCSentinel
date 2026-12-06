"""Markdown evidence report generator."""

from __future__ import annotations

from collections import Counter

from iacsentinel.contracts import EvidenceRecord
from iacsentinel.redaction import redact


def report(evidence: list[EvidenceRecord]) -> str:
    """Format evidence records into a human-readable Markdown report."""
    lines: list[str] = [
        "# IaCSentinel Remediation Evidence Report",
        "",
    ]

    if not evidence:
        lines.append("No findings were processed in this execution.")
        return "\n".join(lines) + "\n"

    execution_id = evidence[0].execution_id
    model_id = evidence[0].model_id
    contract_hash = evidence[0].contract_hash
    status_counts = Counter(rec.final_status.value for rec in evidence)

    lines.extend([
        f"- **Execution ID:** `{execution_id}`",
        f"- **Model ID:** `{model_id}`",
        f"- **Contract Hash:** `{contract_hash}`",
        f"- **Total Findings Processed:** {len(evidence)}",
        "",
        "## Summary by Status",
        "",
        "| Status | Count |",
        "|---|---|",
    ])
    for status, count in sorted(status_counts.items()):
        lines.append(f"| `{status}` | {count} |")

    lines.extend(["", "## Detailed Findings", ""])

    for rec in evidence:
        lines.extend([
            f"### Finding `{rec.finding_id}` — `{rec.final_status.value}`",
            "",
            f"- **Prompt Templates:** {', '.join(rec.prompt_template_ids) if rec.prompt_template_ids else 'None'}",
            f"- **Proposal Hash:** `{rec.proposal_hash or 'N/A'}`",
        ])

        if rec.abstentions:
            lines.append("- **Abstentions:**")
            for abst in rec.abstentions:
                missing = ", ".join(abst.missing_information) if abst.missing_information else "None"
                lines.append(f"  - Reason: {redact(abst.reason)} (Missing: {redact(missing)})")

        if rec.review:
            lines.append(f"- **Reviewer Verdict:** `{rec.review.verdict.value}`")
            if rec.review.issues:
                lines.append(f"  - Issues: {'; '.join(redact(i) for i in rec.review.issues)}")

        if rec.verification:
            checks_str = ", ".join(c.value for c in rec.verification.checks) if rec.verification.checks else "None"
            lines.append(f"- **Verification Status:** `{rec.verification.status.value}` (Checks: {checks_str})")
            if rec.verification.invariants:
                lines.append(f"  - Invariants: {'; '.join(redact(inv) for inv in rec.verification.invariants)}")
            if rec.verification.limitations:
                lines.append(f"  - Limitations: {'; '.join(redact(lim) for lim in rec.verification.limitations)}")

        lines.append("")

    return "\n".join(lines)
