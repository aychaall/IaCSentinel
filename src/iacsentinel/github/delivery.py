"""Optional GitHub branch/PR delivery strictly gated on CHECKS_PASSED (FR-23).

Never merges pull requests and never exposes credentials to agents or verification sandboxes.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

import requests

from iacsentinel.contracts import EvidenceRecord, IaCSentinelError, PipelineStatus


@dataclass
class PRDeliveryResult:
    """Result of preparing a GitHub pull request."""

    created: bool
    branch_name: str
    pr_url: str | None = None
    reason: str = ""


def prepare_pull_request(
    repo: str,
    branch_name: str,
    base_branch: str,
    title: str,
    body: str,
    evidence: list[EvidenceRecord],
    token: str | None = None,
) -> PRDeliveryResult:
    """Create a GitHub PR if at least one finding reached CHECKS_PASSED. Never auto-merges."""
    passed_count = sum(1 for rec in evidence if rec.final_status == PipelineStatus.CHECKS_PASSED)
    if passed_count == 0:
        return PRDeliveryResult(
            created=False,
            branch_name=branch_name,
            reason="PR creation blocked: no findings reached CHECKS_PASSED.",
        )

    gh_token = token or os.environ.get("IACSENTINEL_GITHUB_TOKEN")
    if not gh_token:
        raise IaCSentinelError("GitHub token not configured (set IACSENTINEL_GITHUB_TOKEN).")

    api_url = f"https://api.github.com/repos/{repo}/pulls"
    headers = {
        "Authorization": f"Bearer {gh_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    payload = {
        "title": title,
        "head": branch_name,
        "base": base_branch,
        "body": body + "\n\n> Human review and merge required. IaCSentinel never auto-merges.",
    }
    resp = requests.post(api_url, headers=headers, json=payload, timeout=30)
    if resp.status_code not in (200, 201):
        raise IaCSentinelError(f"GitHub PR creation failed ({resp.status_code}): {resp.text}")

    data = resp.json()
    return PRDeliveryResult(
        created=True,
        branch_name=branch_name,
        pr_url=data.get("html_url"),
        reason="Pull request created for human review.",
    )
