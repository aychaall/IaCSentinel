"""Optional GitHub branch/PR delivery strictly gated on CHECKS_PASSED (FR-23).

Never merges pull requests and never exposes credentials to agents or verification sandboxes.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

import requests

from iacsentinel.contracts import EvidenceRecord, IaCSentinelError, PatchProposal, PipelineStatus
from iacsentinel.patching import apply_unified_diff


@dataclass
class PRDeliveryResult:
    """Result of preparing a GitHub pull request."""

    created: bool
    branch_name: str
    pr_url: str | None = None
    reason: str = ""


def _push_verified_branch(
    repo_path: str,
    repo_slug: str,
    branch_name: str,
    base_branch: str,
    proposals: list[PatchProposal],
    gh_token: str,
) -> None:
    """Apply verified patches in a clean temporary clone, commit, and push branch_name."""
    with tempfile.TemporaryDirectory(prefix="iacsentinel_pr_") as tmp_dir:
        clone_dir = Path(tmp_dir) / "repo"
        shutil.copytree(
            repo_path,
            clone_dir,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns(".terraform", ".venv", "__pycache__"),
        )
        subprocess.run(["git", "checkout", "-B", branch_name], cwd=clone_dir, check=True, capture_output=True)

        applied = 0
        for prop in proposals:
            target = clone_dir / prop.target_path
            if not target.exists():
                continue
            try:
                patched = apply_unified_diff(target.read_text(encoding="utf-8"), prop.unified_diff)
                target.write_text(patched, encoding="utf-8")
                applied += 1
            except Exception:
                # Skip overlapping/conflicting secondary diff if an earlier patch already modified the same region.
                continue

        if applied == 0:
            raise IaCSentinelError("No verified patches could be applied to the delivery branch.")

        subprocess.run(["git", "add", "-A"], cwd=clone_dir, check=True, capture_output=True)
        subprocess.run(
            ["git", "commit", "-m", "fix(iacsentinel): apply verified Terraform security remediations"],
            cwd=clone_dir,
            check=True,
            capture_output=True,
        )
        remote_url = f"https://x-access-token:{gh_token}@github.com/{repo_slug}.git"
        proc = subprocess.run(
            ["git", "push", "--force", remote_url, f"{branch_name}:{branch_name}"],
            cwd=clone_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise IaCSentinelError(f"Failed to push branch '{branch_name}' to GitHub: {proc.stderr.strip()}")


def prepare_pull_request(
    repo: str,
    branch_name: str,
    base_branch: str,
    title: str,
    body: str,
    evidence: list[EvidenceRecord],
    token: str | None = None,
    repo_path: str | None = None,
    proposals: list[PatchProposal] | None = None,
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

    if repo_path and proposals:
        _push_verified_branch(
            repo_path=repo_path,
            repo_slug=repo,
            branch_name=branch_name,
            base_branch=base_branch,
            proposals=proposals,
            gh_token=gh_token,
        )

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
