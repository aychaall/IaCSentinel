"""Terraform repository discovery and HCL2 ResourceContext extraction."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import hcl2

from iacsentinel.contracts import ResourceContext

EXCLUDED_DIRS = {".terraform", ".git", "__pycache__", ".venv", "node_modules"}
EXCLUDED_SUFFIXES = (".tfstate", ".tfstate.backup", ".backup", ".pem", ".key", ".p12")
EXCLUDED_FILENAMES = {".env", ".env.local", "credentials", "terraform.tfvars"}


def discover_tf_files(repo_path: str) -> list[Path]:
    """Discover .tf files under repo_path while excluding state, backup, and credential files."""
    root = Path(repo_path)
    if not root.exists():
        return []
    if root.is_file():
        return [root] if root.suffix == ".tf" else []

    discovered: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS and not d.startswith("."))
        for fname in sorted(filenames):
            if fname in EXCLUDED_FILENAMES or fname.endswith(EXCLUDED_SUFFIXES):
                continue
            if fname.endswith(".tf"):
                discovered.append(Path(dirpath) / fname)
    return discovered


def _parse_hcl_file(tf_path: Path) -> dict[str, Any]:
    try:
        with tf_path.open("r", encoding="utf-8") as fh:
            data = hcl2.load(fh)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def extract_resource_context(
    repo_path: str,
    file_path: str,
    resource_address: str,
) -> ResourceContext:
    """Extract ResourceContext (snippet, attributes, related resources) for a Terraform resource."""
    root = Path(repo_path)
    candidate = Path(file_path)
    if not candidate.is_absolute():
        candidate = (root / file_path) if root.is_dir() else root

    parts = resource_address.split(".", 1)
    res_type = parts[0] if parts else "unknown"
    res_name = parts[1] if len(parts) > 1 else ""

    code_snippet = ""
    if candidate.exists() and candidate.is_file():
        code_snippet = candidate.read_text(encoding="utf-8")

    attributes: dict[str, Any] = {}
    related_resources: list[str] = []

    if candidate.exists() and candidate.is_file():
        parsed = _parse_hcl_file(candidate)
        for res_block in parsed.get("resource", []):
            if not isinstance(res_block, dict):
                continue
            for rtype, instances in res_block.items():
                if not isinstance(instances, dict):
                    continue
                for rname, attrs in instances.items():
                    addr = f"{rtype}.{rname}"
                    if rtype == res_type and (not res_name or rname == res_name):
                        if isinstance(attrs, dict):
                            attributes = attrs
                    else:
                        related_resources.append(addr)

    return ResourceContext(
        resource_address=resource_address,
        resource_type=res_type,
        file_path=file_path,
        code_snippet=code_snippet,
        attributes=attributes,
        related_resources=related_resources,
    )
