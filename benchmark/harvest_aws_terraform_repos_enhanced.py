"""Stage 1: Discover and harvest AWS Terraform repositories and CSV/HuggingFace sources.

Produces a structured repository & source catalog (`repo_catalog.json`) targeting
IaCSentinel's 10 AWS control categories (R-01 through R-10) for downstream
sparse cloning and scanner indexing.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

import requests

DEFAULT_SEED_REPOS: list[dict[str, Any]] = [
    {
        "name": "bridgecrewio/terragoat",
        "url": "https://github.com/bridgecrewio/terragoat.git",
        "subpaths": ["terraform/aws"],
        "description": "Vulnerable-by-design AWS Terraform training repository",
    },
    {
        "name": "ManassehV2/IaC_Violation_Detection",
        "url": "https://github.com/ManassehV2/IaC_Violation_Detection.git",
        "subpaths": ["dataset"],
        "description": "Labeled Terraform AWS violation CSV datasets",
    },
    {
        "name": "terraform-aws-modules/terraform-aws-kms",
        "url": "https://github.com/terraform-aws-modules/terraform-aws-kms.git",
        "subpaths": ["*.tf"],
        "description": "Official Terraform AWS KMS module (enriches R-10 KMS rotation & edge cases)",
    },
    {
        "name": "cloudposse/terraform-aws-kms-key",
        "url": "https://github.com/cloudposse/terraform-aws-kms-key.git",
        "subpaths": ["*.tf"],
        "description": "CloudPosse AWS KMS key module (enriches R-10)",
    },
    {
        "name": "terraform-aws-modules/terraform-aws-s3-bucket",
        "url": "https://github.com/terraform-aws-modules/terraform-aws-s3-bucket.git",
        "subpaths": ["*.tf"],
        "description": "Official Terraform AWS S3 module (enriches R-01, R-02, R-03)",
    },
    {
        "name": "terraform-aws-modules/terraform-aws-rds",
        "url": "https://github.com/terraform-aws-modules/terraform-aws-rds.git",
        "subpaths": ["*.tf"],
        "description": "Official Terraform AWS RDS module (enriches R-05, R-06)",
    },
    {
        "name": "terraform-aws-modules/terraform-aws-security-group",
        "url": "https://github.com/terraform-aws-modules/terraform-aws-security-group.git",
        "subpaths": ["*.tf"],
        "description": "Official Terraform AWS Security Group module (enriches R-04)",
    },
    {
        "name": "terraform-aws-modules/terraform-aws-ec2-instance",
        "url": "https://github.com/terraform-aws-modules/terraform-aws-ec2-instance.git",
        "subpaths": ["*.tf"],
        "description": "Official Terraform AWS EC2 instance module (enriches R-07, R-08)",
    },
    {
        "name": "RhinoSecurityLabs/cloudgoat",
        "url": "https://github.com/RhinoSecurityLabs/cloudgoat.git",
        "subpaths": ["*.tf"],
        "description": "Vulnerable AWS Terraform scenarios (enriches R-09 IAM & multi-resource cases)",
    },
]

AWS_RESOURCE_KEYWORDS = [
    "aws_s3_bucket",
    "aws_security_group",
    "aws_db_instance",
    "aws_ebs_volume",
    "aws_instance",
    "aws_iam_policy",
    "aws_kms_key",
]


def search_github_aws_tf_repos(
    query: str = "aws_s3_bucket language:HCL",
    max_results: int = 20,
    token: str | None = None,
    timeout: int = 20,
) -> list[dict[str, Any]]:
    """Query GitHub Search API for public Terraform repositories."""
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    resp = requests.get(
        "https://api.github.com/search/repositories",
        params={"q": query, "sort": "stars", "order": "desc", "per_page": min(max_results, 100)},
        headers=headers,
        timeout=timeout,
    )
    resp.raise_for_status()
    items = resp.json().get("items", [])

    results: list[dict[str, Any]] = []
    for item in items[:max_results]:
        results.append(
            {
                "name": item["full_name"],
                "url": item["clone_url"],
                "stars": item.get("stargazers_count", 0),
                "default_branch": item.get("default_branch", "main"),
                "subpaths": ["*.tf"],
                "description": item.get("description") or "",
            }
        )
    return results


def build_catalog(
    output_path: Path,
    search_github: bool = False,
    queries: list[str] | None = None,
    max_per_query: int = 10,
    hf_csv_urls: list[str] | None = None,
) -> dict[str, Any]:
    """Assemble and write the deduplicated repo/source catalog."""
    repos_by_name: dict[str, dict[str, Any]] = {
        r["name"]: r for r in DEFAULT_SEED_REPOS
    }

    if search_github:
        token = os.environ.get("GITHUB_TOKEN")
        for q in queries or [f"{kw} language:HCL" for kw in AWS_RESOURCE_KEYWORDS[:3]]:
            for repo in search_github_aws_tf_repos(q, max_results=max_per_query, token=token):
                repos_by_name.setdefault(repo["name"], repo)

    catalog = {
        "catalog_version": "1.0",
        "target_resources": AWS_RESOURCE_KEYWORDS,
        "repositories": list(repos_by_name.values()),
        "huggingface_csvs": hf_csv_urls or [],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(catalog, indent=2), encoding="utf-8")
    return catalog


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Stage 1: Harvest AWS Terraform repositories and dataset sources."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("benchmark/repo_catalog.json"),
        help="Path to write the repository catalog JSON",
    )
    parser.add_argument(
        "--search-github",
        action="store_true",
        help="Query GitHub Search API for additional public AWS Terraform repos",
    )
    parser.add_argument(
        "--max-per-query",
        type=int,
        default=10,
        help="Max repositories per GitHub search query",
    )
    parser.add_argument(
        "--hf-csv",
        action="append",
        default=[],
        help="Optional HuggingFace CSV dataset URL (repeatable)",
    )
    args = parser.parse_args()

    catalog = build_catalog(
        output_path=args.output,
        search_github=args.search_github,
        max_per_query=args.max_per_query,
        hf_csv_urls=args.hf_csv,
    )
    print(
        f"Catalog written to {args.output}: "
        f"{len(catalog['repositories'])} repos, {len(catalog['huggingface_csvs'])} HF CSVs"
    )


if __name__ == "__main__":
    main()
