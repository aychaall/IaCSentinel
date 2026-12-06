"""Deterministic intent-contract policy evaluation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from iacsentinel.contracts import Finding, IntentContract, ResourceContext, RuleRecipe


@dataclass
class PolicyEvaluation:
    """Result of deterministic policy pre-checks before/around LLM analysis."""

    missing_information: list[str] = field(default_factory=list)
    not_applicable_reason: str | None = None
    required_constraints: list[str] = field(default_factory=list)


def _get_nested(mapping: dict[str, Any], *keys: str) -> Any:
    cur: Any = mapping
    for k in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


def evaluate_policy(
    finding: Finding,
    resource_ctx: ResourceContext,
    recipe: RuleRecipe,
    contract: IntentContract,
) -> PolicyEvaluation:
    """Evaluate deterministic applicability and missing-context rules for a finding."""
    missing: list[str] = []
    constraints: list[str] = list(recipe.intent_constraints)
    not_applicable_reason: str | None = None

    rule_key = recipe.rule_key.upper()
    sec_reqs = contract.security_requirements or {}
    op_reqs = contract.operational_constraints or {}

    if contract.operational_constraints.get("preserve_resource_identity"):
        constraints.append("preserve_resource_identity=true")
    for op in contract.change_constraints.get("forbidden_operations", []):
        constraints.append(f"forbidden_operation:{op}")

    if rule_key == "R-01":
        allowed = _get_nested(sec_reqs, "aws_s3_bucket", "public_access", "allowed")
        if allowed is True:
            not_applicable_reason = "IntentContract explicitly allows public_access on aws_s3_bucket."

    elif rule_key == "R-02":
        enc = _get_nested(sec_reqs, "aws_s3_bucket", "encryption") or {}
        if enc.get("required") is False:
            not_applicable_reason = "IntentContract does not require explicit S3 encryption."
        else:
            algos = enc.get("allowed_algorithms") or []
            if algos == ["aws:kms"] and not enc.get("kms_key_id") and not resource_ctx.attributes.get("kms_master_key_id"):
                missing.append("kms_key_id for required aws:kms encryption")

    elif rule_key == "R-03":
        ver = _get_nested(sec_reqs, "aws_s3_bucket", "versioning") or {}
        if ver.get("required") is False:
            not_applicable_reason = "IntentContract explicitly sets S3 versioning required=false."

    elif rule_key == "R-04":
        cidrs = (
            _get_nested(sec_reqs, "aws_security_group", "approved_cidr_ranges")
            or op_reqs.get("approved_cidr_ranges")
            or sec_reqs.get("approved_cidr_ranges")
        )
        if not cidrs:
            missing.append("approved_cidr_ranges for SSH/RDP ingress")

    elif rule_key == "R-05":
        rds_pub = _get_nested(sec_reqs, "aws_db_instance", "publicly_accessible")
        if rds_pub is True:
            not_applicable_reason = "IntentContract explicitly permits publicly_accessible RDS."

    elif rule_key == "R-09":
        iam_cfg = _get_nested(sec_reqs, "aws_iam_policy") or {}
        if not iam_cfg.get("approved_actions") and not iam_cfg.get("approved_resources"):
            missing.append("approved_actions and approved_resources for least-privilege IAM scoping")

    elif rule_key == "R-10":
        spec = str(resource_ctx.attributes.get("customer_master_key_spec", "SYMMETRIC_DEFAULT")).upper()
        origin = str(resource_ctx.attributes.get("origin", "AWS_KMS")).upper()
        if spec != "SYMMETRIC_DEFAULT" or origin != "AWS_KMS":
            not_applicable_reason = (
                f"KMS automatic rotation is unsupported for key_spec={spec}, origin={origin}."
            )

    return PolicyEvaluation(
        missing_information=missing,
        not_applicable_reason=not_applicable_reason,
        required_constraints=constraints,
    )
