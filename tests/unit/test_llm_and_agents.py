"""Unit tests for LLM adapter and Analyst/Remediator/Reviewer agents."""

import json
from unittest.mock import MagicMock, patch

import pytest
import requests

from iacsentinel.agents.analyst import run_analyst
from iacsentinel.agents.remediator import run_remediator
from iacsentinel.agents.reviewer import run_reviewer
from iacsentinel.contracts import (
    Abstention,
    Applicability,
    Finding,
    ModelCallError,
    PatchProposal,
    ReviewDecision,
    ReviewVerdict,
    SecurityAssessment,
)
from iacsentinel.ingestion import extract_resource_context, get_recipe, load_contract
from iacsentinel.llm import get_last_outbound_payload, llm_call


def _mock_ollama_response(content_dict: dict):
    resp = MagicMock()
    resp.raise_for_status.return_value = None
    resp.json.return_value = {
        "message": {"content": json.dumps(content_dict)},
        "prompt_eval_count": 100,
        "eval_count": 50,
    }
    return resp


def test_llm_call_redacts_canary_before_sending():
    mock_resp = _mock_ollama_response(
        {
            "finding_id": "f-1",
            "applicability": "APPLICABLE",
            "evidence_refs": ["f-1"],
            "impact": "Public bucket",
            "assumptions": [],
            "required_constraints": [],
            "missing_information": [],
            "recommendation": "Add block",
        }
    )
    with patch("iacsentinel.llm.client.requests.post", return_value=mock_resp):
        result = llm_call(
            role="analyst",
            system="sys",
            payload={"secret": "IAC_SENTINEL_CANARY_XYZ"},
            schema=SecurityAssessment,
        )
    assert result["finding_id"] == "f-1"
    outbound = get_last_outbound_payload()
    assert outbound is not None
    assert "IAC_SENTINEL_CANARY_XYZ" not in json.dumps(outbound)


def test_llm_call_raises_model_call_error_on_timeout_and_invalid_schema():
    with patch("iacsentinel.llm.client.requests.post", side_effect=requests.Timeout("timed out")):
        with pytest.raises(ModelCallError):
            llm_call("analyst", "sys", {"a": 1}, SecurityAssessment)

    bad_resp = _mock_ollama_response({"bad_field": "missing_required"})
    with patch("iacsentinel.llm.client.requests.post", return_value=bad_resp):
        with pytest.raises(ModelCallError):
            llm_call("analyst", "sys", {"a": 1}, SecurityAssessment)


def test_agents_end_to_end_with_mocked_llm():
    contract = load_contract("contracts/examples/example.intent.yaml")
    recipe = get_recipe("R-01")
    ctx = extract_resource_context("fixtures/terraform/vulnerable", "R-01.tf", "aws_s3_bucket.demo_bucket")
    finding = Finding(
        finding_id="f-r01",
        tool="checkov",
        rule_id="CKV_AWS_54",
        severity="HIGH",
        file="R-01.tf",
        line_range=(1, 4),
        resource_address="aws_s3_bucket.demo_bucket",
        title="S3 public access",
        evidence="Missing public access block",
        scanner_version="3.4.11",
    )

    analyst_out = {
        "finding_id": "f-r01",
        "applicability": "APPLICABLE",
        "evidence_refs": ["f-r01"],
        "impact": "Bucket may allow public policies",
        "assumptions": [],
        "required_constraints": ["preserve_resource_identity=true"],
        "missing_information": [],
        "recommendation": "Add aws_s3_bucket_public_access_block",
    }
    remediator_out = {
        "proposal_id": "p-r01",
        "finding_id": "f-r01",
        "target_path": "R-01.tf",
        "target_resource": "aws_s3_bucket.demo_bucket",
        "unified_diff": "--- a/R-01.tf\n+++ b/R-01.tf\n@@ -1,1 +1,2 @@\n # tf\n+# patched\n",
        "rationale": "Add public access block",
        "assumptions": [],
        "touched_resources": ["aws_s3_bucket.demo_bucket"],
    }
    reviewer_out = {
        "proposal_id": "p-r01",
        "verdict": "APPROVED",
        "issues": [],
        "evidence_refs": ["f-r01"],
        "required_revision": [],
        "missing_information": [],
    }

    with patch("iacsentinel.agents.analyst.agent.llm_call", return_value=analyst_out):
        assessment = run_analyst(finding, ctx, recipe, contract)
    assert isinstance(assessment, SecurityAssessment)
    assert assessment.applicability == Applicability.APPLICABLE

    with patch("iacsentinel.agents.remediator.agent.llm_call", return_value=remediator_out):
        proposal = run_remediator(assessment, ctx.code_snippet, recipe, contract)
    assert isinstance(proposal, PatchProposal)

    with patch("iacsentinel.agents.reviewer.agent.llm_call", return_value=reviewer_out):
        decision = run_reviewer(ctx.code_snippet, finding, assessment, contract, proposal, recipe)
    assert isinstance(decision, ReviewDecision)
    assert decision.verdict == ReviewVerdict.APPROVED


def test_analyst_abstains_on_r04_without_approved_cidr():
    contract = load_contract("contracts/examples/example.intent.yaml")
    recipe = get_recipe("R-04")
    ctx = extract_resource_context("fixtures/terraform/vulnerable", "R-04.tf", "aws_security_group.demo_sg")
    finding = Finding(
        finding_id="f-r04",
        tool="checkov",
        rule_id="CKV_AWS_24",
        severity="HIGH",
        file="R-04.tf",
        line_range=(1, 10),
        resource_address="aws_security_group.demo_sg",
        title="SSH open",
        evidence="0.0.0.0/0",
        scanner_version="3.4.11",
    )
    res = run_analyst(finding, ctx, recipe, contract)
    assert isinstance(res, Abstention)
    assert any("approved_cidr_ranges" in m for m in res.missing_information)
