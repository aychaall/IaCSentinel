import json
from pathlib import Path
import pytest

from src.iacsentinel.contracts import (
    Abstention,
    Finding,
    PatchProposal,
    ReviewDecision,
    SecurityAssessment,
)

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


def test_fixtures_readme_exists():
    readme = FIXTURES_DIR / "README.md"
    assert readme.exists()
    content = readme.read_text(encoding="utf-8")
    assert "Rule Catalog Mapping" in content
    assert "Member Owner" in content


@pytest.mark.parametrize(
    "rule_num",
    [f"R-{i:02d}" for i in range(1, 11)],
)
def test_terraform_fixtures_exist(rule_num):
    rule_dir = FIXTURES_DIR / "terraform" / rule_num
    assert rule_dir.is_dir(), f"Missing terraform fixture directory for {rule_num}"
    
    vuln_file = rule_dir / "vulnerable.tf"
    safe_file = rule_dir / "safe.tf"
    
    assert vuln_file.exists(), f"Missing vulnerable.tf for {rule_num}"
    assert safe_file.exists(), f"Missing safe.tf for {rule_num}"
    
    assert len(vuln_file.read_text(encoding="utf-8").strip()) > 0
    assert len(safe_file.read_text(encoding="utf-8").strip()) > 0


@pytest.mark.parametrize(
    "rule_num",
    [f"R-{i:02d}" for i in range(1, 11)],
)
def test_finding_fixtures_validate(rule_num):
    finding_file = FIXTURES_DIR / "findings" / f"{rule_num}.json"
    assert finding_file.exists(), f"Missing finding fixture for {rule_num}"
    
    raw_data = json.loads(finding_file.read_text(encoding="utf-8"))
    finding = Finding.model_validate(raw_data)
    
    assert finding.finding_id == f"F-{rule_num}"
    assert finding.tool == "Checkov"
    assert finding.severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    assert len(finding.line_range) == 2
    assert finding.line_range[0] <= finding.line_range[1]
    assert finding.resource_address
    assert finding.scanner_version


def test_agent_output_fixtures_validate():
    outputs_dir = FIXTURES_DIR / "agent_outputs"
    
    # 1. SecurityAssessment
    sa_file = outputs_dir / "security_assessment.json"
    assert sa_file.exists()
    sa_data = json.loads(sa_file.read_text(encoding="utf-8"))
    sa = SecurityAssessment.model_validate(sa_data)
    assert sa.finding_id
    assert sa.applicability
    assert sa.recommendation
    
    # 2. PatchProposal
    pp_file = outputs_dir / "patch_proposal.json"
    assert pp_file.exists()
    pp_data = json.loads(pp_file.read_text(encoding="utf-8"))
    pp = PatchProposal.model_validate(pp_data)
    assert pp.proposal_id
    assert pp.target_path
    assert pp.unified_diff
    
    # 3. ReviewDecision
    rd_file = outputs_dir / "review_decision.json"
    assert rd_file.exists()
    rd_data = json.loads(rd_file.read_text(encoding="utf-8"))
    rd = ReviewDecision.model_validate(rd_data)
    assert rd.proposal_id
    assert rd.verdict
    
    # 4. Abstention
    ab_file = outputs_dir / "abstention.json"
    assert ab_file.exists()
    ab_data = json.loads(ab_file.read_text(encoding="utf-8"))
    ab = Abstention.model_validate(ab_data)
    assert ab.reason
    assert len(ab.missing_information) > 0
