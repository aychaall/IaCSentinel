from pathlib import Path
import re
import pytest

DOCS_PATH = Path(__file__).resolve().parents[2] / "docs" / "SHARED_INTERFACES.md"


def test_shared_interfaces_doc_exists():
    assert DOCS_PATH.exists(), "docs/SHARED_INTERFACES.md must exist"


def test_shared_interfaces_contains_agreed_signatures():
    content = DOCS_PATH.read_text(encoding="utf-8")

    # Member A signatures
    assert "def scan(path: str) -> list[Finding]:" in content
    assert "def load_contract(path: str) -> IntentContract:" in content
    assert "def get_recipe(rule_key: str) -> RuleRecipe:" in content
    assert "def redact(text: str) -> str:" in content
    assert "def run_analyst(" in content
    assert "SecurityAssessment | Abstention" in content

    # Member B signatures
    assert "def run_remediator(" in content
    assert "PatchProposal | Abstention" in content
    assert "def gate(" in content
    assert "-> GateResult:" in content
    assert "def verify(" in content
    assert "-> VerificationReport:" in content
    assert "def sanitize_feedback(" in content

    # Member C signatures
    assert "def llm_call(" in content
    assert "def run_reviewer(" in content
    assert "-> ReviewDecision:" in content
    assert "def run_pipeline(" in content
    assert "-> list[EvidenceRecord]:" in content
    assert "def log(event: AuditEvent) -> None:" in content
    assert "def verify(file: str) -> bool:" in content
    assert "def report(evidence: list[EvidenceRecord]) -> str:" in content


def test_shared_interfaces_contains_all_module_ownership():
    content = DOCS_PATH.read_text(encoding="utf-8")

    # Member A
    assert "scanners/" in content
    assert "normalization/" in content
    assert "ingestion/" in content
    assert "policy/" in content
    assert "redaction/" in content
    assert "agents/analyst/" in content

    # Member B
    assert "agents/remediator/" in content
    assert "patching/" in content
    assert "verification/" in content

    # Member C
    assert "agents/reviewer/" in content
    assert "orchestration/" in content
    assert "audit/" in content
    assert "reporting/" in content
    assert "llm/" in content


def test_shared_interfaces_contains_mandatory_security_rules():
    content = DOCS_PATH.read_text(encoding="utf-8")

    assert "terraform apply" in content
    assert "terraform destroy" in content
    assert "disposable" in content.lower() or "isolated" in content.lower()
    assert "hash chain" in content.lower() or "hash-chain" in content.lower()
