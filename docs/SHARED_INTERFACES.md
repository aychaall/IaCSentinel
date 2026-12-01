# IaCSentinel — Shared Interfaces Specification

**Version:** 1.0  
**Status:** Shared Foundation Frozen Baseline  
**Purpose:** Define the module responsibilities, public function signatures, data exchange contracts, and integration rules for all three team members to work independently without interface conflicts.

---

## 1. Purpose of the Shared Foundation

IaCSentinel is an intent-aware, governed multi-agent DevSecOps system for Terraform security remediation. The system comprises three logical AI agent roles and one deterministic orchestrator:
1. **Security Analyst (Member A):** Evaluates security findings, extracts context, checks applicability against intent contracts, and abstains when context is missing.
2. **Remediation Engineer (Member B):** Generates minimal, scoped unified-diff patches respecting operational constraints and resource preservation.
3. **Security Reviewer (Member C):** Independently critiques proposed patches against evidence and intent before mechanical verification.
4. **Deterministic Orchestrator (Member C):** Controls pipeline transitions, enforces patch gates, runs isolated verification, manages hash-chained audit logs, and produces final reports.

The shared foundation provides centralized Pydantic data models, enumerations, exception hierarchies, interface signatures, test fixtures, and validation contracts so that each member can implement their vertical slice without blocking others or changing shared interfaces.

---

## 2. Public Contract Package Structure

The public contracts package is located at `src/iacsentinel/contracts/`. All members must import shared objects from this package.

```text
src/iacsentinel/contracts/
├── __init__.py      # Public exports for all models, enums, and exceptions
├── enums.py         # Authoritative enumerations (PipelineStatus, CheckResult, etc.)
├── models.py        # Authoritative Pydantic models (Finding, IntentContract, etc.)
└── exceptions.py    # Authoritative exception hierarchy (IaCSentinelError, etc.)
```

### Import Conventions

Always import directly from `iacsentinel.contracts`:

```python
from iacsentinel.contracts import (
    Finding,
    RuleRecipe,
    IntentContract,
    ResourceContext,
    PipelineConfig,
    SecurityAssessment,
    PatchProposal,
    ReviewDecision,
    GateResult,
    VerificationReport,
    EvidenceRecord,
    AuditEvent,
    Abstention,
    PipelineStatus,
    CheckResult,
    Applicability,
    ReviewVerdict,
    AuditEventType,
    IaCSentinelError,
    ScannerError,
    ContractValidationError,
    UnsupportedRuleError,
    ModelCallError,
    PatchValidationError,
    VerificationError,
    AuditIntegrityError,
)
```

Never duplicate model or enum definitions inside member-specific modules.

---

## 3. Architecture and Module Ownership

The repository structure preserves strict member ownership boundaries:

```text
src/iacsentinel/
├── contracts/        # Shared foundation (frozen)
├── ingestion/        # Member A: repository intake & contract loading
├── scanners/         # Member A: Checkov and Trivy integrations
├── normalization/    # Member A: finding normalization and deduplication
├── policy/           # Member A: intent contract policy rules & checks
├── redaction/        # Member A: sensitive-data redaction
├── agents/
│   ├── analyst/      # Member A: Security Analyst agent
│   ├── remediator/   # Member B: Remediation Engineer agent
│   └── reviewer/     # Member C: Security Reviewer agent
├── patching/         # Member B: unified-diff validation & deterministic gate
├── verification/     # Member B: isolated sandbox verification & rescan
├── llm/              # Member C: local LLM provider adapter
├── orchestration/    # Member C: LangGraph deterministic pipeline
├── audit/            # Member C: hash-chained JSONL audit logging & verifier
├── reporting/        # Member C: Markdown evidence report generation
└── cli/              # Shared / Member C: CLI entry point
```

### Member Ownership Matrix

| Member | Primary Ownership Directories | Responsibilities | Rule Recipe Ownership |
|---|---|---|---|
| **Member A** (Security Analyst) | `ingestion/`, `scanners/`, `normalization/`, `policy/`, `redaction/`, `agents/analyst/`, `contracts/examples/` | Terraform intake, scanner execution, finding normalization/deduplication, contract loading, sensitive-data redaction, analyst agent, applicability decisions, missing context abstention | R-01, R-02, R-03, R-10 (S3 public access, S3 encryption, S3 versioning, KMS rotation) |
| **Member B** (Remediation Engineer) | `agents/remediator/`, `patching/`, `verification/` | Remediation proposal generation, unified diff validation, patch scope and allow-list enforcement, resource preservation, deletion rejection, disposable workspace verification, terraform fmt/validate, scanner rescan, feedback sanitization | R-04, R-05, R-08 (SSH/RDP exposure, RDS public accessibility, EC2 IMDSv2) |
| **Member C** (Security Reviewer & Orchestration) | `agents/reviewer/`, `orchestration/`, `audit/`, `reporting/`, `llm/`, `github/` (future), `tests/adversarial/`, `benchmark/` | Local LLM adapter, reviewer agent, pipeline orchestration, bounded retries (max 2), hash-chained audit logging and verification, evidence records, Markdown reporting, adversarial testing, benchmarks | R-06, R-07, R-09 (RDS encryption, EBS encryption, IAM wildcard permissions) |

---

## 4. Shared Models and Fields

All models are defined in `src/iacsentinel/contracts/models.py`.

### 4.1 Data Models Overview

| Model | Purpose | Key Fields |
|---|---|---|
| `Finding` | Normalized scanner finding with provenance | `finding_id`, `tool`, `rule_id`, `severity`, `file`, `line_range`, `resource_address`, `title`, `evidence`, `scanner_version` |
| `RuleRecipe` | 17-field versioned remediation recipe | `recipe_version`, `rule_key`, `scanner_ids`, `tested_versions`, `resource_types`, `vulnerable_fixture`, `safe_fixture`, `rationale`, `severity_source`, `applicability_conditions`, `known_false_positives`, `remediation_pattern`, `intent_constraints`, `resource_preservation_assertions`, `regression_tests`, `official_documentation_references`, `known_limitations` |
| `IntentContract` | Developer-defined security and operational constraints | `contract_version`, `project`, `security_requirements`, `operational_constraints`, `change_constraints`, `automation` |
| `ResourceContext` | Extracted resource snippet and AST metadata | `resource_address`, `resource_type`, `file_path`, `code_snippet`, `attributes`, `related_resources` |
| `PipelineConfig` | Execution configuration and limits | `model_id`, `scanner_tools`, `timeout_seconds` (default 120), `max_revision_attempts` (default 2), `verification_enabled`, `report_format` |
| `SecurityAssessment` | Analyst agent structured output | `finding_id`, `applicability`, `evidence_refs`, `impact`, `assumptions`, `required_constraints`, `missing_information`, `recommendation` |
| `PatchProposal` | Remediation engineer structured output | `proposal_id`, `finding_id`, `target_path`, `target_resource`, `unified_diff`, `rationale`, `assumptions`, `touched_resources`, `expected_effect` (optional) |
| `GateResult` | Deterministic safety gate evaluation | `proposal_id`, `status`, `checks` (dict of CheckResult), `reasons`, `missing_information` |
| `ReviewDecision` | Reviewer agent structured critique | `proposal_id`, `verdict`, `issues`, `evidence_refs`, `required_revision`, `missing_information`, `reviewer_confidence` (optional) |
| `VerificationReport` | Deterministic post-patch verification | `execution_id`, `checks` (list of CheckResult), `before_findings`, `after_findings`, `invariants`, `status`, `limitations` |
| `Abstention` | Structured record when automation must safely stop | `reason`, `missing_information`, `evidence_refs` |
| `EvidenceRecord` | Audit-grade traceability for one finding | `execution_id`, `finding_id`, `contract_hash`, `model_id`, `prompt_template_ids`, `proposal_hash` (optional), `review` (optional), `verification` (optional), `final_status`, `abstentions` |
| `AuditEvent` | Single entry in SHA-256 hash-chain | `event_id`, `timestamp`, `actor`, `event_type`, `execution_id`, `payload_hash`, `previous_hash`, `event_hash` |

---

## 5. Shared Enumerations

Defined in `src/iacsentinel/contracts/enums.py`:

### `PipelineStatus`
Overall pipeline outcome state:
- `CHECKS_PASSED`: All required checks passed successfully; patch is eligible for human review.
- `NEEDS_CONTEXT`: Required intent, variable, or environment information is missing; system safely abstains.
- `UNSAFE_TO_AUTOMATE`: No safe patch can be justified under constraints; stops automation.
- `REVISION_REQUIRED`: Actionable defect identified; retry budget permitting.
- `REJECTED`: Patch violates hard constraints, exceeds scope, or failed after retry budget.
- `NOT_RUN`: Stage or check was not executed.
- `SCAN_ONLY`: Scan completed without attempting remediation.

### `CheckResult`
Outcome for an individual verification check:
- `PASS`: Check was executed and succeeded.
- `FAIL`: Check was executed and failed.
- `NOT_RUN`: Check could not be executed (e.g. missing dependencies, offline sandbox). Never equate to `PASS`.

### `Applicability`
Analyst's evaluation of a finding against code and intent:
- `APPLICABLE`: Finding is confirmed and applicable.
- `NOT_APPLICABLE`: Finding does not apply under declared context.
- `NEEDS_CONTEXT`: Context is insufficient to determine applicability.
- `UNSUPPORTED`: Rule or resource type is not supported.

### `ReviewVerdict`
Reviewer's advisory assessment of a proposed patch:
- `APPROVED`: Patch appears safe and conforms to intent.
- `REJECTED`: Patch is dangerous, regressive, or violates constraints.
- `REVISION_REQUIRED`: Patch has actionable defects that may be corrected within retry budget.
- `NEEDS_CONTEXT`: Reviewer cannot evaluate patch without additional operational context.

### `AuditEventType`
Types of events recorded in the append-only audit trail:
`PIPELINE_STARTED`, `SCAN_COMPLETED`, `CONTRACT_LOADED`, `ANALYSIS_COMPLETED`, `REMEDIATION_PROPOSED`, `GATE_COMPLETED`, `REVIEW_COMPLETED`, `VERIFICATION_COMPLETED`, `ABSTENTION_RECORDED`, `PIPELINE_COMPLETED`, `PIPELINE_FAILED`.

---

## 6. Shared Exception Hierarchy

Defined in `src/iacsentinel/contracts/exceptions.py`. All project exceptions inherit from `IaCSentinelError`:

```text
IaCSentinelError (base)
├── ScannerError               # Scanner execution failure
├── ContractValidationError    # Invalid Intent Contract YAML or data
├── UnsupportedRuleError       # Unregistered or unsupported rule key
├── ModelCallError             # LLM provider error, timeout, or schema failure
├── PatchValidationError       # Invalid unified diff or gate violation
├── VerificationError          # Failure during isolated sandbox verification
└── AuditIntegrityError        # Hash-chain mismatch or tamper detection
```

---

## 7. Exact Public Function Signatures

These exact signatures represent the contract between members. All functions are synchronous in the baseline.

### 7.1 Member A — Scanning and Analysis

```python
# Location: scanners/
def scan(path: str) -> list[Finding]:
    """Execute configured scanners (Checkov, Trivy) on path and return normalized findings."""
    ...

# Location: ingestion/contracts.py
def load_contract(path: str) -> IntentContract:
    """Load and validate the developer's intent contract YAML. Raises ContractValidationError on error."""
    ...

# Location: ingestion/recipes.py
def get_recipe(rule_key: str) -> RuleRecipe:
    """Retrieve the versioned remediation recipe for rule_key. Raises UnsupportedRuleError if unsupported."""
    ...

# Location: redaction/
def redact(text: str) -> str:
    """Redact sensitive values, secrets, and canaries from text before sending to LLM."""
    ...

# Location: agents/analyst/
def run_analyst(
    finding: Finding,
    resource_ctx: ResourceContext,
    recipe: RuleRecipe,
    contract: IntentContract,
) -> SecurityAssessment | Abstention:
    """Analyze finding applicability and required constraints. Returns Abstention if context is missing."""
    ...
```

### 7.2 Member B — Remediation and Verification

```python
# Location: agents/remediator/
def run_remediator(
    assessment: SecurityAssessment,
    snippet: str,
    recipe: RuleRecipe,
    contract: IntentContract,
    feedback: str | None = None,
) -> PatchProposal | Abstention:
    """Generate a minimal unified-diff patch proposal. Returns Abstention if no safe patch is possible."""
    ...

# Location: patching/gate.py
def gate(
    proposal: PatchProposal,
    repo_path: str,
    contract: IntentContract,
) -> GateResult:
    """Enforce path allow-lists, diff limits, resource preservation, and deletion rejection deterministically."""
    ...

# Location: verification/
def verify(
    proposal: PatchProposal,
    repo_path: str,
    contract: IntentContract,
    before_findings: list[Finding],
) -> VerificationReport:
    """Apply patch to disposable copy, run HCL parsing, fmt, validate, assertions, and rescan."""
    ...

# Location: verification/
def sanitize_feedback(
    report_or_gate: VerificationReport | GateResult,
) -> str:
    """Sanitize error messages from gate or verification to feed back to Remediator for bounded retry."""
    ...
```

### 7.3 Member C — Review, Orchestration, Audit, and Reporting

```python
# Location: llm/
def llm_call(
    role: str,
    system: str,
    payload: dict,
    schema: type[BaseModel],
) -> dict:
    """Invoke local Ollama model with structured JSON Schema output and schema validation."""
    ...

# Location: agents/reviewer/
def run_reviewer(
    original_code: str,
    finding: Finding,
    assessment: SecurityAssessment,
    contract: IntentContract,
    proposal: PatchProposal,
    recipe: RuleRecipe,
) -> ReviewDecision:
    """Independently critique proposed patch against original code, finding, and intent."""
    ...

# Location: orchestration/
def run_pipeline(
    path: str,
    config: PipelineConfig,
) -> list[EvidenceRecord]:
    """Execute end-to-end multi-agent workflow over all findings, returning one EvidenceRecord per finding."""
    ...

# Location: audit/
def log(event: AuditEvent) -> None:
    """Append a structured, hash-chained audit event to the audit log."""
    ...

def verify(file: str) -> bool:
    """Verify SHA-256 hash-chain integrity of the given audit log file. Returns False on tampering."""
    ...

# Location: reporting/
def report(evidence: list[EvidenceRecord]) -> str:
    """Format evidence records into a human-readable Markdown report."""
    ...
```

---

## 8. Data Handoff and Pipeline Flow

```text
               +----------------------------------+
               |  load_contract() -> IntentContract|
               +-----------------+----------------+
                                 |
                                 v
               +-----------------+----------------+
               |      scan() -> list[Finding]     |
               +-----------------+----------------+
                                 |
                      (For each finding)
                                 |
                                 v
               +-----------------+----------------+
               | run_analyst()                    |
               +-----------------+----------------+
                        /                 \
            (Abstention)                   (SecurityAssessment)
                      |                             |
                      v                             v
               +---------------+           +--------+---------+
               | Stop / Record |           | run_remediator() |
               | EvidenceRecord|           +--------+---------+
               +---------------+                   /          \
                                       (Abstention)            (PatchProposal)
                                             |                        |
                                             v                        v
                                      +---------------+       +-------+-------+
                                      | Stop / Record |       | gate()        |
                                      +---------------+       +-------+-------+
                                                                 /         \
                                                           (FAIL)           (PASS)
                                                             |                 |
                                                             v                 v
                                                      +------+-----+    +------+-------+
                                                      | Stop/Retry |    |run_reviewer()|
                                                      +------------+    +------+-------+
                                                                               |
                                                                         (APPROVED)
                                                                               |
                                                                               v
                                                                        +------+-------+
                                                                        | verify()     |
                                                                        +------+-------+
                                                                               |
                                                                        +------+-------+
                                                                        |EvidenceRecord|
                                                                        +--------------+
```

---

## 9. Abstention and Error Semantics

1. **Unknown Information Stays Unknown:** Agents and deterministic checks must NEVER fabricate CIDRs, account configurations, KMS keys, or application requirements.
2. **Missing Context Triggers Abstention:** When required operational intent or environment context is missing, the agent returns an `Abstention` containing `reason`, `missing_information`, and `evidence_refs`.
3. **Pipeline Stops Safely:** The orchestrator records the `Abstention` into the `EvidenceRecord` and sets `final_status = PipelineStatus.NEEDS_CONTEXT` (or `UNSAFE_TO_AUTOMATE`).
4. **No Silent Success:** A missing tool, failed check, or unexecuted validation must be recorded as `NOT_RUN` or `FAIL`, never as `PASS`.

---

## 10. Evidence Record Lifecycle

Every finding processed by the pipeline produces exactly one `EvidenceRecord`:
- **Execution ID:** Shared UUID linking all events and agent calls for that run.
- **Finding ID:** The specific finding being addressed.
- **Early Termination Support:** When the pipeline stops early (e.g. analyst abstention, gate rejection), the subsequent fields (`proposal_hash`, `review`, `verification`) remain `None`, and the `abstentions` list records the specific reason.
- **Traceability:** Records `contract_hash`, `model_id`, `prompt_template_ids`, and `final_status`.

---

## 11. Example Intent Contract Location

The canonical example Intent Contract is located at:
`contracts/examples/example.intent.yaml`

It defines:
- `contract_version: "1.0"`
- `project: "iacsentinel-demo"`
- `security_requirements`: Per-resource-type requirements (e.g. `aws_s3_bucket` encryption and public access blocks).
- `operational_constraints`: Identity preservation and downtime policies.
- `change_constraints`: Forbidden operations (`delete_resource`, `modify_unrelated_resources`, `modify_provider_configuration`) and minimal patch rules.
- `automation`: Mode (`propose_only`), revision limits, and strict prohibitions (`allow_terraform_apply: false`, `allow_terraform_destroy: false`, `require_human_approval: true`).

---

## 12. Shared Fixture Conventions and Locations

Shared fixtures are organized in the top-level `fixtures/` directory (kept separate from `tests/`):

```text
fixtures/
├── README.md                   # Fixture documentation and rule catalog mapping
├── terraform/
│   ├── vulnerable/             # R-01.tf .. R-10.tf
│   ├── secure/                 # R-01.tf .. R-10.tf
│   └── edge_cases/             # Reserved for edge-case Terraform fixtures
├── findings/
│   ├── normalized/             # R-01.json .. R-10.json (Finding schema)
│   ├── checkov/                # Reserved for raw Checkov outputs
│   └── trivy/                  # Reserved for raw Trivy outputs
├── expected/
│   ├── assessments/            # security_assessment.json, abstention.json
│   ├── reviews/                # review_decision.json
│   └── verification/           # Reserved for verification report fixtures
├── patches/
│   ├── valid/                  # patch_proposal.json
│   ├── invalid/                # Reserved for gate-rejected patches
│   └── adversarial/            # Reserved for adversarial patches
└── secrets/                    # Reserved for synthetic secret-canary fixtures
```

---

## 13. Mandatory Security and Safety Invariants

Every member implementation must adhere to these hard invariants:

1. **Never Apply or Destroy:** Never execute `terraform apply`, `terraform destroy`, `terraform import`, or state-changing commands.
2. **Disposable Verification:** Verification must run in an isolated temporary copy; the original repository must never be modified by verification.
3. **Patch Scope:** Changes outside the authorized target resource, file deletions, or resource deletions must be deterministically rejected by the safety gate.
4. **Secret Privacy:** Canaries and detected secrets must be redacted before any model invocation. Secrets must never appear in ordinary logs, diffs, or reports.
5. **Least Privilege:** Agents have zero tool access to filesystem writes, network, GitHub, or shells.
6. **Audit Tamper-Evidence:** All state transitions write SHA-256 hash chain and hash-chained JSONL records. Tampering must be detected by `audit.verify()`.
7. **Human Approval Mandatory:** AI generates proposals; deterministic code validates; humans decide and merge.

---

## 14. Shared Foundation Freeze and Versioning Policy

With the completion and testing of this baseline:
1. **The Shared Foundation is Frozen:** The models in `contracts/models.py`, enums in `contracts/enums.py`, exceptions in `contracts/exceptions.py`, exports in `contracts/__init__.py`, and public interface signatures in this document are frozen.
2. **Coordination Rule:** Any proposed change to shared models, enum values, public function signatures, or fixture schemas requires explicit coordination and agreement among all three members (Members A, B, and C).
3. **Version Increment:** Any subsequent change must be accompanied by an update to this specification, a corresponding contract version increment, and regression tests.

**End of Shared Interfaces Specification.**
