# IaCSentinel — Shared Interfaces Specification

**Version:** 1.0  
**Status:** Shared foundation  
**Purpose:** Define the common interfaces, data contracts, responsibilities, and integration rules for all three team members.

---

## 1. General rules

1. All members must use the shared models and enums from `src/iacsentinel/contracts/`.
2. No member should independently redefine a shared model.
3. All function signatures must remain compatible with this document.
4. Functions must return structured data rather than unstructured dictionaries wherever a shared Pydantic model exists.
5. Missing information must be explicitly represented. Never invent infrastructure context.
6. An LLM response must be validated before being used by another module.
7. No infrastructure state-changing commands such as `terraform apply` or `terraform destroy` are permitted.
8. Every pipeline execution must produce traceable evidence, including executions that stop early.
9. All modules must use the shared exception hierarchy.
10. Changes to shared interfaces require coordination between all three members.

## 2. Shared package structure

```text
src/iacsentinel/
├── contracts/
│   ├── __init__.py
│   ├── enums.py
│   ├── models.py
│   └── exceptions.py
├── scanner/
├── analyst/
├── remediator/
├── gate/
├── verifier/
├── llm/
├── reviewer/
├── pipeline/
├── audit/
└── reporting/
```

The `contracts/` package is the source of truth for shared data structures.

## 3. Shared models

The following models are shared across the project:

| Model | Responsibility |
|---|---|
| Finding | Normalized scanner finding |
| RuleRecipe | Versioned security-rule remediation guidance |
| IntentContract | Developer-defined security and operational requirements |
| ResourceContext | Infrastructure resource context |
| PipelineConfig | Pipeline execution configuration |
| SecurityAssessment | Analyst's structured security assessment |
| PatchProposal | Proposed infrastructure modification |
| GateResult | Deterministic safety-gate result |
| ReviewDecision | Independent reviewer decision |
| VerificationReport | Verification results |
| Abstention | Structured explanation for stopping automation |
| EvidenceRecord | Traceable pipeline execution evidence |
| AuditEvent | Individual audit-chain event |

All model definitions must remain centralized in `contracts/models.py`.

## 4. Shared enums

| Enum | Purpose |
|---|---|
| PipelineStatus | Overall execution status |
| CheckResult | Individual check result |
| Applicability | Finding applicability |
| ReviewVerdict | Reviewer decision |
| AuditEventType | Audit event classification |

Use enum values rather than arbitrary strings when passing these statuses between modules.

## 5. Member A — Scanner and analysis

**Owned modules:** `scanner/`, `analyst/`

### 5.1 Scanner

```python
scan(path: str) -> list[Finding]
```

Responsibilities:
- Execute configured infrastructure security scanners.
- Normalize scanner output into `Finding`.
- Preserve file, line, rule, resource, severity, and evidence information.
- Identify scanner failures and unsupported results.
- Avoid modifying infrastructure files.

### 5.2 Intent contract loader

```python
load_contract(path: str) -> IntentContract
```

Responsibilities:
- Load the developer's intent contract.
- Validate its structure and required fields.
- Reject malformed contracts.
- Preserve unknown and unspecified requirements as unknown.

### 5.3 Recipe loader

```python
get_recipe(rule_key: str) -> RuleRecipe
```

Responsibilities:
- Retrieve the appropriate versioned remediation recipe.
- Validate the recipe before returning it.
- Reject unsupported or missing rules.

### 5.4 Redaction

```python
redact(text: str) -> str
```

Responsibilities:
- Remove or mask sensitive information.
- Prevent secrets and sensitive canaries from entering model payloads.
- Preserve useful technical context where possible.

### 5.5 Analyst

```python
run_analyst(
    finding: Finding,
    resource_ctx: ResourceContext,
    recipe: RuleRecipe,
    contract: IntentContract,
) -> SecurityAssessment | Abstention
```

Responsibilities:
- Determine whether a finding is applicable.
- Analyze evidence and infrastructure context.
- Identify assumptions and missing information.
- Produce a recommendation.
- Abstain when evidence is insufficient.

### Member A deliverables

- Scanner implementation.
- Finding normalization.
- Intent contract loader.
- Rule recipe loader.
- Redaction implementation.
- Analyst implementation.
- Unit tests for owned modules.

---

## 6. Member B — Remediation and safety

**Owned modules:** `remediator/`, `gate/`, `verifier/`

### 6.1 Remediator

```python
run_remediator(
    assessment: SecurityAssessment,
    snippet: str,
    recipe: RuleRecipe,
    contract: IntentContract,
    feedback: str | None = None,
) -> PatchProposal | Abstention
```

Responsibilities:
- Generate a proposed patch based on the assessment and recipe.
- Respect the developer's intent contract.
- Preserve existing resources and unrelated configuration.
- Return a structured proposal or abstention.
- Never apply changes directly to infrastructure.

### 6.2 Safety gate

```python
gate(
    proposal: PatchProposal,
    repo_path: str,
    contract: IntentContract,
) -> GateResult
```

Responsibilities:
- Validate proposed changes deterministically.
- Check forbidden changes and required constraints.
- Check resource preservation.
- Reject unsafe modifications.
- Return named checks and their results.

The gate must not rely solely on LLM judgment.

### 6.3 Verifier

```python
verify(
    proposal: PatchProposal,
    repo_path: str,
    contract: IntentContract,
    before_findings: list[Finding],
) -> VerificationReport
```

Responsibilities:
- Verify the proposed patch using safe, non-state-changing checks.
- Compare findings before and after the proposed change.
- Verify resource-preservation invariants.
- Record verification limitations.
- Never claim success when a check was not executed.

### 6.4 Feedback sanitizer

```python
sanitize_feedback(report_or_gate: VerificationReport | GateResult) -> str
```

Responsibilities:
- Convert gate and verification feedback into safe, concise revision guidance.
- Remove sensitive information.
- Preserve the technical information needed for a revision.

### Member B deliverables

- Remediator.
- Deterministic safety gate.
- Verifier.
- Feedback sanitizer.
- Unit tests for owned modules.

---

## 7. Member C — LLM, review and orchestration

**Owned modules:** `llm/`, `reviewer/`, `pipeline/`, `audit/`, `reporting/`

### 7.1 LLM adapter

```python
llm_call(
    role: str,
    system: str,
    payload: dict,
    schema: type[BaseModel],
) -> dict
```

Responsibilities:
- Communicate with the configured model.
- Use structured prompts and outputs.
- Validate model responses against the supplied Pydantic schema.
- Reject malformed output.
- Record model and prompt-template identifiers.
- Avoid exposing secrets or sensitive canaries.

The returned dictionary must be derived from a successfully validated model instance.

### 7.2 Reviewer

```python
run_reviewer(
    original_code: str,
    finding: Finding,
    assessment: SecurityAssessment,
    contract: IntentContract,
    proposal: PatchProposal,
    recipe: RuleRecipe,
) -> ReviewDecision
```

Responsibilities:
- Independently evaluate the proposed patch.
- Check correctness and alignment with the intent contract.
- Identify regressions and unsafe assumptions.
- Return an explicit review verdict.
- Abstain or request context when necessary.

### 7.3 Pipeline

```python
run_pipeline(
    path: str,
    config: PipelineConfig,
) -> list[EvidenceRecord]
```

Responsibilities:
- Coordinate the full execution workflow.
- Invoke the scanner, analyst, remediator, gate, reviewer, and verifier.
- Handle failures and abstentions.
- Preserve evidence for every processed finding.
- Record final statuses.
- Prevent unsafe proposals from progressing.

**Decision:** The pipeline returns a list because a repository scan can discover multiple findings. Each finding receives its own `EvidenceRecord`.

### 7.4 Audit

```python
audit.log(event: AuditEvent) -> None

audit.verify(file: str) -> bool
```

Responsibilities:
- Record pipeline events.
- Maintain a hash-linked event sequence.
- Detect modifications and reordering.
- Verify audit-chain integrity.

A valid hash chain detects certain forms of tampering; it does not by itself guarantee immutable storage.

### 7.5 Reporting

```python
report(evidence: list[EvidenceRecord]) -> str
```

Responsibilities:
- Generate a readable Markdown report.
- Present findings and final statuses.
- Include review and verification results when available.
- Explain abstentions and missing information.
- Clearly distinguish passed checks from checks not executed.

### Member C deliverables

- LLM adapter.
- Reviewer.
- Pipeline orchestration.
- Audit logger and verifier.
- Markdown reporting.
- Unit and integration tests.

---

## 8. Pipeline execution order

The intended workflow is:

1. Load the intent contract.
2. Scan the repository.
3. Normalize findings.
4. Extract resource context.
5. Load the corresponding rule recipe.
6. Analyze each finding.
7. Generate a patch proposal.
8. Run the deterministic safety gate.
9. Run independent review.
10. Verify the proposal.
11. Record evidence and audit events.
12. Generate the final report.

The pipeline must stop or abstain when required information is missing or a safety check fails.

Not every finding reaches every stage. Early termination must still produce traceable evidence.

## 9. Error handling

All modules must use the shared exceptions:

| Exception | Meaning |
|---|---|
| IaCSentinelError | Base project exception |
| ScannerError | Scanner execution failure |
| ContractValidationError | Invalid intent contract |
| UnsupportedRuleError | Unsupported security rule |
| ModelCallError | LLM call or output failure |
| PatchValidationError | Invalid or unsafe patch |
| VerificationError | Verification failure |
| AuditIntegrityError | Audit integrity failure |

Do not silently convert failures into successful results.

## 10. Integration rules

- Member A owns the scanner and analysis interfaces.
- Member B owns remediation, gate, and verification interfaces.
- Member C owns orchestration, review, LLM, audit, and reporting interfaces.
- Members may collaborate on integration but must not independently redefine shared models.
- Cross-module calls must use the signatures defined in this document.
- Each member must provide tests for their modules.
- Integration tests must verify the complete workflow.
- Shared-interface changes must be reflected in both the Python implementation and this document.

## 11. Completion criteria

The shared foundation is considered complete when:

- All shared models and enums are implemented.
- Shared exceptions are implemented.
- All contract tests pass.
- All interfaces in this document match the actual implementation.
- Dependencies are declared.
- All three members have access to the same Git commit.
- No conflicting model or function definitions exist.

---

**This document is the reference for implementation and integration.**