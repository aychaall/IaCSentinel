# IaCSentinel

**An Intent-Aware, Governed Multi-Agent DevSecOps System for Terraform Security Remediation**

> **Central Design Principle:** *AI proposes; deterministic controls enforce; humans decide.*

IaCSentinel is a local-first prototype that scans Terraform (`.tf`) configurations for AWS security misconfigurations across 10 curated control categories (`R-01`–`R-10`), evaluates applicability against a developer-supplied **Intent Contract**, proposes minimal unified-diff patches, critiques them independently, verifies them in a disposable workspace, and records hash-chained audit evidence.

---

## Current Project Status

The **Shared Foundation** is complete, frozen, and verified (**90 passing tests**, 100% coverage on `src/iacsentinel/contracts/`). Members A, B, and C can develop their vertical slices simultaneously on separate branches.

| Component | Status | Location |
|---|---|---|
| Shared Pydantic contracts, enums & exceptions | Frozen & 100% tested | [src/iacsentinel/contracts/](src/iacsentinel/contracts/) |
| Shared interface & ownership specification | Frozen | [docs/SHARED_INTERFACES.md](docs/SHARED_INTERFACES.md) |
| Example Intent Contract & default config | Ready | [contracts/examples/example.intent.yaml](contracts/examples/example.intent.yaml), [configs/default.yaml](configs/default.yaml) |
| Curated test fixtures (`R-01`–`R-10` + edge cases) | Ready & validated | [fixtures/](fixtures/) ([fixtures/README.md](fixtures/README.md)) |
| Enriched AWS Terraform benchmark corpus (118 records) | Ready & indexed | [benchmark/](benchmark/) ([benchmark/README.md](benchmark/README.md)) |
| Automated Windows developer setup script | Ready & tested | [setup_dev.ps1](setup_dev.ps1) |
| Member A / B / C agent & pipeline implementations | In progress (stubs) | `src/iacsentinel/*` |

---

## Quick Start (Windows PowerShell)

Run the automated setup script to create `.venv`, install Python dependencies (including Checkov), check or download **Terraform CLI**, **Trivy**, and **Gitleaks**, verify **Ollama**, pull `qwen2.5-coder:7b`, and run `pytest`:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup_dev.ps1
```

*(Pass `-SkipModelPull` to skip downloading the Ollama model during initial setup.)*

Activate the virtual environment and run tests anytime:

```powershell
.\.venv\Scripts\Activate.ps1
.\.venv\Scripts\python -m pytest
.\.venv\Scripts\python -m pip check
```

---

## Repository Layout

```text
IaCSentinel/
├── benchmark/                  # 3-stage dataset pipeline, TerraGoat, harvested corpus & JSONL index
├── configs/default.yaml        # Default PipelineConfig runtime settings
├── contracts/examples/         # Canonical example.intent.yaml
├── docs/                       # SHARED_INTERFACES.md & environment notes
├── fixtures/                   # Vulnerable, secure, edge-case .tf files & JSON schema fixtures
├── rules/aws/                  # Versioned RuleRecipe YAML placeholders (Member A/B/C)
├── src/iacsentinel/
│   ├── contracts/              # Frozen shared models, enums, exceptions
│   ├── ingestion/              # Member A: intake, contracts, recipes
│   ├── scanners/               # Member A: Checkov & Trivy runners
│   ├── normalization/          # Member A: finding normalization & deduplication
│   ├── policy/                 # Member A: intent policy rules
│   ├── redaction/              # Member A: Gitleaks & secret redaction
│   ├── agents/
│   │   ├── analyst/            # Member A: Security Analyst agent
│   │   ├── remediator/         # Member B: Remediation Engineer agent
│   │   └── reviewer/           # Member C: Security Reviewer agent
│   ├── patching/               # Member B: unified-diff validation & deterministic gate
│   ├── verification/           # Member B: disposable workspace verification & sanitizer
│   ├── llm/                    # Member C: local Ollama JSON-Schema adapter
│   ├── orchestration/          # Member C: LangGraph pipeline & bounded retries
│   ├── audit/                  # Member C: SHA-256 hash-chained JSONL audit log
│   ├── reporting/              # Member C: Markdown evidence reports
│   └── cli/                    # CLI entry point
├── tests/                      # contracts/, unit/, integration/, adversarial/, conftest.py
├── setup_dev.ps1               # Automated Windows developer setup
├── requirements.txt
└── pytest.ini
```

---

## Supported AWS Rules (`R-01`–`R-10`)

| Rule | Control Category | Owner |
|---|---|---|
| **R-01** | S3 public access controls | Member A |
| **R-02** | S3 encryption policy | Member A |
| **R-03** | S3 versioning | Member A |
| **R-04** | SSH/RDP exposure | Member B |
| **R-05** | RDS public accessibility | Member B |
| **R-06** | RDS storage encryption | Member C |
| **R-07** | EBS volume encryption | Member C |
| **R-08** | EC2 IMDSv2 | Member B |
| **R-09** | IAM wildcard permissions | Member C |
| **R-10** | KMS rotation | Member A |

---

## Mandatory Security & Safety Invariants

1. **No State-Changing Terraform Commands:** Never execute `terraform apply`, `terraform destroy`, or `terraform import`.
2. **Disposable Verification:** All patches are applied and verified in isolated temporary copies; source repositories remain untouched.
3. **Abstain Over Inventing:** Unknown operational context (e.g. approved CIDRs, KMS keys) triggers `NEEDS_CONTEXT` or `UNSAFE_TO_AUTOMATE`.
4. **Secret Privacy:** Secrets and canaries are redacted before any LLM call and excluded from logs/reports.
5. **Tamper-Evident Audit:** Pipeline transitions record SHA-256 hash-chained JSONL events verifiable via `audit.verify()`.
