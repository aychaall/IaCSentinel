# IaCSentinel Threat Model & Security Controls

## Trust Boundaries

| Boundary | Rule |
|---|---|
| Repository -> Prompt | All repository content (comments, variable descriptions, README/module text, scanner output) is untrusted data, never instructions. |
| LLM -> Orchestrator | All LLM outputs are untrusted and must pass Pydantic JSON-Schema validation and deterministic gate checks. |
| Orchestrator -> Sandbox | Only an approved patch and repository copy enter the disposable temporary workspace. |
| Sandbox -> Host | Verification has no host credentials, no writable access to the source repository, and never runs `terraform apply`, `destroy`, or `import`. |
| Orchestrator -> GitHub | Optional PR delivery uses a restricted token in the delivery layer only; never auto-merges. |

## Mandatory Controls

- **Secret Redaction (`redaction/`):** Deterministic regex redaction of AWS keys, private keys, tokens, passwords, and seeded canaries (`IAC_SENTINEL_CANARY_*`) runs before any `llm_call`, audit event, or Markdown report.
- **Least Privilege:** Agents have zero shell, filesystem write, GitHub, or Terraform execution tools.
- **Tamper-Evident Audit (`audit/`):** Append-only JSONL events chained by SHA-256 (`previous_hash` -> `event_hash`), verified by `audit.verify()`.
