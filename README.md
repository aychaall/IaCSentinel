# IaCGuard

IaCGuard is a Terraform security remediation tool for AWS. It scans your Terraform files with **Checkov**, checks fixes against your project's `IntentContract`, and verifies every change before you apply it.

## How it works

1. **Scan**: Checkov finds AWS security issues in your Terraform code.
2. **Agents (via Ollama)**: Three local agents (`analyst`, `remediator`, and `reviewer`) run through **Ollama** (default model `qwen2.5-coder:7b` at `http://localhost:11434`) to assess each finding, propose a minimal diff, and review it. Secrets are redacted before any text is sent to the model.
3. **Gate & Verify**: A deterministic patch gate blocks unsafe edits (like deleting resources or changing providers), and verification checks HCL parsing, `terraform fmt`, `terraform validate`, and a Checkov rescan.
4. **Report & Audit**: Outputs a Markdown report and a tamper-evident JSONL audit log (and can optionally open a GitHub PR for human review).

## Setup

On Windows, run the setup script to create `.venv` and install dependencies and tools:

```powershell
.\setup_dev.ps1
```

Or install Python dependencies manually (Python 3.11+):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
```

Make sure **Ollama** is installed and running (`ollama pull qwen2.5-coder:7b`). You can change the model or settings in `configs/default.yaml` or set `OLLAMA_BASE_URL` if Ollama runs on a different host.

## Usage

### PowerShell launcher

```powershell
.\iacguard.ps1 path\to\terraform-repo
.\iacguard.ps1 path\to\terraform-repo -ScanOnly
.\iacguard.ps1 path\to\terraform-repo -Repo owner/name
```

### CLI commands

Scan a file or directory:

```powershell
iacguard scan path\to\terraform-repo
```

Run the full remediation and verification pipeline:

```powershell
iacguard run path\to\terraform-repo --contract contracts\examples\example.intent.yaml
```

Verify an audit log:

```powershell
iacguard verify-audit audit_log.jsonl
```

Run the ground-truth benchmark:

```powershell
iacguard benchmark --split held_out --tools checkov
```

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```
