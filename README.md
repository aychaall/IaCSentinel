# IaCSentinel

Intent-aware, governed multi-agent security remediation for Terraform (AWS). It scans Terraform code with Checkov and Trivy, validates proposed fixes against an `IntentContract` and deterministic patch gate, verifies changes in isolation, and writes a tamper-evident audit log and report.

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

## Usage

### PowerShell launcher

```powershell
.\iacsentinel.ps1 path\to\terraform-repo
.\iacsentinel.ps1 path\to\terraform-repo -ScanOnly
.\iacsentinel.ps1 path\to\terraform-repo -Repo owner/name
```

### CLI commands

Scan a file or directory:

```powershell
iacsentinel scan path\to\terraform-repo
```

Run the full remediation and verification pipeline:

```powershell
iacsentinel run path\to\terraform-repo --contract contracts\examples\example.intent.yaml
```

Verify an audit log:

```powershell
iacsentinel verify-audit audit_log.jsonl
```

Run the ground-truth benchmark:

```powershell
iacsentinel benchmark --split held_out --tools trivy
```

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```
