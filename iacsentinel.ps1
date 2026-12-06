<#
.SYNOPSIS
    One-command launcher for IaCSentinel.
.EXAMPLE
    .\iacsentinel.ps1 C:\path\to\my-tf-repo
    .\iacsentinel.ps1 C:\path\to\my-tf-repo -Repo owner/name
    .\iacsentinel.ps1 C:\path\to\my-tf-repo -ScanOnly
#>
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$RepoPath,

    [string]$Repo = "",
    [switch]$ScanOnly,
    [string]$OutputDir = ".iacsentinel_out"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Python = Join-Path $Root ".venv\Scripts\python.exe"

if (-not (Test-Path $Python)) {
    Write-Error "Virtual environment not found. Run setup_dev.ps1 first."
    exit 1
}

# Ensure Ollama is running if LLM remediation is enabled
if (-not $ScanOnly) {
    try {
        $null = Invoke-RestMethod -Uri "http://localhost:11434/api/tags" -TimeoutSec 2
    } catch {
        Write-Host "Starting Ollama in background..." -ForegroundColor Yellow
        Start-Process -FilePath "ollama" -ArgumentList "serve" -WindowStyle Hidden
        Start-Sleep -Seconds 3
    }
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$ReportPath = Join-Path $OutputDir "report.md"
$AuditPath = Join-Path $OutputDir "audit_log.jsonl"

$env:PYTHONPATH = Join-Path $Root "src"

$ArgsList = @(
    "-m", "iacsentinel.cli.main", "run", $RepoPath,
    "--output", $ReportPath,
    "--audit-log", $AuditPath
)
if ($ScanOnly) { $ArgsList += "--scan-only" }
if ($Repo) { $ArgsList += @("--create-pr", "--repo", $Repo) }

& $Python @ArgsList
$ExitCode = $LASTEXITCODE

Write-Host ""
Write-Host "Artifacts saved in $OutputDir`:" -ForegroundColor Cyan
Write-Host "  Report: $ReportPath"
Write-Host "  Audit : $AuditPath"

exit $ExitCode
