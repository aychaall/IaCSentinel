<#
.SYNOPSIS
    Automated developer environment setup for IaCSentinel (Windows PowerShell).
.DESCRIPTION
    Sets up Python .venv, installs requirements.txt and Checkov, checks or downloads
    Terraform CLI, Trivy, Gitleaks, and Ollama into .tools/bin (without admin rights),
    optionally pulls the default Ollama model, and runs pytest verification.
.PARAMETER SkipModelPull
    Skip running `ollama pull qwen2.5-coder:7b`.
.PARAMETER ForceDownloadTools
    Download pinned CLI binaries into .tools/bin even if already present on PATH.
#>
param(
    [switch]$SkipModelPull,
    [switch]$ForceDownloadTools
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

$ToolsBin = Join-Path $RepoRoot ".tools\bin"
$TempDownload = Join-Path $RepoRoot ".tools\tmp"

$TerraformVersion = "1.17.2"
$TrivyVersion = "0.76.2"
$GitleaksVersion = "8.24.2"
$DefaultOllamaModel = "qwen2.5-coder:7b"

function Write-Step {
    param([string]$Message)
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Ensure-Dir {
    param([string]$Path)
    if (-not (Test-Path $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
}

function Download-And-ExtractZip {
    param(
        [string]$Url,
        [string]$ZipName,
        [string]$ExeName,
        [string]$TargetDir
    )
    Ensure-Dir $TempDownload
    Ensure-Dir $TargetDir
    $ZipPath = Join-Path $TempDownload $ZipName
    $ExtractDir = Join-Path $TempDownload ([System.IO.Path]::GetFileNameWithoutExtension($ZipName))

    Write-Host "Downloading $Url ..."
    Invoke-WebRequest -Uri $Url -OutFile $ZipPath -UseBasicParsing

    if (Test-Path $ExtractDir) {
        Remove-Item $ExtractDir -Recurse -Force
    }
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force

    $FoundExe = Get-ChildItem -Path $ExtractDir -Recurse -Filter $ExeName | Select-Object -First 1
    if (-not $FoundExe) {
        throw "Could not find $ExeName inside $ZipName"
    }
    Copy-Item -Path $FoundExe.FullName -Destination (Join-Path $TargetDir $ExeName) -Force
    Write-Host "Installed $ExeName -> $(Join-Path $TargetDir $ExeName)" -ForegroundColor Green
}

# 1. Python & Virtual Environment
Write-Step "Checking Python and setting up .venv"
$PythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $PythonCmd) {
    throw "Python is not installed or not on PATH. Please install Python 3.11+ (3.13 recommended)."
}
& python --version

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Host "Creating virtual environment at .venv ..."
    & python -m venv .venv
}

Write-Host "Installing Python dependencies from requirements.txt ..."
& $VenvPython -m pip install --upgrade pip --quiet
& $VenvPython -m pip install -r requirements.txt --quiet

# Install Checkov if not already present in .venv
$HasCheckov = & $VenvPython -c "import importlib.util; print(importlib.util.find_spec('checkov') is not None)"
if ($HasCheckov -ne "True") {
    Write-Host "Installing checkov in .venv ..."
    & $VenvPython -m pip install checkov --quiet
}

# 2. Terraform CLI
Write-Step "Checking Terraform CLI"
$TfCmd = Get-Command terraform -ErrorAction SilentlyContinue
if ($ForceDownloadTools -or (-not $TfCmd -and -not (Test-Path (Join-Path $ToolsBin "terraform.exe")))) {
    $TfUrl = "https://releases.hashicorp.com/terraform/${TerraformVersion}/terraform_${TerraformVersion}_windows_amd64.zip"
    Download-And-ExtractZip -Url $TfUrl -ZipName "terraform_${TerraformVersion}.zip" -ExeName "terraform.exe" -TargetDir $ToolsBin
} else {
    Write-Host "Terraform already available." -ForegroundColor Green
}

# 3. Trivy CLI
Write-Step "Checking Trivy CLI"
$TrivyCmd = Get-Command trivy -ErrorAction SilentlyContinue
if ($ForceDownloadTools -or (-not $TrivyCmd -and -not (Test-Path (Join-Path $ToolsBin "trivy.exe")))) {
    $TrivyUrl = "https://github.com/aquasecurity/trivy/releases/download/v${TrivyVersion}/trivy_${TrivyVersion}_windows-64bit.zip"
    Download-And-ExtractZip -Url $TrivyUrl -ZipName "trivy_${TrivyVersion}.zip" -ExeName "trivy.exe" -TargetDir $ToolsBin
} else {
    Write-Host "Trivy already available." -ForegroundColor Green
}

# 4. Gitleaks CLI
Write-Step "Checking Gitleaks CLI"
$GitleaksCmd = Get-Command gitleaks -ErrorAction SilentlyContinue
if ($ForceDownloadTools -or (-not $GitleaksCmd -and -not (Test-Path (Join-Path $ToolsBin "gitleaks.exe")))) {
    $GlUrl = "https://github.com/gitleaks/gitleaks/releases/download/v${GitleaksVersion}/gitleaks_${GitleaksVersion}_windows_x64.zip"
    Download-And-ExtractZip -Url $GlUrl -ZipName "gitleaks_${GitleaksVersion}.zip" -ExeName "gitleaks.exe" -TargetDir $ToolsBin
} else {
    Write-Host "Gitleaks already available." -ForegroundColor Green
}

# Add .tools/bin to PATH if used
if (Test-Path $ToolsBin) {
    if ($env:PATH -notlike "*$ToolsBin*") {
        $env:PATH = "$ToolsBin;$env:PATH"
    }
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($UserPath -notlike "*$ToolsBin*") {
        [Environment]::SetEnvironmentVariable("Path", "$ToolsBin;$UserPath", "User")
        Write-Host "Added $ToolsBin to User PATH." -ForegroundColor Yellow
    }
}

# Clean up temporary downloaded zips
if (Test-Path $TempDownload) {
    Remove-Item $TempDownload -Recurse -Force -ErrorAction SilentlyContinue
}

# 5. Ollama & Local Model
Write-Step "Checking Ollama"
$OllamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
if (-not $OllamaCmd) {
    $WingetCmd = Get-Command winget -ErrorAction SilentlyContinue
    if ($WingetCmd) {
        Write-Host "Ollama not found. Installing via winget ..."
        & winget install --id Ollama.Ollama -e --accept-package-agreements --accept-source-agreements
    } else {
        Write-Warning "Ollama not found. Download from: https://ollama.com/download/windows"
    }
} else {
    Write-Host "Ollama already available." -ForegroundColor Green
}

if (-not $SkipModelPull) {
    $OllamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
    if ($OllamaCmd) {
        Write-Host "Ensuring local model '$DefaultOllamaModel' is pulled ..."
        & ollama pull $DefaultOllamaModel
    }
} else {
    Write-Host "Skipping Ollama model pull (-SkipModelPull)." -ForegroundColor Yellow
}

# 6. Verification & Tool Versions
Write-Step "Verifying tool versions and running pytest"
Write-Host ("Python:    " + (& $VenvPython --version))
if (Get-Command terraform -ErrorAction SilentlyContinue) { Write-Host ("Terraform: " + ((& terraform version | Select-Object -First 1))) }
if (Get-Command trivy -ErrorAction SilentlyContinue)     { Write-Host ("Trivy:     " + ((& trivy --version | Select-Object -First 1))) }
if (Get-Command gitleaks -ErrorAction SilentlyContinue)  { Write-Host ("Gitleaks:  " + (& gitleaks version)) }
if (Get-Command ollama -ErrorAction SilentlyContinue)    { Write-Host ("Ollama:    " + (& ollama --version)) }

& $VenvPython -m pytest
if ($LASTEXITCODE -ne 0) {
    throw "pytest failed with exit code $LASTEXITCODE"
}

Write-Host "`nSetup complete! Activate venv with: .\.venv\Scripts\Activate.ps1" -ForegroundColor Green
