# CloudGuard AI — Phase 2 AWS Deployment Script
# Run from project root:  .\deploy_phase2.ps1

$ErrorActionPreference = "Stop"

# Reload PATH so terraform/aws are found if installed this session
$env:PATH = [System.Environment]::GetEnvironmentVariable("PATH","Machine") + ";" +
            [System.Environment]::GetEnvironmentVariable("PATH","User")

Write-Host ""
Write-Host "  ============================================================" -ForegroundColor Cyan
Write-Host "   CloudGuard AI - Phase 2 AWS Deployment" -ForegroundColor Cyan
Write-Host "  ============================================================" -ForegroundColor Cyan
Write-Host ""

# ── Pre-flight checks ─────────────────────────────────────────────
Write-Host "[1/5] Checking prerequisites..." -ForegroundColor White

if (-not (Get-Command aws -ErrorAction SilentlyContinue)) {
    Write-Host "  [ERROR] AWS CLI not found. Run: winget install Amazon.AWSCLI" -ForegroundColor Red
    exit 1
}
if (-not (Get-Command terraform -ErrorAction SilentlyContinue)) {
    Write-Host "  [ERROR] Terraform not found. Download from terraform.io and add to PATH." -ForegroundColor Red
    exit 1
}

Write-Host "  [OK] AWS CLI found" -ForegroundColor Green
Write-Host "  [OK] Terraform found" -ForegroundColor Green

# Verify AWS credentials
try {
    $identity = aws sts get-caller-identity --output json | ConvertFrom-Json
    Write-Host "  [OK] AWS credentials valid (Account: $($identity.Account))" -ForegroundColor Green
} catch {
    Write-Host "  [ERROR] AWS credentials not configured. Run: aws configure" -ForegroundColor Red
    exit 1
}

# ── Terraform init ────────────────────────────────────────────────
Write-Host ""
Write-Host "[2/5] Initialising Terraform..." -ForegroundColor White
Set-Location terraform
terraform init
if ($LASTEXITCODE -ne 0) { Write-Host "[ERROR] terraform init failed" -ForegroundColor Red; exit 1 }

# ── Terraform plan ────────────────────────────────────────────────
Write-Host ""
Write-Host "[3/5] Planning infrastructure changes..." -ForegroundColor White
terraform plan -out=tfplan
if ($LASTEXITCODE -ne 0) { Write-Host "[ERROR] terraform plan failed" -ForegroundColor Red; exit 1 }

# ── Confirm before apply ──────────────────────────────────────────
Write-Host ""
Write-Host "Resources to be created:" -ForegroundColor Yellow
Write-Host "  - S3 bucket          (CloudTrail log storage)"
Write-Host "  - CloudTrail trail   (records every AWS API call)"
Write-Host "  - GuardDuty detector (AWS native threat detection - 30-day free trial)"
Write-Host "  - Lambda function    (real-time anomaly alerter)"
Write-Host "  - IAM role + policy  (Lambda permissions)"
Write-Host ""
$confirm = Read-Host "Apply these changes? (yes/no)"
if ($confirm -ne "yes") {
    Write-Host "Aborted." -ForegroundColor Yellow
    Set-Location ..
    exit 0
}

# ── Terraform apply ───────────────────────────────────────────────
Write-Host ""
Write-Host "[4/5] Deploying to AWS..." -ForegroundColor White
terraform apply tfplan
if ($LASTEXITCODE -ne 0) { Write-Host "[ERROR] terraform apply failed" -ForegroundColor Red; exit 1 }

# ── Extract outputs and write .env ────────────────────────────────
Write-Host ""
Write-Host "[5/5] Writing outputs to .env..." -ForegroundColor White

$outputs = terraform output -json | ConvertFrom-Json

$bucket      = $outputs.cloudtrail_bucket_name.value
$detectorId  = $outputs.guardduty_detector_id.value
$region      = $outputs.aws_region.value
$lambdaName  = $outputs.lambda_function_name.value

Set-Location ..

# Read existing .env (or start fresh from example)
if (Test-Path ".env") {
    $envContent = Get-Content ".env" -Raw
} elseif (Test-Path ".env.example") {
    $envContent = Get-Content ".env.example" -Raw
} else {
    $envContent = ""
}

# Update or append each key
function Set-EnvVar($content, $key, $value) {
    if ($content -match "(?m)^$key=.*$") {
        return $content -replace "(?m)^$key=.*$", "$key=$value"
    } else {
        return $content.TrimEnd() + "`n$key=$value`n"
    }
}

$envContent = Set-EnvVar $envContent "S3_BUCKET_NAME"        $bucket
$envContent = Set-EnvVar $envContent "GUARDDUTY_DETECTOR_ID" $detectorId
$envContent = Set-EnvVar $envContent "AWS_REGION"            $region

$envContent | Out-File ".env" -Encoding utf8

Write-Host ""
Write-Host "  ============================================================" -ForegroundColor Green
Write-Host "   Deployment complete!" -ForegroundColor Green
Write-Host "  ============================================================" -ForegroundColor Green
Write-Host ""
Write-Host "  S3 Bucket   : $bucket" -ForegroundColor White
Write-Host "  GuardDuty   : $detectorId" -ForegroundColor White
Write-Host "  Lambda      : $lambdaName" -ForegroundColor White
Write-Host "  Region      : $region" -ForegroundColor White
Write-Host ""
Write-Host "  NOTE: CloudTrail takes ~5-15 minutes to deliver first logs." -ForegroundColor Yellow
Write-Host "        Lambda triggers automatically on every new log file."  -ForegroundColor Yellow
Write-Host ""
Write-Host "  Run the full scan now:" -ForegroundColor Cyan
Write-Host "    python main.py --aws" -ForegroundColor Cyan
Write-Host ""
