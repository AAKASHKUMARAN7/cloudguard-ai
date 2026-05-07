# CloudGuard AI — Phase 3 Dashboard Startup
# Run from project root:  .\start_dashboard.ps1

$env:PATH = [System.Environment]::GetEnvironmentVariable("PATH","Machine") + ";" +
            [System.Environment]::GetEnvironmentVariable("PATH","User")

Write-Host ""
Write-Host "  ============================================================" -ForegroundColor Cyan
Write-Host "   CloudGuard AI - Starting ELK Stack + Grafana Dashboard" -ForegroundColor Cyan
Write-Host "  ============================================================" -ForegroundColor Cyan
Write-Host ""

# ── Check Docker is running ───────────────────────────────────────
Write-Host "[1/4] Checking Docker..." -ForegroundColor White
try {
    docker info | Out-Null
    Write-Host "  [OK] Docker is running" -ForegroundColor Green
} catch {
    Write-Host "  [ERROR] Docker Desktop is not running. Open Docker Desktop and try again." -ForegroundColor Red
    exit 1
}

# ── Start Docker Compose stack ────────────────────────────────────
Write-Host ""
Write-Host "[2/4] Starting ELK + Grafana stack (this takes ~90 seconds)..." -ForegroundColor White
docker compose up -d 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "  [ERROR] docker compose up failed." -ForegroundColor Red
    exit 1
}
Write-Host "  [OK] Containers starting..." -ForegroundColor Green

# ── Wait for Elasticsearch to be healthy ─────────────────────────
Write-Host ""
Write-Host "[3/4] Waiting for Elasticsearch to be ready..." -ForegroundColor White
$maxWait = 120
$waited  = 0
$ready   = $false

while ($waited -lt $maxWait) {
    try {
        $response = Invoke-RestMethod -Uri "http://localhost:9200/_cluster/health" -TimeoutSec 3 -ErrorAction Stop
        if ($response.status -eq "green" -or $response.status -eq "yellow") {
            $ready = $true
            break
        }
    } catch { }
    Write-Host "  Waiting... ($waited s)" -ForegroundColor DarkGray
    Start-Sleep -Seconds 10
    $waited += 10
}

if (-not $ready) {
    Write-Host "  [WARN] Elasticsearch took too long. It may still be starting." -ForegroundColor Yellow
    Write-Host "         Run  python main.py  again in 1 minute if no data appears." -ForegroundColor Yellow
} else {
    Write-Host "  [OK] Elasticsearch is healthy" -ForegroundColor Green
}

# ── Run CloudGuard AI to populate dashboard with data ────────────
Write-Host ""
Write-Host "[4/4] Running CloudGuard AI scan to populate dashboard..." -ForegroundColor White
$env:PYTHONIOENCODING = "utf-8"
python main.py
if ($LASTEXITCODE -ne 0) {
    Write-Host "  [WARN] Scan completed with warnings." -ForegroundColor Yellow
}

# ── Done ──────────────────────────────────────────────────────────
Write-Host ""
Write-Host "  ============================================================" -ForegroundColor Green
Write-Host "   Everything is running!" -ForegroundColor Green
Write-Host "  ============================================================" -ForegroundColor Green
Write-Host ""
Write-Host "  Grafana Dashboard : http://localhost:3000" -ForegroundColor Cyan
Write-Host "  Login             : admin / cloudguard" -ForegroundColor White
Write-Host "  Kibana            : http://localhost:5601" -ForegroundColor Cyan
Write-Host "  Elasticsearch     : http://localhost:9200" -ForegroundColor Cyan
Write-Host ""
Write-Host "  To stop all containers:  docker compose down" -ForegroundColor DarkGray
Write-Host "  To re-run scan only:     python main.py" -ForegroundColor DarkGray
Write-Host ""

# Open Grafana in browser
Start-Process "http://localhost:3000"
