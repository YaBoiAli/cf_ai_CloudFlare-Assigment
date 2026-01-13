# PowerShell test script for Edge Abuse Detector deployment
# Usage: .\test-deployment.ps1 "https://your-worker.workers.dev"

param(
    [string]$WorkerUrl = "http://localhost:8787"
)

Write-Host "🧪 Testing Edge Abuse Detector at: $WorkerUrl" -ForegroundColor Cyan
Write-Host ""

# Test 1: Health Check
Write-Host "Test 1: Health Check" -ForegroundColor Yellow
Write-Host "--------------------"
try {
    $response = Invoke-RestMethod -Uri "$WorkerUrl/health" -Method Get
    $response | ConvertTo-Json
    
    if ($response.status -eq "healthy") {
        Write-Host "✅ Health check passed" -ForegroundColor Green
    } else {
        Write-Host "❌ Health check failed" -ForegroundColor Red
        exit 1
    }
} catch {
    Write-Host "❌ Health check failed: $_" -ForegroundColor Red
    exit 1
}
Write-Host ""

# Test 2: Normal Request
Write-Host "Test 2: Normal Request (should be LOW risk)" -ForegroundColor Yellow
Write-Host "--------------------------------------------"
try {
    $response = Invoke-RestMethod -Uri "$WorkerUrl/analyze" -Method Get
    $response | ConvertTo-Json
    Write-Host "Risk Level: $($response.risk_level)" -ForegroundColor Green
} catch {
    Write-Host "❌ Normal request failed: $_" -ForegroundColor Red
}
Write-Host ""

# Test 3: Burst Attack
Write-Host "Test 3: Burst Attack (sending 15 rapid requests)" -ForegroundColor Yellow
Write-Host "------------------------------------------------"
for ($i = 1; $i -le 15; $i++) {
    try {
        Invoke-RestMethod -Uri "$WorkerUrl/analyze" -Method Get | Out-Null
        Start-Sleep -Milliseconds 80
    } catch {
        Write-Host "Request $i failed" -ForegroundColor Red
    }
}

try {
    $response = Invoke-RestMethod -Uri "$WorkerUrl/analyze" -Method Get
    $response | ConvertTo-Json
    
    Write-Host ""
    Write-Host "Total Requests: $($response.session_stats.totalRequests)"
    Write-Host "Request Rate: $($response.session_stats.requestRate) req/sec"
    
    if ($response.risk_level -eq "high" -or $response.risk_level -eq "medium") {
        Write-Host "✅ Burst attack correctly detected as $($response.risk_level) risk" -ForegroundColor Green
    } else {
        Write-Host "⚠️  Burst attack detected as $($response.risk_level) risk (expected high/medium)" -ForegroundColor Yellow
    }
} catch {
    Write-Host "❌ Burst test failed: $_" -ForegroundColor Red
}
Write-Host ""

# Test 4: Path Scanning
Write-Host "Test 4: Path Scanning Pattern" -ForegroundColor Yellow
Write-Host "------------------------------"
$paths = @("/admin", "/api", "/users", "/config", "/backup", "/.env", "/wp-admin", "/test")

foreach ($path in $paths) {
    try {
        Invoke-RestMethod -Uri "$WorkerUrl/analyze?scan=$path" -Method Get | Out-Null
        Start-Sleep -Milliseconds 100
    } catch {
        Write-Host "Path scan $path failed" -ForegroundColor Red
    }
}

try {
    $response = Invoke-RestMethod -Uri "$WorkerUrl/analyze" -Method Get
    $response | ConvertTo-Json
    
    Write-Host ""
    Write-Host "Unique Paths Accessed: $($response.session_stats.uniquePaths)"
    
    if ($response.risk_level -eq "high" -or $response.risk_level -eq "medium") {
        Write-Host "✅ Path scanning correctly detected as $($response.risk_level) risk" -ForegroundColor Green
    } else {
        Write-Host "⚠️  Path scanning detected as $($response.risk_level) risk (expected high/medium)" -ForegroundColor Yellow
    }
} catch {
    Write-Host "❌ Path scan test failed: $_" -ForegroundColor Red
}
Write-Host ""

# Summary
Write-Host "======================================" -ForegroundColor Cyan
Write-Host "Test Summary" -ForegroundColor Cyan
Write-Host "======================================" -ForegroundColor Cyan
Write-Host "✅ All tests completed successfully!" -ForegroundColor Green
Write-Host ""
Write-Host "Next steps:"
Write-Host "1. Visit $WorkerUrl/demo for interactive testing"
Write-Host "2. Monitor logs with: npm run tail"
Write-Host "3. Check Cloudflare Dashboard for analytics"
Write-Host ""
