# End-to-end demo for Windows PowerShell. Run from the repo root:  .\scripts\demo.ps1
$ErrorActionPreference = "Stop"
$env:PYTHONPATH = "engine"
$env:PYTHONIOENCODING = "utf-8"

Write-Host "`n=== 1. Compliant plan ===" -ForegroundColor Cyan
python -m rlz scan --plan examples/plan-compliant.json --html out/compliant.html
Write-Host "exit code: $LASTEXITCODE (0 = mergeable)"

Write-Host "`n=== 2. Drifted plan (expect BLOCKED) ===" -ForegroundColor Cyan
python -m rlz scan --plan examples/plan-noncompliant.json --html out/noncompliant.html --sarif out/noncompliant.sarif
Write-Host "exit code: $LASTEXITCODE (1 = merge blocked)"

Write-Host "`n=== 3. PCI / HIPAA scope: drifted topology ===" -ForegroundColor Cyan
python -m rlz scope --topology examples/topology-drift.yaml --md out/scope-drift.md

Write-Host "`n=== 4. Seal + verify an evidence pack ===" -ForegroundColor Cyan
if (Test-Path out/evidence-demo) { Remove-Item -Recurse -Force out/evidence-demo }
python -m rlz evidence --plan examples/plan-compliant.json --topology examples/topology.yaml --out out/evidence-demo --period demo
python -m rlz verify out/evidence-demo

Write-Host "`n=== 5. Tamper with evidence (expect FAILED) ===" -ForegroundColor Cyan
Add-Content out/evidence-demo/artifacts/scan/findings.json " "
python -m rlz verify out/evidence-demo
Write-Host "exit code: $LASTEXITCODE (2 = tamper detected)"

Write-Host "`nOpen the dashboard:  start out\noncompliant.html" -ForegroundColor Green
$global:LASTEXITCODE = 0
