param(
    [string]$OutDir = "$env:ProgramData\winlin-audit"
)
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
python -m winlin_audit --format json --output "$OutDir\audit-$stamp.json"
