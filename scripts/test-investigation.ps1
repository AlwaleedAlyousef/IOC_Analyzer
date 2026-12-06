$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
# Windows PowerShell 5.1 turns native stderr into a terminating error under Stop.
$ErrorActionPreference = 'Continue'
& docker info *> $null
$dockerExit = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($dockerExit -ne 0) { throw 'Start Docker Desktop and the local workspace, then retry.' }
try {
    $request = [Net.WebRequest]::Create('http://127.0.0.1:8000/')
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.Timeout = 10000
    $response = $request.GetResponse()
    try {
        if ([int]$response.StatusCode -ne 200) { throw 'Unexpected local web response.' }
    } finally {
        $response.Close()
    }
} catch {
    throw 'Start the local workspace with scripts/start.ps1 before running acceptance.'
}
$runRoot = Join-Path $root ('reports/acceptance-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $runRoot | Out-Null
$evidence = Join-Path $runRoot 'evidence'
$verification = Join-Path $runRoot 'verification'
try {
    & powershell -ExecutionPolicy Bypass -File (Join-Path $root 'lab/run.ps1') -OutputDirectory $evidence
    if ($LASTEXITCODE -ne 0) { throw 'Controlled lab generation failed. Preserve its diagnostics.' }
    & python -m lab.web_acceptance --lab $evidence --output $verification
    if ($LASTEXITCODE -ne 0) { throw 'Web acceptance failed. Preserve acceptance.json and case outputs.' }
} catch {
    Write-Host "Evidence and diagnostics: $runRoot"
    throw
}
Write-Host 'PASS: live lab evidence and seven local-only web investigations.'
Write-Host "Manual review: $verification\REVIEW.md"
Write-Host 'No external provider lookups were requested. Temporary test data remains in the local application database.'
