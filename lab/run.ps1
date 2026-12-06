param([string]$OutputDirectory = "")
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
# Windows PowerShell 5.1 turns native stderr into a terminating error under Stop.
$ErrorActionPreference = 'Continue'
& docker info *> $null
$dockerExit = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($dockerExit -ne 0) { throw 'Start Docker Desktop with Linux containers, then retry.' }
& docker build -t ioc-analyzer-lab -f lab/Dockerfile .
if ($LASTEXITCODE -ne 0) { throw 'Lab image build failed.' }
if ($OutputDirectory) {
    $run = [IO.Path]::GetFullPath($OutputDirectory)
} else {
    $run = Join-Path $root ('reports/lab-' + [guid]::NewGuid().ToString('N'))
}
New-Item -ItemType Directory -Path $run | Out-Null
& docker run --rm --network none --mount "type=bind,source=$run,target=/out" ioc-analyzer-lab
if ($LASTEXITCODE -ne 0) {
    foreach ($name in @('squid-startup.log', 'cache.log', 'services.log', 'capture.log')) {
        $path = Join-Path $run $name
        if (Test-Path $path) {
            Write-Host "--- $name ---"
            Get-Content $path -Tail 25
        }
    }
    throw "Lab failed. Keep diagnostics in $run"
}
Write-Host "Lab passed. Evidence and validation: $run"
