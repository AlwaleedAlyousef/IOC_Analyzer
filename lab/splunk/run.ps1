# Start the local Splunk lab used to check Splunk CSV exports.
# Splunk listens on 127.0.0.1 only: web 8001, REST 8089. Remove it with:
#   docker rm -f ioc-splunk-lab
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$name = 'ioc-splunk-lab'
$envFile = Join-Path $PSScriptRoot '.env'

$ErrorActionPreference = 'Continue'
& docker info *> $null
$dockerExit = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($dockerExit -ne 0) { throw 'Start Docker Desktop with Linux containers, then retry.' }

if (-not (Test-Path $envFile)) {
    # A random admin password for this local lab only; .env files are not committed.
    $bytes = New-Object byte[] 18
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $password = 'Lab-' + ([Convert]::ToBase64String($bytes) -replace '[+/=]', 'x')
    [IO.File]::WriteAllText($envFile, "SPLUNK_PASSWORD=$password`n")
}
$password = ((Get-Content $envFile | Where-Object { $_ -like 'SPLUNK_PASSWORD=*' }) -split '=', 2)[1]

$ErrorActionPreference = 'Continue'
$state = & docker inspect -f '{{.State.Status}}' $name 2> $null
$ErrorActionPreference = 'Stop'
if (-not $state) {
    $app = Join-Path $PSScriptRoot 'ioc_lab'
    # Running the image accepts the Splunk General Terms and the Splunk license.
    & docker run -d --name $name `
        -p 127.0.0.1:8001:8000 -p 127.0.0.1:8089:8089 `
        -e SPLUNK_START_ARGS=--accept-license `
        -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com `
        -e "SPLUNK_PASSWORD=$password" `
        --mount "type=bind,source=$app,target=/opt/splunk/etc/apps/ioc_lab" `
        splunk/splunk:latest | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Splunk container failed to start.' }
} elseif ($state -ne 'running') {
    & docker start $name | Out-Null
}

Write-Host 'Waiting for Splunk to become healthy (first start takes a few minutes)...'
$deadline = (Get-Date).AddMinutes(10)
do {
    Start-Sleep -Seconds 10
    $health = & docker inspect -f '{{.State.Health.Status}}' $name
    if ((Get-Date) -gt $deadline) { & docker logs --tail 40 $name; throw 'Splunk did not become healthy.' }
} while ($health -ne 'healthy')

# Turn off usage data sharing to Splunk (on by default). The call runs inside the container.
$telemetry = 'https://localhost:8089/servicesNS/nobody/splunk_instrumentation/admin/telemetry/general'
$code = & docker exec $name curl -sk -o /dev/null -w '%{http_code}' -u "admin:$password" $telemetry `
    -d sendAnonymizedUsage=false -d sendAnonymizedWebAnalytics=false -d sendLicenseUsage=false -d sendSupportUsage=false
if ($code -ne '200') { throw "Could not turn off Splunk usage data sharing (HTTP $code)." }
Write-Host 'Splunk usage data sharing: off'
Write-Host "Splunk is ready: web http://127.0.0.1:8001 (user admin, password in lab/splunk/.env), REST https://127.0.0.1:8089"
