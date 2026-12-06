$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
# Windows PowerShell 5.1 turns native stderr into a terminating error under Stop.
$ErrorActionPreference = 'Continue'
& docker info *> $null
$dockerExit = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($dockerExit -ne 0) { throw 'Start Docker Desktop, then retry.' }
$envFile = Join-Path $root '.env'
$existing = if (Test-Path $envFile) { [IO.File]::ReadAllText($envFile) } else { '' }
$match = [regex]::Match($existing, '(?m)^IOC_DB_PASSWORD=([a-zA-Z0-9]+)\s*$')
if ($match.Success) {
    $password = $match.Groups[1].Value
} else {
    if ($existing -match '(?m)^IOC_DB_PASSWORD=') {
        throw 'Existing .env password format is unsupported by this helper. Keep it unchanged and use Compose manually.'
    }
    $project = (Split-Path $root -Leaf).ToLower() -replace '[^a-z0-9_-]', ''
    $container = "$project-db-1"
    $containerId = & docker ps -a --filter "name=^/$container`$" --format '{{.ID}}'
    if ($LASTEXITCODE -ne 0) { throw 'Could not inspect existing containers.' }
    if ($containerId) {
        $raw = & docker inspect $container --format '{{json .Config.Env}}'
        if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the existing database container.' }
        $items = $raw | ConvertFrom-Json
        $entry = $items | Where-Object { $_.StartsWith('POSTGRES_PASSWORD=') } | Select-Object -First 1
        if (-not $entry) { throw 'Existing database password could not be recovered. No changes were made.' }
        $password = $entry.Substring('POSTGRES_PASSWORD='.Length)
    } else {
        $volumes = & docker volume ls --filter "name=^${project}_database$" --format '{{.Name}}'
        if ($LASTEXITCODE -ne 0) { throw 'Could not inspect database volumes.' }
        if ($volumes) { throw 'A database volume exists without its container. Restore the original password in .env; this helper will not replace it.' }
        $password = [guid]::NewGuid().ToString('N')
    }
    if ($password -notmatch '^[a-zA-Z0-9]+$') { throw 'Password format requires manual .env setup. No changes were made.' }
    $ignore = Join-Path $root '.gitignore'
    $ignoreText = if (Test-Path $ignore) { [IO.File]::ReadAllText($ignore) } else { '' }
    if ($ignoreText -notmatch '(?m)^/?\.env\s*$') {
        [IO.File]::WriteAllText($ignore, $ignoreText + "`n.env`n", [Text.UTF8Encoding]::new($false))
    }
    [IO.File]::WriteAllText($envFile, $existing.TrimEnd() + "`nIOC_DB_PASSWORD=$password`n", [Text.UTF8Encoding]::new($false))
    Write-Host 'Saved local database configuration. Existing password preserved when available.'
}
$env:IOC_DB_PASSWORD = $password
& docker compose --env-file $envFile up --build -d
if ($LASTEXITCODE -ne 0) { throw 'Startup failed. Run docker compose logs --tail 100 web worker db for diagnostics.' }
Write-Host 'Workspace started: http://localhost:8000'

& docker compose exec -T web python -c "from web.privacy import external_enabled; print('External enrichment policy: ' + ('enabled (review required)' if external_enabled() else 'disabled (local only)'))"
if ($LASTEXITCODE -ne 0) { throw 'Could not read deployment sharing policy. Check web container logs.' }
