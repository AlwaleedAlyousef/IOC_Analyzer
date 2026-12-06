$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
$testDatabase = 'ioc_test_' + [guid]::NewGuid().ToString('N')
& docker compose exec -T db createdb -U ioc $testDatabase
if ($LASTEXITCODE -ne 0) { throw 'Could not create isolated test database.' }
$testExit = 1
try {
    & docker compose exec -T -e "PGDATABASE=$testDatabase" worker python -m unittest web.test_queue_db web.test_auth_db web.test_case_workflow_db web.test_investigation_history_db web.test_version_comparison_db -v
    $testExit = $LASTEXITCODE
} finally {
    & docker compose exec -T db dropdb -U ioc $testDatabase
    if ($LASTEXITCODE -ne 0) { Write-Warning "Could not remove isolated test database: $testDatabase" }
}
if ($testExit -ne 0) { throw 'Reliability checks failed. Application data was not used by these tests.' }
Write-Host 'PASS: queue, reputation and analyst-workflow checks in an isolated database.'
