> Deployment privacy policy now takes precedence. External enrichment is disabled
> by default and requires an explicit server setting plus a fresh sharing review.
> See [PRIVACY.md](PRIVACY.md), including the updated reanalysis behavior.

# Updated selection workflow

For new investigations, follow [MULTI_INDICATOR.md](MULTI_INDICATOR.md). The SHA-256-only workflow below describes the legacy saved-job policy.

# Optional VirusTotal context

## Configure

Run scripts/start.ps1 once to preserve the existing database password in .env.
Open that local .env file and add a separate line:

```dotenv
VT_API_KEY=YOUR_API_KEY
```

Keep IOC_DB_PASSWORD unchanged. Do not put the API key in source files or commit
.env. The existing .gitignore excludes .env and Docker build context excludes it.
Start the updated services using:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/start.ps1
```

No key is required for local investigation or the automated tests.

## Run

Create a new investigation and check the explicit VirusTotal option. The default
is off. Use examples/reputation-message.txt with the existing DNS/proxy example
logs for a controlled demonstration. The included hash is the SHA-256 of empty
bytes, not a malware verdict. An existing provider report is not guaranteed.
Results appear in the Reputation context tab and saved PDF/JSON. Existing reports
are immutable snapshots: enabling a key does not modify old reports. Submit a new
investigation with the option enabled. Reanalysis inherits the original choice.

Only SHA-256 candidates from message text/body are eligible in this release.
Duplicate occurrences share one lookup. Email headers are excluded. Up to three
unique hashes are queried per investigation; additional hashes are marked
skipped_limit. Files, message content, URLs, domains and IPs are not sent.
The separate original main.py command is unchanged and has its own behavior.

## Results and limits

Each result records source, hash, original message occurrence indices, status,
request timestamp (or null if no request), cache use, and available provider
analysis timestamp and engine statistics. Provider response identity must match
the requested SHA-256. Missing statistics remain unknown rather than zero.
Only existing reports are retrieved by GET; no upload, rescan or URL submission.
Redirects are disabled, response bodies are limited to 2 MiB, and request timeout
is 15 seconds. Retries are not performed inside one provider request.

Found and not_found snapshots are cached for one hour, scoped by owner, hash and
server credential fingerprint. Cache hits retain the original lookup timestamp
and add cache_used_at_utc. Cache entries are not shared between users.
All workers share conservative local reservations: four requests per rolling
60 seconds and 500 per rolling 24 hours per credential fingerprint. Cache hits
consume no reservation. Other applications using the same key are not counted;
VirusTotal may still return 429. Key rotation does not bypass provider limits.
Deferred and failed results are saved without blocking local evidence output.
No automatic delayed follow-up job is scheduled; a new investigation/reanalysis
can be requested later. A worker interruption may consume an additional request
reservation on recovery; cached successful lookups can be reused.

Statuses include found, not_found, not_configured, authentication_failed,
forbidden, rate_limited, local_quota_deferred, timeout, network_error,
invalid_response, server_error, http_error and skipped_limit. Findings with
unresolved lookup entries complete with issues while preserving local results.
No eligible SHA-256 indicators is distinct from a successful provider lookup.

Not found is not safe. Engine detections are provider context, not proof of
local execution or compromise. They do not produce MITRE ATT&CK mappings.

## Verify

```powershell
powershell -ExecutionPolicy Bypass -File scripts/test-reliability.ps1
python web/smoke.py
```

The isolated database suite now has 24 tests, including mocked reputation cache,
quota and missing-key behavior. It never sends real API requests. The smoke test
keeps enrichment disabled. Local reputation unit tests use a mocked HTTP opener:

```powershell
python -m unittest discover -s tests -p test_reputation.py -v
```

A live key-backed lookup remains a separate target-machine validation step.

## Service terms

Check the terms applicable to your account. VirusTotal states that its Public
API is limited to 500 requests/day and four/minute and cannot be used in
commercial products or services. A commercial release requires suitable access
and licensing; this integration does not grant those rights.

References:
- https://docs.virustotal.com/reference/file-info
- https://docs.virustotal.com/reference/public-vs-premium-api
