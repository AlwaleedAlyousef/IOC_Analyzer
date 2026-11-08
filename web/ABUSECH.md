> Deployment privacy policy now takes precedence. External enrichment is disabled
> by default and requires an explicit server setting plus a fresh sharing review.
> See [PRIVACY.md](PRIVACY.md), including the updated reanalysis behavior.

# Optional abuse.ch context: URLhaus and ThreatFox

The abuse.ch integration groups two independent services under one configured
Auth-Key. Each service has its own opt-in checkbox, response status and stored
snapshot. VirusTotal and AbuseIPDB remain independently optional.

## Setup

Add one line to the existing project .env, preserving the database password and
other API keys:

```dotenv
ABUSECH_AUTH_KEY=YOUR_AUTH_KEY
```

Obtain an Auth-Key from https://auth.abuse.ch/. From the project directory run:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/start.ps1
```

Refresh the browser, create a new investigation, enable URLhaus, ThreatFox or
both, preview the message and select up to three indicators. Preview does not
contact providers. Only the supported selected values are sent when starting
the investigation. Full URLs disclose their path and query values. Message
files, bodies, logs and attachments are not sent to these providers.

New services must be enabled in a new investigation. Reanalysis preserves the
saved choices, so adding a key alone does not add services to older reports.

## Supported queries

| Selected indicator | URLhaus | ThreatFox |
| --- | --- | --- |
| URL | Existing URL report | Exact IOC search |
| Domain | URLs on that exact host | Exact IOC search |
| Global IPv4 | URLs on that exact host | IP / ip:port relationship |
| MD5 or SHA-256 | Existing payload report | IOCs associated with the hash |
| SHA-1 | Unsupported, no request | Unsupported, no request |

Standalone IPv6 extraction is not currently supported by the shared message
extractor. The URLhaus host endpoint only accepts IPv4. Domains are not resolved
into addresses and URLs are not fetched. The module only calls URLhaus /v1/url/,
/v1/host/, /v1/payload/ and ThreatFox search_ioc or search_hash. It never submits
indicators, initiates scans, downloads samples or uses MalwareBazaar.

## Relationship semantics

A URLhaus exact URL or payload hash result can be a direct identity match.
URLs returned for a selected host are host relationships, not exact URL matches.
Payload locations and payload hashes observed at a URL are attributed related
records. ThreatFox hash search returns associated IOCs, not a file verdict. When
no hash echo is returned, identity_verified is false and the provider-reported
association remains explicitly labeled. If a sample hash list is present but
does not match, the record is rejected. An IP matching an ip:port observation
confirms only the IP component, not locally observed use of the port.

Records retain provider labels, record IDs, references, tags, available UTC
observation dates, lookup dates, message occurrence indices and relationship
types. Provider confidence is not an application risk score. No campaign,
ATT&CK technique, local execution or compromise is inferred. No results does
not establish safety. ThreatFox excludes IOCs older than six months from its API;
provider availability, coverage and retention affect results.

Results are displayed under Reputation context, summarized early in the PDF,
and detailed before the event timeline. PDF export reads the saved snapshot;
it does not perform new lookups. Returned URLs are rendered as evidence text.
At most 20 relationships are saved per lookup, with a truncation flag and count
of returned relationships when relevant. Providers may impose additional limits.

## Cache, failures and usage budget

Cache keys separate owner, service, indicator type/value and credential hash.
Found and not_found snapshots are cached for one hour. Reuse preserves the
original lookup timestamp and records cache use separately. Errors are not
cached. Quota reservations use a shared credential budget for both services:
six requests per rolling minute and 500 per rolling 24 hours. These conservative
application caps are not provider account limits; key usage elsewhere is unknown.
Selecting three indicators for both services consumes six reservations when no
cache entries exist. Further requests are saved as local_quota_deferred,
without a background follow-up. Rerun after the minute window if appropriate.

Missing keys, unsupported types, authentication errors, quota deferrals,
timeouts and malformed responses remain explicit unresolved outcomes. One
service failing does not suppress the other service or local evidence.
Requests have a 15-second timeout and 2 MiB response limit; redirects are disabled.
Provider timestamps are preserved as supplied, with UTC attribution from the
API contract. A found result describes the provider's returned records, not
complete coverage of that indicator.

## Verification

```powershell
python -m unittest discover -s tests -p test_abusech.py -v
powershell -ExecutionPolicy Bypass -File scripts/test-reliability.ps1
python web/smoke.py
```

Provider calls in automated tests are mocked; no real keys are needed. The
isolated PostgreSQL suite contains 24 tests, including service, owner and key
cache isolation, shared-budget enforcement, cache expiry and independent service
failure. A live lookup still requires a configured key and opted-in investigation.
Local development cannot verify Docker Desktop or your account entitlement.

Community access is subject to the applicable fair-use terms. Commercial use
may require a subscription. Review https://abuse.ch/terms-of-use/ and the
terms applicable to your account before deployment.

References:
- https://urlhaus-api.abuse.ch/
- https://threatfox.abuse.ch/api/
- https://auth.abuse.ch/
