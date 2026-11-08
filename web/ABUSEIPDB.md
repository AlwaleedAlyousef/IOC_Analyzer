> Deployment privacy policy now takes precedence. External enrichment is disabled
> by default and requires an explicit server setting plus a fresh sharing review.
> See [PRIVACY.md](PRIVACY.md), including the updated reanalysis behavior.

# Optional AbuseIPDB context

AbuseIPDB is a second independent source for selected global IP addresses. It
provides community report counts and its own abuse confidence score. These are
not VirusTotal engine detections and are not combined into an application risk
score. Neither source establishes local compromise, person/device identity, or
an ATT&CK technique.

## Configure and use

Add this separate line to the existing local .env, preserving the other keys:

```dotenv
ABUSEIPDB_API_KEY=YOUR_API_KEY
```

Run scripts/start.ps1 and refresh the browser. For a new investigation, enable
AbuseIPDB, VirusTotal, or both. Preview the message locally, select up to three
indicators and start. AbuseIPDB requires at least one selected global IP. If both
providers are enabled, VirusTotal receives the selected values and AbuseIPDB
receives only the selected IPs. It does not resolve selected domains or URLs into
IPs. Headers, non-global IPs and unselected values remain excluded.

No key is needed to run the automated tests. Missing-key results are recorded as
not_configured and local investigation results remain available. An existing
saved report is not modified by adding a key. A new investigation is needed to
enable the new provider; reanalysis retains its original provider choices.

## Retrieval and interpretation

The integration makes read-only GET /api/v2/check requests with maxAgeInDays=30,
using the Key header. It never submits abuse reports or uses the blacklist or
check-block endpoints. Redirects are disabled, timeout is 15 seconds and maximum
response size is 2 MiB. Returned IP identity must match. Scores must be integers
in [0,100], counts nonnegative integers when present. Missing values remain
unknown; zero values remain zero.

Each result saves its source, selected IP, message occurrence indices, lookup
status/time, cache use, 30-day report window, report count, distinct reporters,
last reported timestamp and provider confidence score. Last reported time is a
provider observation, not an event in the local network logs. A score of zero or
no reports does not establish safety. Shared infrastructure, old reports and
address ownership changes can affect interpretation. No cross-provider verdict
or averaged confidence is calculated.

Results are independently displayed under Reputation context and in the PDF
summary/details. JSON preserves VirusTotal and AbuseIPDB snapshots separately.
The owner/credential/IP cache lasts one hour. Cache hits preserve the original
request timestamp. Separate local quota reservations permit at most four requests
per rolling minute and 1000 per rolling 24 hours per credential. These are
conservative application limits, not a guarantee of account entitlement or
remaining provider quota; use of the key elsewhere is not tracked here.
Only found responses are cached. Failures/deferrals are saved without automatic
follow-up; repeat the investigation when appropriate.

## Verify

```powershell
powershell -ExecutionPolicy Bypass -File scripts/test-reliability.ps1
python web/smoke.py
```

The isolated database suite now has 24 tests, including AbuseIPDB cache owner
isolation, quota control and operation without VirusTotal. Remote calls in these
tests are mocked. Live provider validation requires a configured key and a new
opted-in investigation. It was not performed in development.

Unit checks:

```powershell
python -m unittest discover -s tests -p test_abuseipdb.py -v
```

Review the terms and limits applicable to your AbuseIPDB account before external
or commercial deployment. Keep .env out of source control.

References:
- https://docs.abuseipdb.com/
- https://www.abuseipdb.com/faq.html
- https://www.abuseipdb.com/pricing
