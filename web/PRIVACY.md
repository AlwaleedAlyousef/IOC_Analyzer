# Local processing and optional external enrichment

## Deployment policy

The default web deployment blocks external enrichment, even when API keys are
present. Set this in the existing local .env to keep the default explicit:

```dotenv
IOC_EXTERNAL_ENRICHMENT=disabled
```

A deployment operator can explicitly permit reviewed external enrichment:

```dotenv
IOC_EXTERNAL_ENRICHMENT=enabled
```

Only the exact value enabled permits external enrichment. Other values fail
closed. Preserve the existing database password and provider keys. Run
scripts/start.ps1 after editing configuration and refresh the website. The
startup helper prints the effective policy from the running web container.
Compose environment-variable precedence applies; an existing shell variable
can override .env. Use the printed policy and /api/privacy to verify the result.
Both web and worker must use the same policy. There is no public API that changes
it and no administrator-role UI in this release.

New forms start in Local analysis only mode. When the deployment permits it,
users can switch to Local analysis with external enrichment, select providers,
preview the message, and choose at most three indicators. Having an API key or a
previously enriched report never enables sharing on a new form.

## What local means

Browser uploads are sent to this deployment server. The server stores source
files, reports, reviewed disclosure manifests and sharing audit records in its
PostgreSQL database. Local analysis means analysis on that server without the
external enrichment connectors; it does not mean browser-only processing or
that a hosting operator cannot access data. A customer-managed deployment keeps
this server/database within that customer's chosen environment.

The policy controls this web application's enrichment paths. It is not an OS,
container or firewall sandbox. Dependency downloads during builds, other host
processes and manually invoked standalone tools are outside this control. In
particular, the separate main.py VirusTotal CLI remains an explicitly invoked
network tool and is not governed by this web deployment setting. Infrastructure
administrators must apply network controls for a system-wide egress prohibition.
Changing policy does not retract previous disclosures or interrupt an HTTP
request that has already started; subsequent dispatches check the current
worker process policy. Environment changes take effect when services restart.

## Review before sharing

Starting an enriched investigation opens a review of the exact normalized
indicator values, service names and recipient hosts. URLs include their full
path and query values. URL warnings flag possible credentials, tokens or personal
data; they are warnings, not a secret-detection guarantee. Domains and addresses
may reveal infrastructure or investigation context. No redaction silently changes
matching semantics. Cancel and deselect sensitive values if sharing is unsuitable.
Unsupported provider/type pairs are explicitly marked not sent.

Review creation only contacts this deployment server. It does not send the
message, files or selected indicators to external providers. After reviewing,
the user must acknowledge permission to share. Only supported selected values
are eligible for lookup. Provider requests do not upload source files or bodies.

The server stores a review scoped to the account, SHA-256 of the uploaded message,
and complete disclosure plan. It expires after ten minutes, can be consumed only
once, and is consumed in the same transaction that creates the job. The plan
must match the submitted message selection and provider choices. The worker
checks the saved disclosure and message fingerprint again before processing;
each connector checks policy/authorization before consulting cache or credentials
and checks permission again before a network attempt.

Reanalysis with enrichment requires a fresh review. Reanalyze locally explicitly
creates a new version with external services disabled, while retaining the old
report. Legacy queued jobs without reviewed disclosure cannot send indicators;
with an enabled deployment they record consent_required. With a disabled policy
they record blocked_by_policy. Create a new investigation to select indicators
for legacy automatic-hash reports. Previously saved reports are not rewritten.

## Sharing audit and access

Before network dispatch, the application commits an owned audit entry containing
job/account IDs, source, indicator type/value, recipient, start time and an
attempt_started outcome. It updates the outcome and finish time after retrieval.
The network call is not made if audit intent cannot be saved. A start entry is an
attempt, not proof the provider received the request. A process interruption can
leave an unknown outcome. Cache reuse, missing keys, unsupported pairs, local
quota deferrals and blocked requests create no outbound-attempt record.

Job detail, sharing-review creation for reruns, PDF export and sharing history
are owner-scoped. The report snapshots audit events available when processing
finishes. /api/jobs/{id}/sharing exposes the current owned audit records. Privacy
& sharing in the web report and the PDF disclose the processing location, reviewed
consent and attempts. Old reports explicitly show historical audit is unavailable.
API keys and provider response bodies are not stored in this audit.

Audit values themselves can be sensitive. They have no automatic expiry and must
be protected along with the database and backups. The log is not append-only,
cryptographically signed, or tamper-proof against a database administrator. It is
not a compliance certification or an encryption-at-rest mechanism. Production
secrets management, HTTPS, account administration, retention controls and a
security review remain separate deployment work. The prototype remains bound
to 127.0.0.1 by Compose.

## PDF overview

The first page now always shows a compact table for VirusTotal, AbuseIPDB,
URLhaus and ThreatFox. Each row shows requested state, found, not found and
unresolved counts. Unsupported/blocked/error outcomes are unresolved, not safe.
Detailed provider relationships remain later in the report. PDF rendering uses
saved data and performs no provider queries. Exporting an old saved report uses
the new layout without inventing new lookups or historical sharing events.

## Verification

```powershell
powershell -ExecutionPolicy Bypass -File scripts/start.ps1
powershell -ExecutionPolicy Bypass -File scripts/test-reliability.ps1
python web/smoke.py
```

The isolated database suite has 24 checks. Six additional checks cover one-use
reviews, expiry/owner binding, committed audit intent, cache avoidance of repeat
requests, policy changes for queued work, reviewed/local reruns and audit access
isolation. Existing cache SQL tests isolate the authorization layer; separate
privacy tests exercise that layer. Provider responses in tests are mocked.
No API keys or live provider requests are required.

For an interactive check, first leave deployment policy disabled and verify local
analysis works with provider controls unavailable. Then explicitly enable the
policy, restart, select external mode, review a harmless selected indicator and
confirm or cancel. Inspect Privacy & sharing and export a PDF. Review cancellation
must create no job and no outbound attempt. Docker/PostgreSQL checks and real
account entitlement require target-machine verification.
