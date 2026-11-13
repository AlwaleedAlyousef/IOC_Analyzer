# IOC Analyzer

IOC Analyzer helps review suspicious messages against DNS and proxy activity. It extracts
observables from text or email, finds matching queries in Zeek DNS logs, and saves
the evidence in a JSON report. Local analysis works without API keys or network
access. A separate command can retrieve existing file reports from VirusTotal.

## What it does

- Reads UTF-8 text and `.eml` messages, including plain-text and HTML bodies.
- Extracts domains, HTTP(S) URLs, IPv4 addresses and common file hashes.
- Reads Zeek `dns.log` in JSON Lines format and records malformed rows.
- Matches message domains and URL hosts to normalized DNS queries.
- Reads ten-column Squid native access logs and distinguishes full-URL, host-only
  and CONNECT destination matches.
- Keeps message locations, original log lines and file hashes with the results.

A matching DNS query is a lead to review. It does not establish a website visit,
a download or a compromised device.

## Getting started

Python 3.10 or later is required. From the project folder in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Run the included example:

```powershell
.\.venv\Scripts\python.exe -m ioc_analyzer.investigate examples/message.eml --dns examples/dns-synthetic.jsonl --output reports/investigation.json
```

The example produces 3 matching DNS events for `portal.example`, from one observed
client IP. Two source rows are duplicates; another has an NXDOMAIN response.
The similar name `portal.example.attacker.test` does not match. These are synthetic
fixtures, not records captured from a company network.

Reports are written to the requested path. Existing output files are never
replaced; choose another filename when repeating a command.

## Reading a report

`matches` contains the domain, matching rule and references into the evidence.
`event_index` addresses `evidence.dns.events`; `occurrence_indices` address
`evidence.observables.occurrences`. An event retains its timestamp, client IP,
DNS response fields, source line number and original line. Email occurrences
reference decoded sections containing the text used for extraction.

Both input files have a SHA-256 digest in the report. Character offsets refer to
decoded message text or sections, not raw email bytes. DNS byte ranges refer to
the original log. Keep the original files alongside reports for later review.
Reports can contain message content and should be handled as investigation data.

`unmatched_domains` lists candidates absent from accepted queries.
`excluded_occurrences` explains why an observable was not eligible. An unmatched
indicator is not evidence that a system is safe: logs may be incomplete or come
from the wrong observation point.

## Matching rules

Matching is exact after hostname normalization. URL paths, ports and query strings
are preserved during extraction but cannot be matched using DNS alone. Subdomains
are not expanded automatically. IPs, hashes and DNS answers are not matched by the
current investigation command.

Email-header observables are excluded by default. Use `--include-headers` to include
them explicitly. Headers, including authentication claims, remain unverified.
Repeated message occurrences share one match per source event and domain; repeated
DNS rows remain separate. No time filter, causal inference or risk score is applied.
A client IP may represent a resolver or NAT rather than an individual device.

## Unified investigation

```powershell
.\.venv\Scripts\python.exe -m ioc_analyzer.unified examples/message.eml --dns examples/dns-synthetic.jsonl --proxy examples/squid-synthetic.log --output reports/unified-investigation.json
```

The included fixtures produce 7 matching events and 7 match groups, with no
rejected rows. Supply either log or both. Existing commands remain available.

Optional filters: `--start "2026-11-07T00:00:00Z"`,
`--end "2026-11-07T23:59:59Z"`, and `--client 192.0.2.10`.
Time bounds are inclusive and require an explicit timezone (`Z` or an offset
such as `+03:00`). Client filtering uses an exact IP address, not a subnet.
Proxy filtering uses its logged transaction timestamp, not an inferred start.

`timeline` contains one entry per matched source event, sorted by exact decimal
Unix timestamp. Ties sort by source name then original event index; this tie
order has no causal meaning. Duplicate rows remain separate. Each entry has
`match_indices` referencing `matches`. A match's `source` and `event_index`
address `evidence.<source>.events`; occurrence indices address the message's
`evidence.observables.occurrences`. An event can have multiple match groups.

Filters select events eligible for matching. All parsed evidence and rejected-row
diagnostics remain in the report, including outside the selected scope. Source
summaries distinguish accepted, rejected, filtered, in-scope and matched counts.
Exit code 2 indicates rejected input rows even when the selected scope is empty.
No matches does not establish safety. Clock differences and different timestamp
meanings limit conclusions drawn from ordering DNS and proxy observations.

Every run receives a report UUID and generation timestamp. The schema version
identifies the report structure. Database persistence and report version history
are planned; this command writes a new JSON file and refuses overwriting.

## Proxy investigation

```powershell
.\.venv\Scripts\python.exe -m ioc_analyzer.investigate_proxy examples/message.eml --proxy examples/squid-synthetic.log --output reports/proxy-investigation.json
```

This synthetic example produces 4 matching proxy events and 4 match groups.
It includes an exact URL, a CONNECT tunnel, a proxy denial, an origin-style HTTP
403 response, and a similar domain that does not match. Fixtures follow Squid's
documented native format; they were not captured from a running installation.

Only the standard ten-column native format is supported, not custom or combined
logs. Inputs are UTF-8, limited to 10 MiB with a 1 MiB line limit. Unsupported
request targets remain in the evidence with warnings and no matching key.
Malformed rows are reported; exit code 2 indicates rejected rows with a saved
report, while fatal errors exit 1. Existing reports are never overwritten.

Proxy matches reference `evidence.proxy.events` using `event_index` and message
occurrences using `occurrence_indices`. Source hashes, original lines and byte
ranges are retained. The timestamp represents transaction log time, normally near
completion; it is not presented as the time the user clicked a link.

- `proxy_url_exact_v1`: normalized HTTP(S) URL equality, ignoring fragments.
  Explicit ports, path case, query case and query order remain significant.
- `proxy_host_exact_v1`: destination host equality only. The URL may differ.
- `proxy_connect_host_v1`: CONNECT destination host equality only. Neither the
  encrypted URL path nor a matching port or scheme is established.

A native result containing the `DENIED` tag is labeled `proxy_denied`. HTTP 403
alone does not establish proxy blocking. CONNECT with TCP_TUNNEL and a 2xx status
is labeled `tunnel_reported`; the original status and result are always retained.
Byte counts do not establish a file download. Matching a logged request does not
establish maliciousness, user intent or compromise.

Header observables are excluded unless `--include-headers` is supplied. Domain,
URL-host and IP-destination matching are supported; hashes are excluded. Repeated
rows remain separate. One event can have multiple match groups when different
message occurrences match at different levels. No time filter is applied.
The unified command combines both sources while preserving their original evidence.

## Other commands

Extract message observables only:

```powershell
.\.venv\Scripts\python.exe -m ioc_analyzer examples/message.eml --output reports/email.json
```

Inspect DNS logs only:

```powershell
.\.venv\Scripts\python.exe -m ioc_analyzer.zeek_dns examples/dns-synthetic.jsonl --output reports/dns.json
```

Look up a file hash in VirusTotal after setting `VT_API_KEY` in your environment:

```powershell
.\.venv\Scripts\python.exe main.py --hash YOUR_SHA256
```

The VirusTotal command sends the hash, not the file. `.env` files are not loaded
automatically. API keys must stay out of source control. Service usage is subject
to the terms applicable to your account. No API calls are made by the test suite.

## Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Tests cover extraction, MIME decoding, evidence locations, response validation,
DNS parsing, exact matching, false matches, duplicate handling and offline operation.
They validate specific cases, not real-world detection accuracy or throughput.

## Supported input and limits

Inputs are limited to 10 MiB each; DNS lines to 1 MiB; emails to 200 MIME parts.
The matcher stops at 100,000 matches. Data is processed in memory.

Zeek JSON records require a numeric Unix `ts`, nonempty `uid` and valid
`id.orig_h`. Missing queries are retained with warnings. Unsupported query names
remain available as raw evidence. UTC display uses microsecond precision; original
numeric timestamps are retained as decimal strings. Malformed rows are reported
rather than silently dropped. DNS commands exit 2 when rows were rejected, while
still saving results; fatal input/output errors exit 1.

HTML is parsed without rendering or fetching resources. Attachments are skipped.
Text split across HTML tags is not joined; CSS visibility and relative links are
not resolved. Standalone IPv6 extraction, Zeek TSV and visual
reports are not yet supported. DNS fixtures follow the documented format, but
compatibility with logs generated by a running Zeek installation remains unverified.

## Log format references

- [Zeek DNS log fields](https://docs.zeek.org/en/v7.0.11/logs/dns.html)
- [Zeek log formats](https://docs.zeek.org/en/v8.1.2/log-formats.html)

- [Squid native log format](https://wiki.squid-cache.org/Features/LogFormat)
- [Squid result codes](https://wiki.squid-cache.org/SquidFaq/SquidLogs)

## Controlled lab

See [lab/README.md](lab/README.md) for a Docker-based experiment with actual
Zeek and Squid processes, source captures and automated scenario checks.
Repeat the target-machine acceptance checks when changing evidence paths.

## Local workspace reliability

See [web/RELIABILITY.md](web/RELIABILITY.md) for the startup helper, queue
recovery behavior and isolated PostgreSQL verification.

## Optional reputation context

See [web/REPUTATION.md](web/REPUTATION.md) for opt-in SHA-256 lookups, provider
configuration, cached evidence and API usage constraints.

New investigations support explicit multi-indicator selection. See
[web/MULTI_INDICATOR.md](web/MULTI_INDICATOR.md) for preview, selection and identity checks.

Optional selected-IP community report context is available through AbuseIPDB.
See [web/ABUSEIPDB.md](web/ABUSEIPDB.md) for independent provider results and configuration.

Optional abuse.ch context groups independently selectable URLhaus and ThreatFox
services under one Auth-Key. See [web/ABUSECH.md](web/ABUSECH.md) for configuration,
supported indicators, relationship semantics, cache behavior and verification.
See [ROADMAP.md](ROADMAP.md) for deferred work, including AlienVault OTX.

## Processing and sharing policy

The web deployment now blocks external enrichment by default, even with keys
configured. See [web/PRIVACY.md](web/PRIVACY.md) for explicit operator enablement,
review-before-sharing, owner-scoped audit, local reanalysis and policy limits.
Files are processed on the deployment server; local does not mean browser-only.

## Complete investigation acceptance

[lab/ACCEPTANCE.md](lab/ACCEPTANCE.md) describes a one-command check that generates
benign live Zeek/Squid evidence and exercises seven local-only web investigations,
with expected results, source fingerprints, saved JSON and PDF artifacts.

## Evidence-linked interpretation

New reports include a deterministic investigation summary, per-indicator local
observations and provider context, source coverage and evidence references.
Older saved reports receive a read-only derived view without provider requests.
See [web/INTERPRETATION.md](web/INTERPRETATION.md) for semantics, display limits
and target-machine verification.

Report views are grouped under Overview, Evidence and Sources & privacy, with
Saved JSON available through View JSON. All seven views remain available. See
[web/NAVIGATION.md](web/NAVIGATION.md) for the navigation and verification steps.


<!-- refined-ui-update-2026-11 -->
## Refined bilingual interface

The owner-approved refined Casefile/Ledger UI is integrated. Arabic/English and
light/dark switches use local fonts. All seven views and existing sharing controls
are preserved. See web/UI_REFINED.md and web/UI_REFINED_VERIFICATION.md.
Local UI/scale/privacy checks passed; target-browser/manual acceptance is pending.
PDF export remains English; Arabic PDF is a separate planned deliverable.


<!-- analyst-workflow-update-2026-11 -->
## Analyst case workflow

The first Phase 2 batch adds case titles, independent review status, append-only
notes/assessments and attributed history across linked reanalysis versions.
Use Analyst notes & review from CASE RECORD. Saved report JSON/PDF stay unchanged.
See web/ANALYST_WORKFLOW.md. Target PostgreSQL/smoke acceptance remains required.
Mobile refinement remains deferred; version comparison and broader case filters
remain future Phase 2 work.


<!-- analyst-note-tag-update-2026-11 -->
## Analyst note badge

History now shows a separate Analyst note tag for saved notes/assessments on
their actual investigation version. Processing-status labels remain unchanged.
See web/ANALYST_NOTE_TAG.md. Expected target reliability count: 35.


<!-- case-history-update-2026-11 -->
## Case history

Search case titles, filenames and IDs across account-owned history. Processing,
case review and direct-version analyst notes have separate filters. Linked versions
can be grouped and browsed with cursor pagination. See web/CASE_HISTORY.md.


<!-- version-comparison-update-2026-11 -->
## Saved-version comparison

Completed reanalysis reports offer Compare versions. Inspect original input bytes
and saved scope before local indicator/record differences. Every evidence action
opens its own saved version; external snapshots remain separate and optional.
See web/VERSION_COMPARISON.md. No reanalysis or provider lookup is performed.
