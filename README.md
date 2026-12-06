# IOC Analyzer

**Evidence-first investigation of message indicators and network logs.**

IOC Analyzer connects observables extracted from an email or text message to
records in supplied DNS and proxy logs: Zeek and Squid files, or CSV/JSON Lines
exports from a SIEM or other tool (ECS, Splunk CIM or a custom field mapping). It
shows what matched, where
the evidence came from, and what the records do and do not establish.

A DNS lookup, a proxy request and an external reputation result have different
meanings. The interface keeps them distinct so the analyst can review the evidence
before drawing a conclusion.

## What you can do

- Investigate UTF-8 text or EML messages with DNS logs, proxy logs, or both.
- Use Zeek/Squid logs or exported ECS, Splunk CIM and custom-mapped CSV/JSON Lines
  ([log formats and field mapping](docs/LOG_FORMATS.md)).
- Review an explained summary, indicator evidence, UTC timeline and coverage gaps.
- Trace findings to message occurrences, original log lines and file fingerprints.
- Keep case titles, review states, notes and version-attributed assessments.
- Search case history, group linked reruns and compare their saved results.
- Export the saved evidence as JSON or an English PDF.
- Use the Arabic/English interface, RTL layout and light/dark themes with local fonts.

Local analysis works without provider keys or external enrichment lookups.
Optional context comes from **VirusTotal**, **AbuseIPDB**, and **abuse.ch** through
**URLhaus** and **ThreatFox**. The web deployment blocks enrichment by default;
when enabled by its operator, each investigation still needs a review of the
selected values and recipients before sharing.

## Interface examples

These are static renders of the current application components using the bundled
synthetic fixtures. They contain no customer evidence and make no provider requests;
browser layout can differ from the documentation renderer.

**Overview: finding, meaning, limits and the next useful check.**

![Dark overview with a source-linked finding and explicit limits, using synthetic data](docs/images/overview-dark.png)

<details>
<summary>See the indicator evidence view in the light theme</summary>

![Light indicator view separating full URL observations, excluded headers and unmatched values](docs/images/evidence-light.png)

The bundled EML fixture produces four distinct extracted values and seven matching
source events in this example. Repeated log rows remain separate; seven events
does not mean seven unique connections or user actions.

</details>

## Run locally

The supported quick start is **Windows PowerShell with Docker Desktop using Linux
containers**. A host Python installation is only needed for the smoke/acceptance
scripts; the application runs in containers.

1. Clone or download this repository and start Docker Desktop.
2. Open PowerShell in the repository root and run:

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/start.ps1
   ```

3. Open **http://localhost:8000**, create an account and start an investigation.
   Only the first account can be created in the page by default; add further
   accounts with `docker compose exec web python -m web.users create <username>`
   or change `IOC_REGISTRATION` ([accounts and sign-in](web/README.md#accounts-and-sign-in-protection)).

The helper builds the web/worker services, starts PostgreSQL and saves the local
database configuration in `.env`. It preserves an existing supported database
password. Keep `.env` private and retain it across updates. Image/package downloads
during setup can require internet access even when enrichment is disabled.

To stop the services while keeping the database volume:

```powershell
docker compose down
```

See [deployment and startup details](web/README.md) for diagnostics and configuration.

## Try the bundled evidence

Create a new investigation and upload:

| Input | File |
| --- | --- |
| Message | `examples/message.eml` |
| Zeek DNS JSONL | `examples/dns-synthetic.jsonl` |
| Squid native access log | `examples/squid-synthetic.log` |

The same events are also bundled as exports: `examples/dns-ecs.jsonl`,
`examples/proxy-ecs.jsonl`, `examples/dns-splunk-cim.csv` and
`examples/proxy-splunk-cim.csv`. Choose the matching log format in the form; the
results are the same.

Keep **Local analysis only** selected. The fixtures include a complete-URL proxy
match, DNS observations, an explicit proxy denial, an origin HTTP error and a
lookalike hostname that must not match. Open a finding to inspect its source record.

A rerun creates a linked saved version. Current reruns reuse the original input
bytes and local filters; identical local results are expected. Comparison does
not run analysis again or contact providers. See [comparison semantics](web/VERSION_COMPARISON.md).

## How to read the results

| Observation | What it supports | What it does not establish |
| --- | --- | --- |
| DNS query match | The supplied log contains a query for the exact normalized name. | A later connection, a human click or a download. |
| Full-URL proxy match | The recorded destination matches the preserved path and query. | User intent, file execution or device compromise. |
| Host-only / CONNECT match | A destination host or tunnel endpoint was observed. | The full encrypted URL path or its content. |
| External provider result | Attributed context from a saved provider lookup. | A local event, a safety verdict or proof of compromise. |

No match means no match **in the supplied scope**. Missing sources, excluded rows,
filters and unsupported indicator types can limit what can be assessed. File hashes
can be extracted, but these DNS/proxy destination fields do not establish local
file activity. The application does not assign an automated aggregate risk score.

## Privacy and current boundaries

- **Local means the deployment server**, not processing only in the browser.
  Uploaded files, reports and analyst records are stored in that server's database.
- Reviewed web enrichment sends supported selected indicator values to named
  recipients, not the source files or message bodies. Full URLs can contain
  sensitive paths or tokens. A policy switch is not an infrastructure firewall.
- Account ownership scopes investigations and analyst records. Organization/team
  roles, production hardening and operational backup/retention controls remain
  separate work.
- Supported inputs are text/EML, **Zeek DNS JSONL**, **Squid native logs** and
  CSV/JSON Lines exports read through a preset (ECS, Splunk CIM) or an explicit
  field mapping. One log file per lane in an investigation.
  Attachments are skipped; the tool does not execute samples or visit listed URLs.
- JSON/PDF preserve saved evidence. Manual analyst records remain separate and
  are not included in those evidence exports. PDF remains English; Arabic PDF and
  mobile refinement are planned separately.

This is a working desktop prototype for controlled local evaluation, not a
production deployment. [Privacy controls and their scope](web/PRIVACY.md) explain
review, caching, audit behavior and the separate explicitly networked VirusTotal CLI.

## Validation

With the local Docker workspace running, use host Python 3.10+ and PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/test-reliability.ps1
python web/smoke.py
```

The reliability script creates and removes an isolated test database. Smoke creates
temporary accounts/investigations in the local application database. Controlled
live Zeek/Squid validation and seven derived web scenarios are available through:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/test-investigation.ps1
```

Real Splunk CSV exports are checked against the original logs in a local Splunk
lab ([lab/splunk](lab/splunk/README.md)).

GitHub Actions runs the core, web, database and interface suites on every push
and pull request, on Linux and Windows (`.github/workflows/tests.yml`).

Tests cover matching boundaries, malformed/duplicate rows, ownership, privacy,
sign-in limiting, registration policy, queue recovery, analyst history and
saved-version comparison. These checks do not
measure real-world detection accuracy or establish production security.
See [lab methodology and outputs](lab/ACCEPTANCE.md).

## Project guide

| Area | Implementation / reference |
| --- | --- |
| Local parsing and correlation | Python modules in `ioc_analyzer/` |
| Evidence sources | Adapters and the lane contract in `ioc_analyzer/sources.py`; mapped exports in `ioc_analyzer/mapped.py` ([guide](docs/LOG_FORMATS.md)); saved-report regression in `web/test_golden_reports.py` |
| Application and persistence | FastAPI web + worker, PostgreSQL JSONB; `web/`, `compose.yaml` |
| Interface and checks | HTML/CSS/JavaScript; local fonts; `ui_tests/` |
| Analyst workflow | [Case records](web/ANALYST_WORKFLOW.md), [history](web/CASE_HISTORY.md), [version comparison](web/VERSION_COMPARISON.md) |
| Detailed result semantics | [Interpretation](web/INTERPRETATION.md), [privacy](web/PRIVACY.md) |
| Planned work | [Roadmap](ROADMAP.md) |

The project stays focused on one question: did anything in the supplied evidence
contact what a suspicious message contains. A first SIEM connector (Splunk) is
planned in the [roadmap](ROADMAP.md); it is not a capability of this release.
Until then, SIEM evidence is supplied as an exported file.
