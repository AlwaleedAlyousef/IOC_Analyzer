# IOC Analyzer roadmap

## Product focus

Every feature must serve one question:

> **A suspicious message arrived. Did anything in our network contact what it
> contains, and what defensible report can the analyst give?**

IOC Analyzer is the **investigation layer on top of existing log sources and
SIEMs**. It is not a SIEM: it does not ingest, retain or correlate logs
continuously. It extracts indicators from a message, retrieves matching evidence
from the supplied files or a connected SIEM, preserves exact provenance and
produces a report that states what the evidence supports and what it does not.

### Scope rules

1. **The focus test.** A new feature must directly serve the question above.
   Otherwise it is deferred.
2. **Depth before breadth.** One source or SIEM is completed, tested and
   documented before work starts on the next. No two integrations in parallel.
3. **One source interface.** Every evidence source (file parser or SIEM
   connector) goes through the same adapter interface. The UI, interpretation
   and reports contain no source-specific code.
4. **Read-only integrations.** SIEM connectors only read. Each query sent is
   saved as part of the evidence.

## Delivery plan

### Phase 1: Foundation hardening

Status: done. CI passes on Linux and Windows; target smoke, isolated database
tests and live acceptance passed on 2026-12-06.

- Keep the existing test suites green on Windows and Linux.
- Continuous integration on GitHub Actions for core, web, database and UI tests.
- Login attempt limiting.
- Deployment setting to disable open registration.

**Done when:** every push runs all suites automatically, and brute-force login
and open sign-up are blocked by default in the web deployment.

### Phase 2: Source adapter architecture

Status: done. Live acceptance passed on the target deployment on 2026-12-06.

- A single `Source adapter` interface that turns any input into normalized
  events with exact provenance (source, record location, original record and,
  for SIEMs, the query that returned it).
- Normalized event fields aligned with the **Elastic Common Schema (ECS)**
  where it fits.
- Zeek DNS and Squid move behind this interface with no change in results.

**Done when:** existing Zeek/Squid tests, saved reports and the acceptance
cases pass unchanged through the new interface.

Implemented in `ioc_analyzer/sources.py`. Two evidence lanes (`dns`,
`proxy`) define the fields shared code may rely on; adapters are validated against
them. Reports from the full web path are byte-identical to the previous code for
six bundled scenarios (`web/test_golden_reports.py`). Example fixtures are now kept
byte-exact on every platform. Limitation: one source per lane in an investigation.

### Phase 3: Generic file input

Status: done. A real Splunk 10.6 CSV export gave the same matches and rows as the
original Zeek/Squid logs on 2026-12-06 (`lab/splunk/`), and live acceptance passed.

- One generic CSV/JSON adapter with an explicit field mapping, covering exports
  from SIEMs, firewalls and proxies.
- Vendor-specific file parsers (FortiGate, Palo Alto, Windows DNS) are **not**
  in this phase. Phase 5 decides which, if any, are needed.

**Done when:** an export from at least one real tool type can be mapped and
investigated with the same evidence and report quality as Zeek/Squid.

Status: implemented in `ioc_analyzer/mapped.py`, with presets for ECS JSON Lines
and Splunk CIM CSV (Network Resolution and Web) and a custom mapping for any other
CSV or JSON Lines export ([guide](docs/LOG_FORMATS.md)). ECS and Splunk CIM exports
of the bundled Zeek/Squid events give the same matches, timeline and findings
(`tests/test_mapped.py`, `web/test_source_formats.py`). The mapping is saved in the
report as provenance. User-facing wording no longer names Squid for proxy evidence.
Real Splunk exports led to two parser changes: Splunk's `_time` format with a zone
suffix (`GMT`, `+03`) is accepted and ambiguous zone names are refused, and proxy
rows without a request method are kept as in the Squid parser.

### Before Phase 4: Splunk data check

- Ask 2–3 SOC analysts whether their DNS and proxy logs are ingested into Splunk,
  and under which sourcetypes or data models.

**Done when:** the answers confirm that DNS and proxy evidence is searchable in
Splunk at their organizations, or the SIEM choice for Phase 4 is revisited.

### Phase 4: First SIEM connector (Splunk)

- Read-only connector through the Splunk REST API.
- Queries are written in SPL. Each SPL query, its time range and the index or
  data model it searched are saved in the report as part of the evidence.
- Field mapping to the Splunk Common Information Model (CIM): the
  **Network Resolution** data model for the `dns` lane and the **Web** data model
  for the `proxy` lane. The CIM mapping is added next to the existing ECS mapping
  in `ioc_analyzer/sources.py`, which stays.
- Lab: Splunk in Docker with the free license, loaded with the existing Zeek and
  Squid lab logs. Results are compared with the Phase 2 reference reports
  (`web/test_golden_reports.py`). Splunk Free has no user authentication, so
  token handling must also be checked against a trial or developer license.

**Done when:** an analyst can run an investigation against the lab Splunk without
uploading log files, and the report traces every finding to its Splunk record and
the SPL query that returned it.

### SIEM order

- **Microsoft Sentinel (KQL)** is the second SIEM. Work starts only after Phase 5
  market validation.
- **IBM QRadar** is excluded: its SaaS offering was sold to Palo Alto Networks
  and its product future is unclear.
- **Elastic and Wazuh** are deferred until a customer asks for them.

### Phase 5: Market validation

- Demonstrate a working Phase 3/4 build to SOC analysts.
- Learn their log sources, SIEMs and current incident report process.
- Use the findings to choose the next source, and to confirm or change the start
  of the Microsoft Sentinel connector.

**Done when:** the next priority is chosen from analyst feedback, not
assumptions.

### Phase 6: Arabic PDF report

- Arabic PDF alongside the existing English PDF, from the same saved evidence.
- Priority may move earlier if Phase 5 shows the report itself is the product.

## Frozen until the phases above are validated

- Additional enrichment providers (including AlienVault OTX). Existing
  VirusTotal, AbuseIPDB and abuse.ch integrations are maintained, not expanded.
- AI-assisted explanation. When revisited, it must stay grounded in saved evidence.
- Further version comparison features.
- SIEM connectors beyond Splunk, in the order set under "SIEM order".
- Mobile refinement.
- MalwareBazaar, sample retrieval or execution.

## Later (after pilot feedback)

- Enterprise deployment and security: organization roles, retention,
  backup/restore, production secret handling, TLS and infrastructure egress policy.
- Case assignment between analysts.
- Pilot and product release.

## Delivered so far

- **Evidence-linked interpretation:** shared web/JSON/PDF model, indicator
  overview, evidence navigation and coverage gaps.
- **Enrichment and privacy:** optional VirusTotal, AbuseIPDB and abuse.ch
  (URLhaus, ThreatFox) lookups with provenance. Default local mode,
  deployment-level enrichment blocking, reviewed disclosures and owner-scoped
  outbound-attempt audit.
- **Refined interface:** Casefile/Ledger interface with Arabic/English UI, RTL
  and light/dark themes (see `web/UI_REFINED_VERIFICATION.md`).
- **Analyst case workflow:** case title/status, append-only analyst notes and
  version-attributed assessments with a stable case identity across reruns
  (see `web/ANALYST_WORKFLOW.md`).
- **Case history:** title search, review/note filters, linked-version grouping
  and server-side pagination (see `web/CASE_HISTORY.md`).
- **Version comparison:** read-only same-case comparison of inputs, indicators,
  records and optional external snapshots (see `web/VERSION_COMPARISON.md`).

### Open acceptance gates

- Controlled benign live Zeek/Squid evidence is verified through the web queue
  in seven defined cases. Target-machine execution remains required for each
  release that changes these paths.
- Target smoke and live acceptance (`web/smoke.py`,
  `scripts/test-investigation.ps1`) and actual-browser visual review are still
  pending for the delivered features above. The isolated database suite
  (`scripts/test-reliability.ps1`) passed 50/50 on 2026-12-06.

Passing these tests does not establish production readiness or replace the
enterprise deployment and security work.
