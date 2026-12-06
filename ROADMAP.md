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

- A single `Source adapter` interface that turns any input into normalized
  events with exact provenance (source, record location, original record and,
  for SIEMs, the query that returned it).
- Normalized event fields aligned with the **Elastic Common Schema (ECS)**
  where it fits.
- Zeek DNS and Squid move behind this interface with no change in results.

**Done when:** existing Zeek/Squid tests, saved reports and the acceptance
cases pass unchanged through the new interface.

Status: implemented in `ioc_analyzer/sources.py`. Two evidence lanes (`dns`,
`proxy`) define the fields shared code may rely on; adapters are validated against
them. Reports from the full web path are byte-identical to the previous code for
six bundled scenarios (`web/test_golden_reports.py`). Example fixtures are now kept
byte-exact on every platform. Limitation: one source per lane in an investigation.

### Phase 3: Generic file input

- One generic CSV/JSON adapter with an explicit field mapping, covering exports
  from SIEMs, firewalls and proxies.
- Vendor-specific file parsers (FortiGate, Palo Alto, Windows DNS) are **not**
  in this phase. Phase 5 decides which, if any, are needed.

**Done when:** an export from at least one real tool type can be mapped and
investigated with the same evidence and report quality as Zeek/Squid.

### Phase 4: First SIEM connector (Wazuh / Elastic)

- Read-only connector to Wazuh / Elastic (OpenSearch/Elasticsearch query API).
- Lab environment with a running instance and synthetic data for acceptance.
- Saved queries, time range and index are part of the evidence and report.
- Splunk and Microsoft Sentinel are **not** started until Phase 5 justifies them.

**Done when:** an analyst can run an investigation against the lab SIEM without
uploading log files, and the report traces every finding to its SIEM record and
query.

### Phase 5: Market validation

- Demonstrate a working Phase 3/4 build to SOC analysts.
- Learn their log sources, SIEMs and current incident report process.
- Use the findings to choose the next source or SIEM, if any.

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
- Additional SIEM connectors beyond the first one.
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
