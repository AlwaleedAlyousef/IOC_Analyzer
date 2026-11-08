# IOC Analyzer roadmap

## Current enrichment scope

- VirusTotal: selected existing reports.
- AbuseIPDB: selected global IP community report context.
- abuse.ch: independently optional URLhaus and ThreatFox lookups.
- Preserve provider provenance and separate provider relationships from local
  network observations. Keep all services optional and require selection.

## Privacy controls

- Default local mode, deployment-level enrichment blocking, reviewed disclosures
  and owner-scoped outbound-attempt audit are implemented in the web app.
- Production secret handling, organization roles, retention management, TLS and
  infrastructure egress controls remain deployment/security work.

## Deferred

- AlienVault OTX as an additional optional provider after the current providers
  have been validated and a clear added use case justifies maintenance.
- English / Arabic UI and PDF language options. Current code, comments and user
  strings remain English.
- Bespoke visual identity and further report layout refinement.
- AI-assisted explanation after evidence handling and provider integrations are
  stable; explanations must remain grounded in saved evidence.
- MalwareBazaar is outside the initial enrichment release. No sample retrieval
  or execution is part of the current product workflow.

## Acceptance checkpoint

- Controlled benign live Zeek/Squid evidence can be verified through the web
  queue in seven explicitly defined cases. Target-machine execution remains
  required for each release that changes these paths.
- Review interpretation, data-quality wording, privacy trace and PDF clarity
  against these cases before prioritizing new features.
