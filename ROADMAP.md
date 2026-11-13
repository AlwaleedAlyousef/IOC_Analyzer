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

## Approved delivery sequence

1. Evidence-linked interpretation: implemented with shared web/JSON/PDF model,
   indicator overview, evidence navigation and coverage gaps. Current release
   awaits target-machine database, smoke and live acceptance verification.
2. Analyst case workflow: pending.
3. Enterprise deployment/security: pending, including organization controls,
   retention, backup/restore, secret handling and infrastructure egress policy.
4. Bespoke design and localization: pending; English remains the current default.
5. Pilot and product release: pending verification and pilot feedback.
6. Optional expansion: deferred until the earlier phases are validated.

Completion of interpretation tests does not establish production readiness or
replace the enterprise deployment/security phase.


<!-- refined-ui-update-2026-11 -->
## Refined interface checkpoint (supersedes earlier deferred-design notes)

The approved refined Casefile/Ledger interface is now integrated with saved report
data, Arabic/English UI and RTL. Local checks passed; actual-browser visual gates
and target database/smoke/live acceptance need verification. Arabic PDF remains
planned. Existing analyst-workflow/enterprise/pilot phases are not marked complete.
See web/UI_REFINED_VERIFICATION.md for the explicit acceptance checklist.


<!-- analyst-workflow-update-2026-11 -->
## Phase 2 first batch

Case title/status, append-only analyst notes and version-attributed assessments
are implemented and locally checked. The original ancestor job supplies a stable
case identity across reanalysis versions. Target SQL/smoke verification remains
pending. Phase 2 is not complete: comparison, advanced history filters/pagination
and assignment remain planned. Mobile refinement is owner-deferred.
See web/ANALYST_WORKFLOW.md for boundaries and acceptance steps.


<!-- case-history-update-2026-11 -->
## Case history delivery

Implemented title search, independent review/note filters, linked-version grouping
and server-side history pagination. Target Docker/smoke and desktop review remain
acceptance gates. Version comparison, mobile refinement and Arabic PDF remain planned.


<!-- version-comparison-update-2026-11 -->
## Version comparison delivery

Implemented read-only same-case version comparison: input/scope context, local
indicator/rule/record differences, paged evidence references and optional external
snapshots. Target 50-check Docker/smoke and desktop review remain acceptance gates.
Mobile refinement, Arabic PDF and enterprise operation remain separate milestones.
