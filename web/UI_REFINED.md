# Refined Casefile/Ledger integration

Implemented against the approved bilingual Casefile/Ledger reference. All report
numbers and explanations come from the selected saved report and its saved or
server-derived interpretation. No sample data is injected into live reports.

## Interface

- Overview: shortcuts first, explained finding/meaning/unknown/next check,
  supporting CASE RECORD, compact local indicator preview, coverage notes and
  separate optional external context. The former case.json hero is removed.
- Evidence: searchable/filterable indicators with one Review evidence action per
  row. The inspector shows readable source facts and an original-record selector;
  raw JSON is collapsed. Linked provider context remains independently accessible.
- Timeline: source-order thread, 50 events per page. Only explicitly saved,
  valid uncovered intervals become hollow dashed gaps. A file-hash limitation
  never implies a timed gap. Source timestamps remain UTC.
- Sources & privacy: provider results, source/scope and sharing views. Processing
  stages and technical source metadata are collapsed. Overview has no redundant
  second navigation row. All seven original capabilities, including full JSON
  viewing/downloading, remain reachable.
- History, authentication, upload and explicit sharing review use the same token
  system and local language/theme controls. Native keyboard-accessible controls
  and dialogs are retained. Indicator/timeline pagination does not create new
  server requests or change original counts.

## Localization and data integrity

Locale resources are in static/locale-resources.js. static/locale.js translates
UI messages and parameterized presentation phrases, not evidence JSON, API fields,
input values, credentials or filenames/usernames. Unknown provider labels and
original diagnostics can remain in their source language. Do not silently rewrite
provider malware labels or original records to make them appear translated.

Language defaults to a saved preference, then the browser's Arabic preference,
otherwise English. Theme follows saved preference/system scheme. Storage-denied
browsers can still use both switches during the session. Fonts are local WOFF2
files with bundled SIL OFL licenses. Arabic uses IBM Plex Sans Arabic 400/500/600;
English uses Space Grotesk/IBM Plex Sans, and technical data uses IBM Plex Mono.

UI locale/theme preference is local presentation only. Backend privacy policy,
review binding/expiry/consumption, auditing, ownership, queue and report data are
unchanged. Merely opening a view performs no provider lookup. Source strings are
rendered using textContent, never interpreted as HTML.

The PDF endpoint/export is retained in English. Arabic PDF shaping, mixed-script
layout and pagination are a separate planned deliverable, not claimed here.

## Checks

From the project root:

    python -m unittest discover -s tests -v
    python -m unittest web.test_workspace web.test_preview web.test_privacy web.test_pdf web.test_interpretation web.test_worker_core web.test_refined_assets -v

Optional portable DOM/interaction checks (Node 20.19+; use Node 24 LTS):

    cd ui_tests
    npm install
    npm test

ui_tests contains synthetic, parser-generated fixtures only. Its tests mock the
API rather than making external enrichment requests. Core narrative scenarios
cover full URL, host-only, CONNECT, denial vs HTTP 403, DNS-only, unmatched,
empty/filtered/rejected inputs, hashes and mixed/externally enriched outcomes.

Target deployment checks and the manual visual gate remain required; see
UI_REFINED_VERIFICATION.md. A passing DOM test does not prove browser layout.
