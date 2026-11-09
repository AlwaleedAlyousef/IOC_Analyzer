# Refined UI verification record

Date: 9 November 2026 (Asia/Riyadh).

## Passed locally

- 189 core/parser/provider/interpretation unit tests.
- 37 web/session/privacy/worker/PDF/static-asset tests, including four new asset
  delivery checks. This is 226 local Python checks in total.
- Actual app DOM checks in Arabic and English: 62 indicators/600 parsed DNS
  events; 50-row paging; filter reset; 14 narrative scenarios; four provider
  views including cached success and error; no saved-report mutation or new
  provider requests; exact username/filename retention; HTML injection treated
  as plain text; selected evidence/filter retention across language switching;
  all seven views; logout clears displayed original records.
- Sharing integration: policy disabled/default-local behavior, exact sensitive
  URL and destination display, cancellation creates no job, acknowledgement
  required, confirmation carries review ID, returning local clears choices.
- Local font assets and licenses, no remote font requests, safe text insertion.
- Token-level text contrasts exceed 4.5:1 in the checked light/dark text/button
  and local/external heading pairs. This does not establish full WCAG conformance.
- Installer preflight, refusal of unknown local edits before mutation, dry run,
  backup, idempotent installation and exact guarded rollback all passed.

## Required on the target deployment

From PowerShell in the project folder after installing the update:

    powershell -ExecutionPolicy Bypass -File scripts/start.ps1
    powershell -ExecutionPolicy Bypass -File scripts/test-reliability.ps1
    python web/smoke.py
    powershell -ExecutionPolicy Bypass -File scripts/test-investigation.ps1

Expected integration count remains 26 (the UI update adds no DB schema changes).
The updated smoke check now checks the locale/readout modules and Arabic font.
This document does not claim these target checks were rerun in the sandbox.

## Manual visual/usability gate — pending

Check 360, 390, 768 and 1440 CSS-pixel widths, plus 200% zoom, in actual browsers.
Check both themes/languages, not only the small preview. Use a larger synthetic
or authorized investigation; do not send sensitive customer data for testing.

- No horizontal page overflow; wide tables scroll inside their own focusable
  container. Buttons, labels, dialogue content and long IOC values stay usable.
- Focus is visible; keyboard reaches group tabs, subviews, filters, paging,
  evidence/JSON dialogs and sharing cancel/confirm. RTL arrow keys follow RTL.
- Summary answers what was found, what supports it, what remains unknown and a
  next check. Evidence adds time/client/request/result/source facts rather than
  duplicating the summary. Record-specific explanations may be retained where
  needed to prevent misinterpretation.
- All seven original views are discoverable. Local findings stay distinct from
  optional provider context; absent/unresolved data is never a safety verdict.
- Check Arabic glyphs, mixed-script values and actual computed contrast; static
  token contrast checks do not establish complete WCAG conformance.
- Ask reviewers to explain the finding/support/unknown/next step without coaching.
  Record confusion or duplicated text and fix it before marking this gate passed.

The sandbox could execute DOM tests but could not perform actual-browser visual
layout verification. No manual acceptance result is fabricated. English PDF is
retained; Arabic PDF output has not been implemented or verified in this batch.
