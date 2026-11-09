# Analyst case workflow: first delivery

This batch begins Phase 2. It adds case titles, independent review status,
append-only analyst notes/assessments and attributed change history. It does not
complete Phase 2: comparison, broader history filters/pagination and assignment
are separate remaining work. Mobile refinement remains owner-deferred.

## Using the feature

Open a saved investigation, then choose **Analyst notes & review** in CASE RECORD.
The same action is localized in Arabic. Save a case title and one of Unreviewed,
In review or Closed. Closed is a review-workflow state, not a safety verdict and
not a background-job status. An analyst can explicitly return a case to In review.
A shared case status does not imply every newly created version was reviewed;
version-specific assessments remain separately attributed.

Case title/status/notes are shared across linked reanalysis versions using the
original ancestor job as the stable case ID. Each note/assessment records the
specific investigation version, database timestamp and authenticated username.
An assessment of an old version does not become an assessment of a newer version.

Notes/assessments have no application edit/delete operation. Add a follow-up to
correct an earlier statement. Title/status changes retain before/after values,
author and timestamp. History uses 25-entry cursor pages. No team/organization
roles, assignment or cryptographic tamper resistance is claimed: database admins
retain their normal privileges. The feature remains scoped to the current owner.

Saving a note does not submit unsaved title/status changes. Drafts stay in browser
memory only, survive language switching and same-case dialog reopening, and clear
on logout or switching investigations. They are not automatically saved. Use the
explicit buttons. A title/status conflict preserves your draft and requires an
explicit reload rather than silently overwriting newer changes. Reload replaces
title/status fields with the saved values. Note retries reuse an idempotency ID.

## Evidence and privacy boundary

The feature reads job ancestry but never changes original uploads, options,
processing status, saved report JSON, interpretation or PDFs. Notes and assessments
are manual records outside the forensic report. Existing JSON/PDF exports do not
include them in this batch; the interface explicitly says so. No provider request
is triggered by these operations; the existing enrichment review controls remain.

API routes (all owner-scoped):

- GET /api/jobs/{id}/case: virtual/default profile plus paged activity; no implicit
  record creation. `before` is a positive sequence cursor.
- PATCH /api/jobs/{id}/case: revision plus title and/or review_status; conflicts
  return 409. Author/owner fields supplied by clients are rejected.
- POST /api/jobs/{id}/case/entries: entry_id UUID, kind note/assessment and body.
  Same-ID/same-content retries are idempotent; changed content/version returns 409.

Titles are 1–120 plain-text characters after trimming. Entry bodies are 1–8000
characters and preserve the entered text, including whitespace. Whitespace-only
and NUL-containing entries are rejected. All displayed user text uses textContent.

## Database and deployment

Startup adds case_profiles and case_events using the existing transaction/advisory
lock initialization. There is no backfill rewriting jobs and no destructive
migration. A profile is created only on a write. The root resolution checks owner
at every ancestor and rejects cycles/broken ancestry. Metadata writes lock the
profile and check its revision; notes and history are written transactionally.

Restart via scripts/start.ps1 after installing; requirements explicitly require
Pydantic 2 for validation. Both web and worker use the updated initialization.
Do not replace .env or remove Docker volumes.

The installer backs up code and refuses unknown local edits. Code rollback does
not drop the new database tables or delete analyst records. Keep these records
with your normal database backups. Retention/deletion policy and versioned
migration tooling remain part of the enterprise-operation phase.

## Verification

238 local Python tests passed (189 core + 49 web). The new workflow contributes
12 local route/validation/storage-contract checks. Existing UI/privacy checks and
new Arabic/English analyst-dialog checks passed: original text/XSS, stable retry
ID, draft preservation, metadata conflict, history cursor UI, unchanged evidence
and stale-session isolation. The existing 62-indicator/600-event fixture remains.

Eight real SQL integration cases are added to web/test_case_workflow_db.py:
virtual read, shared ancestry/history, ownership, revision conflict, note
idempotency, tied-timestamp paging/version attribution, concurrent updates and
foreign ancestry. They must run in an isolated ioc_test_ database, never the
application DB. Updated scripts/test-reliability.ps1 runs 26 previous + 8 new
cases (34 expected). These SQL cases are not claimed as run in the sandbox.

After installation run:

    powershell -ExecutionPolicy Bypass -File scripts/start.ps1
    powershell -ExecutionPolicy Bypass -File scripts/test-reliability.ps1
    python web/smoke.py

The smoke check now exercises analyst records, cross-owner rejection, idempotency,
linked-version context and immutable original reports. It creates test accounts,
notes and jobs in the local application DB, as the existing smoke workflow does.
Actual-browser desktop review and target SQL/smoke acceptance remain pending.
Arabic PDF and mobile improvements remain separate future work.
