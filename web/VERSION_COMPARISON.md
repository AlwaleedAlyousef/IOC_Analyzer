# Saved-version comparison

Open a completed reanalysis report and choose Compare versions. The parent is the
initial baseline. The optional baseline selector pages through linked case
versions; pending/failed candidates without a completed report are disabled.
Every API request also checks ownership, complete owned ancestry, distinct IDs,
the same original-ancestor case and saved reports. Matching filenames do not
establish a relationship. An explicitly chosen baseline can be newer than the
selected report, so the labels remain Baseline and Selected, not Before/After.

## Read inputs before interpreting differences

1. Original message, DNS and proxy presence/size/byte fingerprints are compared.
   Same content with a different name is identified separately. Fingerprints are
   calculated from the original saved job bytes; full hashes stay collapsed.
2. Saved start/end/client/header/boundary scope is shown side by side. Equivalent
   timezone representations compare equal. A missing scope field is unknown,
   distinct from an explicitly unrestricted null value.
3. Saved normalization/schema/input-format metadata is retained in optional
   details. Not all historical reports record matching engine versions.
4. Local indicator and matching-record differences follow the context. Provider
   snapshots remain in a separate optional section.

The context statement does not claim that matching engines are identical or that
real-world activity changed. Current reanalysis copies the original input bytes
and local filter options; this feature does not introduce editing/replacing the
inputs of a rerun. Identical local results are an expected valid comparison.

## Difference semantics

Distinct indicators use the existing saved normalization keys, including URL path
and query case. The comparison reads complete saved occurrences/matches/timeline,
not the interpretation's limited indicator/reference sample. For a shared value,
changes to occurrence count, eligibility, supporting record content, rules or
links are identified. Each side links to its own saved occurrence or event.

Matching records use a multiset of saved content: source, saved event fields and
raw source line with line-ending differences removed. Source line numbers, byte
positions, event indices and whole-file fingerprints are not event identity.
Repositioning an identical record does not make it a new record; repeated identical
rows still count separately. This is a comparison of saved representations, not
an assertion that identical rows describe the same real-world transaction.
Modified content can appear once on each side. A record missing from one result
does not establish that activity stopped or started. An event shared by multiple
indicators is counted once in the overall record comparison.

Difference tables page independently at 25 rows. Full counts are retained and all
rows are reachable. Evidence actions first open the correct report version, then
resolve that side's saved reference. Raw technical evidence remains collapsed.
Unchanged records are summarized by count and remain available in original reports.

Coverage details preserve unknown counts instead of fabricating zeros. External
rows compare saved request/status summaries and indicate snapshot inequality,
which can include retrieval metadata. They never create local events or a verdict.
Manual notes, shared titles and review states are not immutable report deltas and
are not included in this evidence comparison.

## Read-only boundaries

GET /api/jobs/{id}/comparison defaults to the saved parent. Optional parameters:
baseline UUID, indicator_page and event_page (nonnegative, at most 1000000).
Both reports are fetched in a repeatable-read, read-only owner-scoped snapshot.
Projection occurs after that snapshot is read. No job/profile/report is created,
no parser or matching run is invoked, and no provider is queried. Invalid/incomplete
historical snapshots receive an explicit unsupported/incomplete response.
The comparison is derived on request, not saved back into either original.
JSON/PDF exports, current privacy controls and all seven report views are unchanged.

## Verification and target acceptance

- 265 local Python checks passed: 203 core (14 comparison tests) + 62 web
  (six comparison route/authentication contracts).
- All six DOM suites passed, including bilingual comparison, no automatic
  comparison requests, content-safe rendering, scope-first order, duplicate-row
  pagination, unchanged language preference/selection, source-version links,
  optional context, error states and stale response/logout clearing.
- All seven SQL comparison tests passed against isolated PostgreSQL/WASM through
  a development-only bridge. They exercise same-case selection, foreign owners,
  unrelated filenames, missing/pending/unsupported reports, foreign/cyclic
  ancestry and unchanged saved records with no implicit profile creation.
  This is not deployment psycopg/Docker verification.
- The isolated Docker suite now expects 50 checks: 26 queue/reputation + 9 analyst
  + 8 history + 7 comparison. Target execution and the updated smoke remain
  required. Smoke waits for a local rerun, compares unchanged local snapshots,
  checks owner denial and verifies both originals remain identical.
- Actual desktop browser layout, keyboard and readability review remain manual.
  Mobile refinement and Arabic PDF remain separate/deferred work.

After installation:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/start.ps1
powershell -ExecutionPolicy Bypass -File scripts/test-reliability.ps1
python web/smoke.py
```

Refresh with Ctrl+F5. Open a completed reanalysis, choose Compare versions and
confirm the baseline ID, inputs/scope and unchanged-result wording where expected.
Try the baseline selector, evidence actions, both languages and keyboard focus.
Opening comparison must not start another investigation or outbound lookup.
