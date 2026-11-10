# Case history

History now searches all owned investigation versions, rather than only the latest
100 jobs. The existing /api/jobs array contract is retained for compatibility;
the workspace uses the new read-only /api/history envelope.

## Reading the list

- A custom case title appears above the original filename. User titles and exact
  filenames remain original plain text in both UI languages.
- Processing status retains all existing meanings and wording. Case review is a
  separate column and filter; it is a shared manual case state, not a verdict or
  proof that each version was reviewed.
- Filename, case title, version ID and root case ID can be searched. Search is
  literal substring matching, including percent/underscore, not SQL wildcards.
- Processing, review and direct-version note filters work together on the server.
  A saved note or manual assessment counts as an analyst record; metadata edits
  do not. A note filter applies to individual versions.
- Group linked versions is initially selected. Each case shows its latest version
  matching all current filters; an older version may appear if the newer version
  does not match. View versions shows linked versions under the same active
  filters; Show all cases returns to the grouped list.
- The normal pencil badge still means a note on the displayed version. A separate
  Notes on other versions badge means another version carries the note. Case
  sharing does not silently tag unannotated siblings.
- Summary cards describe all matching cases/versions, not just the current page.
  Navigation count describes all account-owned versions.
- Previous/next navigation uses 25-row keyset pages with a timestamp/UUID tie-break.
  Changing filters resets pagination. A cursor cannot be reused with different
  filters. No fixed 100-row cutoff is applied by the new endpoint.

## Boundaries

Ancestry follows account-owned originals through account-owned descendants, up to
1000 links. Foreign, missing, cyclic or deeper ancestry stays visible as Linked
case unavailable without borrowing another case's profile. Identical filenames
are never a grouping key. Reads use a repeatable-read, read-only snapshot; they do
not create virtual case profiles or contact any external service.

New jobs can appear above a cursor while browsing. Use Refresh or return to the
first page to see them. Each request is consistent; the complete sequence of pages
is not a frozen multi-request snapshot when records/statuses are changing.
Recursive ancestry, literal title search and filtered counts still scan relevant
owned records. This batch does not claim measured production-scale performance.
Two startup indexes support owner/parent lookup and deterministic date/ID order.
Code rollback retains these indexes and all existing analyst records.

The original saved report JSON, PDF and seven report capabilities are unchanged.
Mobile refinement, Arabic PDF, version comparison and assignment remain separate.

## Verification

- 245 local Python checks: 189 core + 56 web checks, including six new history
  filter/cursor/authentication contracts.
- All five DOM suites pass, covering the existing report/scale/privacy/workflow
  behavior and bilingual history, safe text, separate status/notes, case drilldown,
  paging/filter resets, errors, focus and stale-session response isolation.
- All eight new SQL integration cases also pass through a test-only bridge to an
  isolated PostgreSQL/WASM engine. This exercises the actual SQL and read-only
  transactions; it is not the deployment's psycopg/Docker transport.
- The isolated Docker reliability script now includes the same eight history
  tests: expected total 43 (26 queue/reputation + 9 analyst + 8 history).
  Docker/PostgreSQL target execution and the updated web smoke remain required.
- Real-browser desktop typography/keyboard checks remain a manual acceptance
  step. DOM checks do not prove visual quality. Mobile remains owner-deferred.

After installation run:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/start.ps1
powershell -ExecutionPolicy Bypass -File scripts/test-reliability.ps1
python web/smoke.py
```

Refresh the browser with Ctrl+F5. Check in both languages: a renamed case title;
two identical filenames from unrelated originals; notes on one version only;
processing vs review filters; all-version drilldown and return; next/previous
pages where available. Opening history must not trigger provider queries.
