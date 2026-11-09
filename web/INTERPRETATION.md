# Evidence-linked interpretation

## Purpose and behavior

Interpretation policy `evidence-interpretation-v1` produces deterministic text
from saved evidence. It performs no network access and uses no language model.
The web summary, indicator overview and PDF use the same interpretation model.
New worker and CLI reports include an `interpretation` object in saved JSON.

Opening an older report derives the model from its saved evidence after the
existing owner check. The detail API adds top-level `interpretation` and
`interpretation_origin` fields; it does not rewrite the original `report` or
request provider data. Downloaded original JSON remains unchanged. New reports
return `interpretation_origin: saved`; old reports return
`derived_from_saved_report`. No database migration is required.

## Meaning of the counts

- A matching event is one saved source event, counted once even if several rules
  or message indicators match it. Duplicate log rows remain separate events.
- Normalized indicators group occurrences by type and match value. URL fragments
  are excluded by the existing match-key policy; path and query case remain
  significant. An event can support several indicator rows.
- Finding categories overlap and must not be added together. Full URL, host-only,
  CONNECT destination, proxy denial, HTTP 2xx and HTTP 403 without an explicit
  denial are separate observations. A status does not prove a download or
  attribute a response to the origin server.
- DNS-only means a DNS match with no proxy match in the supplied scope. Missing
  logs and scope filters prevent a conclusion that no connection occurred.
- File hashes are not observable in these DNS/Squid destination fields. A missing
  local match, an unsupported lookup or a provider `not_found` result does not
  establish safety.
- Provider results attach to the exact selected typed indicator. Relationships
  returned for a hash are not inherited as reputation for another message domain.
  A positive provider result does not create a local event or compromise verdict.

## Coverage and evidence references

Coverage distinguishes an absent source from a supplied source with no accepted
rows. Rejected log rows, parsing warnings, time/client exclusions, message
extraction notes, skipped MIME attachment parts, unverified header policy,
normalization notes and unresolved provider outcomes appear as review gaps.
Message attachment/extraction notes do not increase rejected log-row counts.

References use JSON paths into the original saved report. The web opens the
referenced event, source diagnostic, message occurrence, scope or provider result
as text, retaining source line and byte offsets where available. It does not
navigate to an indicator URL. PDF references use source event indices, source
line numbers and byte intervals. Indices are zero-based; source line numbers
are one-based. A byte interval is start-inclusive and end-exclusive.

The model summarizes up to 200 indicator rows, prioritizing local matches and
then linked provider context, and samples at most 50 event/occurrence references
per row/finding. The web shows up to 20 reference buttons per block. The PDF shows
up to 50 indicator rows and shorter reference samples. All limits are disclosed;
complete original occurrences, events and provider results remain in saved JSON.
These display limits do not change event totals or source matching behavior.

## Verification

Local tests cover deduplication, overlapping rules, URL semantics, CONNECT,
proxy denial versus status, scope, rejected rows, MIME/header gaps, missing
sources, exact provider association, reference resolution, sampling and legacy
read-only rendering. API tests check ownership before interpretation.

On the target Windows/Docker workspace run:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/start.ps1
powershell -ExecutionPolicy Bypass -File scripts/test-reliability.ps1
python web/smoke.py
powershell -ExecutionPolicy Bypass -File scripts/test-investigation.ps1
```

Expected: 26 isolated database tests, smoke PASS and seven acceptance cases.
The database tests include interpretation persistence and read-only legacy
projection/PDF export. Acceptance checks interpretation basis/counts, a rejected
row gap, a MIME attachment gap and query-case matching semantics. These commands
must be run on the target machine; local unit/DOM/PDF checks do not replace them.
Use Ctrl+F5 after updating to load the current web assets. Review a new report and
an older saved report; evidence buttons must open the original referenced data.
