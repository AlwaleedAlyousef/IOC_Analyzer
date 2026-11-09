# Analyst note tag

The history message cell now shows a neutral pencil badge: Analyst note / ملاحظة
محلل. Existing processing-status labels and state codes are unchanged, including
Completed with issues / مكتمل مع ملاحظات. No mobile layout change is included.

A badge means at least one saved note or assessment was attributed to this exact
investigation version. Renaming a case or changing review status does not add it.
Notes shared in the linked case workspace do not automatically tag every version.
This preserves the original version attribution and avoids confusing filenames.

The /api/jobs query adds only a has_analyst_note boolean from an owner-restricted
EXISTS query, not note text or an extra per-row network request. Startup adds a
partial owner/job index for note/assessment events; no original records change.
The badge is updated locally after a confirmed current-session save and from the
normal server history refresh. Source/job IDs are matched rather than filenames.

Local verification covers both languages, identical filenames, different note
flags, unchanged processing labels, missing/false flags, immediate save updates
and unknown IDs. A local API contract check verifies the query scope. A new
PostgreSQL test checks direct-version attribution, metadata-only changes, other
owners and assessment handling; it requires target execution. The expected
isolated reliability count is now 35 (34 previous + 1 new).

Install, restart scripts/start.ps1 and refresh with Ctrl+F5. Run the updated
reliability script and web/smoke.py; smoke now checks false flags after metadata
changes, true after a saved assessment, and false on an unannotated rerun.
Rollback restores code only and leaves the harmless added index and notes intact.
