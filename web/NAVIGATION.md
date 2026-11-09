# Report navigation

The report retains all seven views and their original content. Primary sections
reduce the number of competing choices without removing investigation features.

| Primary section | Detail views |
| --- | --- |
| Overview | Investigation summary; Reputation context |
| Evidence | Indicators; Event timeline |
| Sources & privacy | Sources & scope; Privacy & sharing |
| View JSON action | Saved JSON, including a Download JSON action |

Each primary section names its two detail views in the navigation. It remembers
the last detail selected while reviewing the same report. Opening another report
starts at Investigation summary. Within the detail tab list, Left/Right and
Home/End select and focus a tab. Primary section buttons use normal Tab/Enter
keyboard navigation. Panels expose their corresponding tab labels.

The summary includes shortcuts with saved counts for indicators, matching events,
coverage notes and requested reputation services. Coverage notes remain in the
summary; that shortcut focuses the existing notes heading. Other shortcuts open
the appropriate detail view. These shortcuts do not initiate analysis or lookups.

View JSON opens a labeled modal with the complete original saved JSON. Download
JSON retains the existing download behavior. Close JSON or Escape returns to the
report. Signing out or an expired session closes the modal and clears its data,
as well as existing evidence and report content. No API, database, matching,
provider, PDF or saved report format changes are included in this update.

After replacing the update files, rebuild with scripts/start.ps1 and use Ctrl+F5
in the browser. Verify all three sections and both details within each, summary
shortcuts, evidence references, indicator search/filtering, View JSON, JSON
download and PDF export. Repeat on a narrow viewport and with keyboard navigation.
The standard web/smoke.py check remains available for the server workflow; it
does not substitute for a manual browser review of the navigation layout.
