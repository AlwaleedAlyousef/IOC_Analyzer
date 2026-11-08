> Deployment privacy policy now takes precedence. External enrichment is disabled
> by default and requires an explicit server setting plus a fresh sharing review.
> See [PRIVACY.md](PRIVACY.md), including the updated reanalysis behavior.

# Explicit multi-indicator reputation lookup

The new creation form requires local preview and explicit selection before any
external lookup. Supported extracted kinds: MD5, SHA-1, SHA-256, domain, global IP,
and absolute HTTP(S) URL. The underlying extractor still does not find standalone
IPv6 tokens; this update does not change that extraction limitation.

## Use

1. Start with scripts/start.ps1 and refresh the browser.
2. Select the message and DNS/proxy logs as usual.
3. Enable reputation lookup, click Preview message indicators, and select up to
   three individual indicators. No indicators are preselected.
4. Review full URL values carefully before selecting them. Paths, userinfo and
   query values can expose private information. Changing the message clears the
   preview selection. Preview itself performs local extraction only.
5. Start the investigation. Only the selected values are eligible for lookup.

Preview is authenticated, limited to 100 distinct candidates in source order,
and excludes unverified headers, non-global IP addresses and URLs over 2048 bytes.
The server independently recomputes candidates from the submitted message and
rejects stale, forged, duplicate or over-limit selections. A URL's fragment is
removed under the existing normalization policy; path/query case and order remain
significant. Selecting a URL does not implicitly select its host or any other
indicator. Reanalysis inherits the saved explicit selection.

Only GET requests for existing reports are made. No files, message bodies or scan
submissions are sent. URL request identifiers use unpadded URL-safe Base64. A URL
lookup still discloses the selected URL to VirusTotal even though it is not a
scan submission. Cache hits do not send another provider request.

## Validation and persistence

File report IDs must be SHA-256. MD5/SHA-1 requests additionally require the matching
requested hash in returned attributes. Domain/IP identities must match. URL report
attributes must normalize to the selected URL; missing or different URL identity
is invalid_response. This conservative policy may reject provider canonicalization
that changes an otherwise equivalent URL. Unknown engine counts remain unknown.

Cache entries are owner- and credential-scoped; non-SHA256 cache keys also include
indicator type and a digest of the selected value. Existing SHA-256 cache entries
remain usable. The one-hour cache and shared four-per-minute / 500-per-day local
reservations remain unchanged. Provider-side limits can still be reached through
other consumers of the key. Saved results preserve type, selected value, source,
status, timestamps and original message occurrence references.

Existing saved reports are unchanged. Legacy automatic SHA-256 investigations require a new investigation with explicit
selection before external lookups can resume. Reviewed enriched reanalysis needs
a fresh sharing review. Reanalyze locally clears external provider choices.

PDF now includes provider result counts near the executive summary and detailed
provider results before the network timeline. No risk score, MITRE mapping or
AI verdict is inferred from provider reputation. The workspace header states that files are processed on this server. The privacy
view separately explains external indicator sharing.

## Verify

```powershell
powershell -ExecutionPolicy Bypass -File scripts/test-reliability.ps1
python web/smoke.py
```

The isolated database suite now contains 24 tests, including a selected-IP job and
cache reuse. Provider calls in that suite are mocked; no real key is used. Smoke
checks local preview and rejection of a forged selection before creating the
usual offline job. Unit checks:

```powershell
python -m unittest discover -s tests -p "test_reputation*.py" -v
```

For a live check, use examples/multi-indicator-message.txt with the existing sample
logs. Select at most three demonstration values. A missing report or local quota
deferral is not a safe verdict. Service terms and commercial licensing constraints
from REPUTATION.md still apply. No live multi-type request was made in development.

References:
- https://docs.virustotal.com/reference/file-info
- https://docs.virustotal.com/reference/url-info
- https://docs.virustotal.com/reference/url
- https://docs.virustotal.com/reference/domains-object
- https://docs.virustotal.com/reference/ip-object
