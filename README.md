# IOC Analyzer — Step 3: Offline email extraction

Evidence-first IOC triage under development. Extract observables from UTF-8 text
and EML locally; separately retrieve existing SHA-256 file reports from VirusTotal.
Extraction does not establish maliciousness or compromise.

## Windows setup (Python 3.10+)

From the repository root in PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m ioc_analyzer examples/message.eml --output reports/email-demo.json
```

Expected: 52 passing tests; email demo: 6 occurrences, 0 issues. Counts include
headers and repeated observations in alternative MIME bodies, not unique threats.
Choose a fresh output name for each run: existing outputs are never overwritten.
The local command needs no API key and performs no network requests.

Text remains supported:

```powershell
.\.venv\Scripts\python.exe -m ioc_analyzer examples/message.txt --output reports/text-demo.json
```

Expected: 5 occurrences, 1 issue (an intentionally invalid IPv4 address).

## Evidence model

Text reports include original-file SHA-256 and raw character spans. EML reports
include original-file SHA-256, selected decoded headers, decoded sections and an
occurrence's section ID, context, raw text, line and start/end offsets. Offsets
are zero-based Unicode character positions, end-exclusive, within the decoded
section, not the original EML bytes. Section text is retained for review.

MIME transfer encodings and charsets are decoded. Charset fallback is recorded
as potentially lossy. HTML anchor href values and text segments have separate
contexts. HTML entities are decoded. Script/style contents are skipped. HTML is
parsed, never rendered; URLs and images are never fetched. All selected headers,
including Authentication-Results and Received, are unverified message content.
SPF/DKIM/DMARC validation is not performed.

Normalization supports hxxp/hxxps and [.] refanging, IDNA/UTS46 hostnames,
IPv4 and MD5/SHA-1/SHA-256 candidates. Explicit ports, path/query case, query order
and percent escapes are retained. Fragments remain in normalized URLs but are
omitted from match keys. Trailing URL punctuation is retained with a warning.

## Boundaries

Maximum input 10 MiB and maximum EML MIME parts 200. Attachments and attached
messages are skipped with diagnostics. No attachment analysis or rendering.
HTML extraction is not browser-equivalent: text split across tags is not joined;
CSS visibility, relative URLs, redirects and non-anchor URL attributes are not
resolved. Standalone IPv6 extraction is not supported (normalization and IPv6 URL
hosts are supported). Candidate extraction is heuristic; dotted filenames can be
false positives. No public-suffix validation. No DNS/Proxy matching or timeline
correlation yet. Tests validate selected synthetic cases, not real-world accuracy.
Reports contain message content: treat them as sensitive evidence.

## Optional VirusTotal command

Set VT_API_KEY in your environment; .env files are not loaded automatically.
For example in PowerShell, prompt without putting the key into a command:

```powershell
$secret = Read-Host 'VirusTotal API key' -AsSecureString
$env:VT_API_KEY = [System.Net.NetworkCredential]::new('', $secret).Password
.\.venv\Scripts\python.exe main.py --hash YOUR_64_CHARACTER_SHA256
```

Only the hash is sent, not the file. The CLI verifies report identity, checks
nonnegative integer statistics, and writes found/not_found JSON outcomes. A 404
does not mean safe. Service errors print to console. No cache or retries yet.
Use the provider under the terms applicable to your account. No live API calls
are made by tests. --output-dir chooses the VirusTotal report directory.

## Installing this update

The STEP3_UPDATE folder contains only changed/new files under their repository
paths. Copy its contents into the existing repository, merging folders and
replacing matching files. Never replace/delete the repository folder or .git.
No files need deletion. Recreate .venv after a fresh clone, then run the commands
above. Once tests and the demo pass, review changes in GitHub Desktop, commit:

Add offline EML parsing with traceable evidence

Then Push origin. Do not commit .venv, API keys or generated reports.
