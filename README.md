# IOC Analyzer — Step 2: Local text extraction

Extract HTTP(S) URLs, domains, IPv4 addresses and MD5/SHA-1/SHA-256 candidates
from UTF-8 plain text without API keys or network access. The existing VirusTotal
command remains available independently.

## Local quick start

From this folder after installing requirements using the setup below:

```powershell
.\.venv\Scripts\python.exe -m ioc_analyzer examples/message.txt --output reports/local-demo.json
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Expected demo: **5 occurrences, 1 issue**. Expected tests: **40 passing tests**.
For another run choose a new output filename: existing reports are never overwritten.

## Evidence and normalization

Each occurrence retains raw text, filename, line number and zero-based character
start/end offsets (end-exclusive). Offsets address decoded text after UTF-8 BOM
removal; CRLF is preserved. The report includes SHA-256 of the original file bytes.
Repeated occurrences remain separate. A URL contains its destination host as a
field; a nested host is not counted as another occurrence.

Hostnames use lowercase IDNA/UTS46 ASCII form. Refanging supports hxxp/hxxps and
[.], including defanged IPv4. URL path/query casing, query order, percent encoding
and explicit ports remain intact. Normalized URLs preserve fragments; match keys
omit fragments. Transformations are recorded. Suspicious trailing URL punctuation
is retained with a warning instead of silently removed.

## Current boundaries

This is extraction, not a maliciousness verdict or completed investigation.
No EML, HTML, CSV matching or enrichment is performed by the local command.
Standalone IPv6 text extraction is not yet supported (the normalizer and URL host
parser support IPv6). Single-label hosts are rejected. Candidate matching is
heuristic: dotted filenames or email domains can be extracted, and malformed or
unusual tokens may be missed. There is no public-suffix validation. UTF-8 input
only, maximum 10 MiB. This test suite validates selected cases, not real-world
precision/recall. Synthetic examples use reserved example domains/IPs.

## Updating the existing repository

Copy the contents of this release into the existing IOC_Analyzer repository,
merging folders and replacing matching files. Preserve the repository's .git folder.
Run the tests and demo before committing. Review Changes in GitHub Desktop.
Commit message: `Add offline IOC extraction with normalization and provenance`
Then Push origin. New code is in ioc_analyzer/, with examples/ and new tests;
main.py and its VirusTotal tests are retained from Step 1.

---

## VirusTotal setup and retained functionality

Current scope: look up an existing SHA-256 file report. This is the first hardened
component of the planned Evidence-First IOC Triage tool, not the full investigator.

## Windows PowerShell
Use Python 3.10 or newer, from this folder:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:VT_API_KEY = Read-Host "VirusTotal API key" -MaskInput
.\.venv\Scripts\python.exe main.py --hash YOUR_64_CHARACTER_SHA256
```

`-MaskInput` requires PowerShell 7.1+. On Windows PowerShell 5.1 use:

```powershell
$secret = Read-Host "VirusTotal API key" -AsSecureString
$env:VT_API_KEY = [System.Net.NetworkCredential]::new('', $secret).Password
```

Set `--output-dir path` to choose where JSON reports are written. The default is
`reports` relative to your current working directory. No file is uploaded; the
hash is sent to VirusTotal. `.env` files are not loaded automatically.

## Tests (no API key or network needed)

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Tests mock the HTTP boundary while using the real requests package. They verify
identity mismatches, HTTP/network errors, malformed responses, invalid statistics,
normalization, not-found persistence and write failures. They do not measure
real-world detection accuracy or verify a live VirusTotal account.

## Report semantics

- `found`: verified file resource ID equals the requested SHA-256. Any returned
  `attributes.sha256` must also agree. Missing identity is rejected.
- `not_found`: HTTP 404; no existing report. This does not mean safe.
- Statistics must contain nonnegative integers (booleans are rejected).
- `schema_version`: 1.0. Lookup and analysis timestamps are separate UTC values.
- Exit 0: lookup outcome saved, including not_found. Exit 1: input, service,
  response-validation or save error. Argparse usage errors exit 2.
- HTTP redirects are rejected rather than forwarding the API key.

## Limits and next steps

VirusTotal errors currently print to the console rather than producing JSON.
Retries, cache, EML parsing, log matching and other providers remain future work. The planned local analysis must remain useful without APIs.
The dependency pins originate from the uploaded project. Use each external
service only under the terms applicable to your account and usage.

## Changes from the uploaded original

Validated resource identity and statistics; saved 404 outcomes; added schema
version and source report ID; rejected blank keys and HTTP redirects; added an
output-directory option, automated tests and this README. Converted requirements
from UTF-16 to UTF-8. The original ZIP remains untouched.
