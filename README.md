# IOC Analyzer — Step 1: VirusTotal lookup hardening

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

Errors currently print to the console rather than producing JSON. No retries,
cache, local extraction, EML parsing, log matching or other providers are included
in this step. The planned local analysis must remain useful without APIs.
The dependency pins originate from the uploaded project. Use each external
service only under the terms applicable to your account and usage.

## Changes from the uploaded original

Validated resource identity and statistics; saved 404 outcomes; added schema
version and source report ID; rejected blank keys and HTTP redirects; added an
output-directory option, automated tests and this README. Converted requirements
from UTF-16 to UTF-8. The original ZIP remains untouched.
