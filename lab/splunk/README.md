# Splunk export lab

Checks that CSV exported from a real Splunk gives the same investigation result as
the original Zeek and Squid logs. It is also the base for the Splunk connector.

## What it does

1. `run.ps1` starts Splunk Enterprise in Docker (`splunk/splunk:latest`), listening
   on 127.0.0.1 only: web on port 8001, REST on 8089. It creates a random admin
   password in `lab/splunk/.env` (not committed) and turns off usage data sharing.
   Starting the image accepts the Splunk General Terms and the Splunk license. A new
   instance runs on the trial license.
2. The `ioc_lab` app adds the `ioc_lab` index and gives Zeek DNS and Squid events the
   CIM field names (`src`, `query`, `reply_code`, `http_method`, `url`, `dest`,
   `status`, `action`), as a vendor add-on would.
3. `check.py` indexes each log with `splunk add oneshot`, searches it with SPL,
   exports the results through the REST export endpoint (the same engine as CSV
   export in Splunk Web), investigates the export with the `splunk-cim-csv` preset
   and compares every match with the result from the original logs.

## Run

```powershell
powershell -ExecutionPolicy Bypass -File lab/splunk/run.ps1
python -m lab.splunk.check
python -m lab.splunk.check --precise-time
```

The first start takes a few minutes. Without `--case`, the bundled examples are
used. Live Zeek/Squid logs from `scripts/test-investigation.ps1` can be added:

```powershell
python -m lab.splunk.check --case live-lab <evidence>/message.txt <evidence>/dns.log <evidence>/access.log
```

Each run writes the exported CSV, the SPL with its time range (`queries.json`) and
the comparison to `reports/splunk-lab-<id>/`. The command exits with 1 if any case
differs. Remove the lab with `docker rm -f ioc-splunk-lab`.

## Result (2026-12-06, Splunk 10.6.2)

Both the bundled examples and live lab logs gave the same matches and the same
accepted/rejected rows as the original files. Real exports showed two things that
generated test files had not:

- Splunk writes `_time` as `2026-11-07 08:59:59.000 GMT` (milliseconds, user time
  zone; `+03` for Asia/Riyadh, `EST` for America/New_York). The parser now accepts
  UTC/GMT and numeric offsets and refuses zone names. Timestamps differ from the
  original by under 1 ms; with `--precise-time` they are identical.
- A Squid row without a request line (method `-`) was rejected from the export but
  kept by the Squid parser. Both now keep it without matching it.

The exports are kept as test fixtures in `tests/fixtures/splunk/`.
