# Controlled investigation lab

This lab runs a local DNS responder, HTTP server and Squid proxy, captures actual
DNS packets, processes the capture with Zeek and evaluates the unified report.
It generates benign traffic; it does not download malware or contact threat hosts.

## Run on Windows

Install Docker Desktop with Linux containers and start it. From the project root:

```powershell
powershell -ExecutionPolicy Bypass -File lab/run.ps1
```

The image build needs internet access to download the base image and packages.
The runtime uses `--network none`: all scenario traffic stays on container loopback.
No host ports are published. Each invocation creates a fresh directory under
`reports/lab-<random ID>` and refuses to overwrite existing evidence.

The base is `zeek/zeek:8.0`; installed Squid version is recorded in `versions.txt`.
Package versions may change between builds. Preserve versions.txt with results.
This container recipe requires validation on Docker Desktop; it has not yet been
executed in the development workspace because Docker, Zeek and Squid are absent.

## Scenario and expected observations

| Destination | DNS | Proxy | Expected result |
|---|---|---|---|
| portal.lab.test /Login?Token=AbC | Observed | HTTP 200 | Exact URL match |
| blocked.lab.test /Blocked | Observed | Squid denial | Match with proxy_denied |
| quiet.lab.test | Observed | No request | DNS match only |
| portal.lab.test /Forbidden | Same host | Origin HTTP 403 | Host match, not proxy denial |
| portal.lab.test.evil.lab.test | Observed | HTTP 200 | No match to message observables |

DNS queries are deliberately issued before proxy requests. These are controlled
steps, not evidence that a human clicked a message. The proxy resolves destinations
using a lab hosts file. Both DNS and HTTP origins point to container loopback.
The test does not cover CONNECT/TLS, distributed clocks, NAT or production load.

## Outputs

- dns.pcap: original network capture.
- dns.log: Zeek-generated JSONL.
- access.log: Squid-generated native log.
- investigation.json: unified evidence report.
- validation.json: nine explicit pass/fail checks.
- versions.txt and startup/capture logs: reproducibility and failure diagnostics.

Success requires all nine checks to pass. A failed check is an unresolved lab or
analyzer issue, not a result to suppress. Keep diagnostics and share the failure.
Counts of DNS rows can vary with capture behavior; validation compares destination
sets rather than claiming a fixed number of packets or unique transactions.

## References

- https://docs.zeek.org/en/v8.2.1/tutorial/invoking-zeek.html
- https://www.squid-cache.org/Doc/config/access_log/
- https://www.squid-cache.org/Doc/config/http_port/

## Query-string logging

The controlled lab sets `strip_query_terms off` so the synthetic query string
is available for exact URL matching. Squid otherwise removes query terms from
its native log by default. This setting applies only to this lab; enabling it
on production proxies can expose sensitive query parameters. The analyzer
retains host-only matching when the logged URL differs from the message URL;
it does not reconstruct missing query terms.

Reference: https://www.squid-cache.org/Doc/config/strip_query_terms/

## Web investigation acceptance

The lab also saves an exact message.txt snapshot with its capture and logs.
See [ACCEPTANCE.md](ACCEPTANCE.md) to pass this live evidence through the web
queue and compare seven controlled cases, including MIME and data-quality cases.
The web verification creates test records locally and never enables enrichment.
