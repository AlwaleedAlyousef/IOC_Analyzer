# GitHub repository presentation

The README and images are repository files. The About description and Topics are
GitHub settings and need to be copied separately into the repository's About box.
This update does not publish a website or change those settings automatically.

## About description

Copy this single line into Description:

```text
Evidence-first IOC investigation: correlate email and text indicators with Zeek DNS and Squid logs, review source-linked findings, and compare saved versions. Local analysis with optional, reviewed enrichment.
```

## Topics

Add these individually:

```text
cybersecurity
incident-response
digital-forensics
ioc
zeek
squid
fastapi
postgresql
```

These describe implemented scope. Do not add AI, SIEM, autonomous response or
malware-execution topics while those capabilities are absent.

## Apply the settings

1. Open the repository's main Code page.
2. Use the gear beside About on the right.
3. Paste the description and add the topics, then save.
4. Leave Website empty unless a working hosted project/demo URL exists.
   localhost is for each visitor's own machine and is not a public demo URL.

## Check the rendered README

- The overview image loads; expand the evidence view and check its image too.
- Relative guide links resolve in the committed repository.
- The examples are visibly marked SAMPLE DATA.
- The run command points to scripts/start.ps1 and the three example files exist.
- Current limitations, server-side processing and optional sharing stay visible.
- No private reports, .env files or updater folders are included in the commit.

No release badge, production-readiness claim or CI status badge is added by this
package. An actual release and release automation remain separate decisions.
