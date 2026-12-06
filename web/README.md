# Local web prototype

Run from the project root with Docker Desktop in Linux mode:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/start.ps1
```

The helper preserves the existing database password and reads .env. Keep that
file private and preserve it across updates. Open http://localhost:8000.
External enrichment is blocked by default; see [PRIVACY.md](PRIVACY.md) for
operator enablement, reviewed sharing and audit behavior.

Create a username and password (12+ characters). Upload a text/EML message plus
DNS JSONL and/or Squid logs. Refresh the history after submitting; open a completed
job to inspect or download its saved JSON. Every submission is a separate job.

## Accounts and sign-in protection

`IOC_REGISTRATION` in `.env` controls who can create an account in the web page:

| Value | Behavior |
| --- | --- |
| `first-user` (default) | Only the first account can be created. Registration closes once any account exists. |
| `closed` | No one can register in the web page. |
| `open` | Anyone who can reach the page can register. |

An unknown value is treated as `closed`. Restart with `scripts/start.ps1` after
changing it. When registration is closed the page hides "Create an account".
An administrator adds accounts from the project root:

```powershell
docker compose exec web python -m web.users create <username>
```

The password is prompted twice and is not echoed.

Failed sign-in attempts are limited within a 15-minute window: 5 per account
(including accounts that do not exist) and 30 per client address. Further
attempts receive HTTP 429 with `Retry-After`, even with the correct password,
until the window passes. A successful sign-in clears that account's failures.
The client address is the one the server sees: behind a reverse proxy, users can
share one address and the per-client limit then applies to all of them together.
Forwarded-address headers are ignored because clients can forge them. Anyone who
knows a username can deliberately trigger its 15-minute lock; this is the usual
trade-off of per-account limits.

Run the end-to-end owner-isolation check:

```powershell
python web/smoke.py
```

The test creates two accounts with the administrator command and a small
investigation in the database, so it works with closed registration. Keep the
service running while it executes. Expected output starts with PASS. For failures:

```powershell
docker compose logs --tail 100 web worker db
```

Stop without deleting data with `docker compose down`. Database storage is in a
named volume. No database port is exposed. The web port binds to localhost only.

## Scope and limitations

This is a local prototype, not an internet deployment. Cookies are HttpOnly and
SameSite Strict; mutations require a custom header and CORS is not enabled.
Passwords use Argon2. Session tokens are stored hashed and expire after eight hours.
Each list/detail query is scoped to the authenticated owner. PostgreSQL JSONB
stores reports, while input bytes remain in the job row. No user can submit an owner ID.

The queue now commits a visible processing state and holds a session advisory
lock during analysis. See RELIABILITY.md for crash recovery, bounded retries and
isolated integration checks. Quotas, HTTPS, a migration
framework, RLS, backup tooling and account password recovery remain pending. Keep this service local. Raw evidence can contain sensitive data.

The workspace provides a timeline, source evidence tabs, linked reanalysis and saved-report PDF export. The end-to-end smoke test must pass on
Docker before treating the database integration or user isolation as verified.

## Dashboard update

The results view includes summary cards and expandable event evidence. History
and selected results refresh every five seconds. Reanalysis creates a new job
with parent_id referencing the previous job; the previous saved report remains
unchanged. Existing databases are upgraded by an additive column migration.
PDF is a saved-report summary with event references and source hashes, not a
replacement for the complete JSON. Non-ASCII text is escaped in PDF output.
Owner checks apply to PDF and reanalysis as well as report reads. Run smoke.py
after rebuilding to verify these routes against your PostgreSQL deployment.

## Workspace interface

The workspace separates sign-in from authenticated investigations. `/api/me`
restores the session identity on refresh. Sign-out clears rendered evidence.
History includes filename search and status filters over the latest 100 jobs.
New investigations use explicit message/log uploads and optional scope filters.
Results have timeline, source/scope, and raw JSON tabs, with PDF and JSON exports.
Polling refreshes history and pending results without rebuilding completed event
panels. The service reports queued and processing as distinct states. No fabricated processing percentage or risk score is shown.

After rebuilding, hard-refresh the browser. Run `python web/smoke.py` for the live
session and deployment checks. Visual browser review is pending on the target
machine; JavaScript syntax and static/session endpoint unit checks passed locally.
Optional developer checks: install httpx, then run
`python -m unittest web.test_workspace web.test_pdf -v`.

For the current startup helper and queue behavior, use [RELIABILITY.md](RELIABILITY.md).
