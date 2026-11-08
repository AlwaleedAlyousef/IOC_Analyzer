# Local web prototype

Run from the project root with Docker Desktop in Linux mode:

```powershell
$env:IOC_DB_PASSWORD = [guid]::NewGuid().ToString('N')
docker compose up --build -d
```

Keep the password for subsequent starts of the existing database volume. Set the
same environment value each time. Changing it does not change an existing database
password. Do not commit the password. Open http://localhost:8000.

Create a username and password (12+ characters). Upload a text/EML message plus
DNS JSONL and/or Squid logs. Refresh the history after submitting; open a completed
job to inspect or download its saved JSON. Every submission is a separate job.

Run the end-to-end owner-isolation check:

```powershell
python web/smoke.py
```

The test creates two accounts and a small investigation in the database. Keep the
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

A worker holds a row lock until processing finishes. Crashes roll back the job to
queued; the UI currently displays queued during processing. Multiple workers use
SKIP LOCKED. Invalid analysis inputs produce failed jobs. Persistent infrastructure
errors require operator attention. Automatic retry backoff, quotas, login rate
limiting, HTTPS, database migrations, RLS, backup tooling and password recovery are
not implemented. Keep this service local. Raw evidence can contain sensitive data.

The current UI shows the saved JSON; a polished timeline dashboard, related report
versions and PDF export remain pending. The end-to-end smoke test must pass on
Docker before treating the database integration or user isolation as verified.
