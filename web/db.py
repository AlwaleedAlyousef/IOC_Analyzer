import psycopg
from psycopg.rows import dict_row


def connect():
    return psycopg.connect('', row_factory=dict_row, connect_timeout=10)


def initialize():
    with connect() as db:
        db.execute('SELECT pg_advisory_xact_lock(71001)')
        db.execute('''CREATE TABLE IF NOT EXISTS users (
            id uuid PRIMARY KEY, username text UNIQUE NOT NULL, password text NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions (
            token text PRIMARY KEY, owner uuid REFERENCES users(id) NOT NULL,
            expires timestamptz NOT NULL);
        CREATE TABLE IF NOT EXISTS jobs (
            id uuid PRIMARY KEY, owner uuid REFERENCES users(id) NOT NULL,
            created timestamptz NOT NULL DEFAULT now(),
            status text NOT NULL DEFAULT 'queued',
            message bytea NOT NULL, message_name text NOT NULL,
            dns bytea, proxy bytea, options jsonb NOT NULL,
            report jsonb, error text);
        CREATE INDEX IF NOT EXISTS jobs_owner_created ON jobs(owner,created DESC);
        CREATE TABLE IF NOT EXISTS auth_failures (
            key_hash text NOT NULL, attempted_at timestamptz NOT NULL DEFAULT now());
        CREATE INDEX IF NOT EXISTS auth_failures_key_time ON auth_failures(key_hash,attempted_at);''')

        db.execute('ALTER TABLE jobs ADD COLUMN IF NOT EXISTS parent_id uuid REFERENCES jobs(id)')

        db.execute("""ALTER TABLE jobs
            ADD COLUMN IF NOT EXISTS attempts integer NOT NULL DEFAULT 0,
            ADD COLUMN IF NOT EXISTS started_at timestamptz,
            ADD COLUMN IF NOT EXISTS finished_at timestamptz,
            ADD COLUMN IF NOT EXISTS next_attempt_at timestamptz NOT NULL DEFAULT now()""")
        db.execute("CREATE INDEX IF NOT EXISTS jobs_pending ON jobs(status,next_attempt_at,created)")

        db.execute("""CREATE TABLE IF NOT EXISTS vt_cache (
            owner uuid NOT NULL REFERENCES users(id),indicator text NOT NULL,key_hash text NOT NULL,
            fetched_at timestamptz NOT NULL DEFAULT now(),payload jsonb NOT NULL,
            PRIMARY KEY(owner,indicator,key_hash));
            CREATE TABLE IF NOT EXISTS vt_requests (key_hash text NOT NULL,requested_at timestamptz NOT NULL DEFAULT now());
            CREATE INDEX IF NOT EXISTS vt_request_window ON vt_requests(key_hash,requested_at);""")

        db.execute("""CREATE TABLE IF NOT EXISTS abuse_cache (
            owner uuid NOT NULL REFERENCES users(id),indicator text NOT NULL,key_hash text NOT NULL,
            fetched_at timestamptz NOT NULL DEFAULT now(),payload jsonb NOT NULL,PRIMARY KEY(owner,indicator,key_hash));
            CREATE TABLE IF NOT EXISTS abuse_requests(key_hash text NOT NULL,requested_at timestamptz NOT NULL DEFAULT now());
            CREATE INDEX IF NOT EXISTS abuse_request_window ON abuse_requests(key_hash,requested_at);""")

        db.execute("""CREATE TABLE IF NOT EXISTS abusech_cache (
            owner uuid NOT NULL REFERENCES users(id),service text NOT NULL,
            indicator_key text NOT NULL,key_hash text NOT NULL,
            fetched_at timestamptz NOT NULL DEFAULT now(),payload jsonb NOT NULL,
            PRIMARY KEY(owner,service,indicator_key,key_hash));
            CREATE TABLE IF NOT EXISTS abusech_requests (
                service text NOT NULL,key_hash text NOT NULL,requested_at timestamptz NOT NULL DEFAULT now());
            CREATE INDEX IF NOT EXISTS abusech_request_window ON abusech_requests(key_hash,requested_at);""")

        db.execute("""CREATE TABLE IF NOT EXISTS sharing_reviews (
            id uuid PRIMARY KEY,owner uuid NOT NULL REFERENCES users(id),message_sha256 text NOT NULL,
            manifest jsonb NOT NULL,created timestamptz NOT NULL DEFAULT now(),
            expires timestamptz NOT NULL DEFAULT now()+interval '10 minutes',consumed_at timestamptz);
            CREATE TABLE IF NOT EXISTS sharing_audit (
            id uuid PRIMARY KEY,job_id uuid NOT NULL REFERENCES jobs(id),owner uuid NOT NULL REFERENCES users(id),
            provider text NOT NULL,indicator_type text NOT NULL,indicator text NOT NULL,destination text NOT NULL,
            started_at timestamptz NOT NULL DEFAULT now(),finished_at timestamptz,
            outcome text NOT NULL DEFAULT 'attempt_started');
            CREATE INDEX IF NOT EXISTS sharing_audit_owner_job ON sharing_audit(owner,job_id,started_at);""")

        db.execute('CREATE INDEX IF NOT EXISTS jobs_owner_parent_history ON jobs(owner,parent_id)')
        db.execute('CREATE INDEX IF NOT EXISTS jobs_owner_created_id_history ON jobs(owner,created DESC,id DESC)')

        from .case_workflow import initialize as initialize_case_workflow
        initialize_case_workflow(db)
