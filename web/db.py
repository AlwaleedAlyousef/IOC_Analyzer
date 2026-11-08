import psycopg
from psycopg.rows import dict_row


def connect():
    return psycopg.connect('', row_factory=dict_row)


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
        CREATE INDEX IF NOT EXISTS jobs_owner_created ON jobs(owner,created DESC);''')

        db.execute('ALTER TABLE jobs ADD COLUMN IF NOT EXISTS parent_id uuid REFERENCES jobs(id)')
