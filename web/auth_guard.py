"""Sign-in attempt limiting and the deployment registration policy.

Failed attempts are stored as SHA-256 keys of the account name and the
client address seen by the server. Proxies in front of the server can make many
users share one client address; the per-client limit is set higher for that reason.
Forwarded-address headers are ignored because clients can forge them.
"""
import hashlib
import os

WINDOW_MINUTES = 15
ACCOUNT_LIMIT = 5
CLIENT_LIMIT = 30
REGISTRATION_MODES = ('first-user', 'open', 'closed')
BLOCKED_MESSAGE = 'Too many sign-in attempts. Try again in 15 minutes.'
CLOSED_MESSAGE = 'Registration is closed on this deployment. Ask an administrator for an account.'
CREDENTIAL_RULES = 'Username: 3–80 characters. Password: 12–128 characters.'


def normalize_username(value):
    return str(value or '').strip().lower()


def valid_credentials(username, password):
    return 3 <= len(username) <= 80 and 12 <= len(password) <= 128


def registration_mode():
    """first-user (default): only while no account exists. Unknown values fail closed."""
    value = os.environ.get('IOC_REGISTRATION', 'first-user').strip().lower()
    return value if value in REGISTRATION_MODES else 'closed'


def registration_open(db):
    mode = registration_mode()
    if mode != 'first-user':
        return mode == 'open'
    return db.execute('SELECT NOT EXISTS (SELECT 1 FROM users) AS empty').fetchone()['empty']


def lock_registration(db):
    """Serialize registrations so first-user mode cannot admit two concurrent accounts."""
    db.execute('SELECT pg_advisory_xact_lock(71002)')


def _key(kind, value):
    return hashlib.sha256(f'{kind}:{value}'.encode()).hexdigest()


def lock_account(db, username):
    """Serialize attempts per account so parallel guesses cannot pass the limit."""
    db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))', (_key('account', username),))


def blocked(db, username, client):
    row = db.execute(
        '''SELECT count(*) FILTER (WHERE key_hash=%s) AS account,
                  count(*) FILTER (WHERE key_hash=%s) AS client
           FROM auth_failures WHERE attempted_at > now() - make_interval(mins => %s)''',
        (_key('account', username), _key('client', client), WINDOW_MINUTES)).fetchone()
    return row['account'] >= ACCOUNT_LIMIT or row['client'] >= CLIENT_LIMIT


def record_failure(db, username, client):
    db.execute('INSERT INTO auth_failures (key_hash) VALUES (%s), (%s)',
               (_key('account', username), _key('client', client)))
    db.execute("DELETE FROM auth_failures WHERE attempted_at < now() - interval '1 day'")


def clear_account(db, username):
    db.execute('DELETE FROM auth_failures WHERE key_hash=%s', (_key('account', username),))
