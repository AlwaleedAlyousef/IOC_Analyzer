"""Owner- and service-scoped snapshots with a shared credential usage budget."""
import hashlib
import os
from psycopg.types.json import Jsonb
from .db import connect
from ioc_analyzer.abusech import lookup, request_spec
from ioc_analyzer.reputation import now

from .privacy import blocked_result, remote_attempt


def query(owner, service, kind, indicator):
    blocked=blocked_result(owner,service,kind,indicator)
    if blocked:return blocked
    key = os.environ.get('ABUSECH_AUTH_KEY', '').strip()
    if request_spec(service, kind, indicator) is None or not key:
        return lookup(service, kind, indicator, '')
    fingerprint = hashlib.sha256(key.encode()).hexdigest()
    indicator_key = hashlib.sha256((kind + '\0' + indicator).encode()).hexdigest()
    with connect() as db:
        cached = db.execute("""SELECT payload FROM abusech_cache WHERE owner=%s AND service=%s
            AND indicator_key=%s AND key_hash=%s AND fetched_at>now()-interval '1 hour'""",
            (owner, service, indicator_key, fingerprint)).fetchone()
        if cached:
            return dict(cached['payload'], cached=True, cache_used_at_utc=now())
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,3))', (fingerprint,))
        count = db.execute("""SELECT count(*) AS daily,
            count(*) FILTER (WHERE requested_at>now()-interval '60 seconds') AS minute
            FROM abusech_requests WHERE key_hash=%s AND requested_at>now()-interval '24 hours'""", (fingerprint,)).fetchone()
        # Conservative application limits, not the provider's account entitlement.
        if count['daily'] >= 500 or count['minute'] >= 6:
            return dict(source=service, indicator_type=kind, indicator=indicator,
                status='local_quota_deferred', records=[], cached=False,
                lookup_time_utc=None, checked_at_utc=now())
        db.execute('INSERT INTO abusech_requests(service,key_hash) VALUES (%s,%s)', (service, fingerprint))
        db.execute("DELETE FROM abusech_requests WHERE requested_at<now()-interval '2 days'")
    result = remote_attempt(owner,service,kind,indicator,lambda: lookup(service, kind, indicator, key))
    if result['status'] in ('found', 'not_found'):
        with connect() as db:
            db.execute("""INSERT INTO abusech_cache(owner,service,indicator_key,key_hash,payload)
                VALUES (%s,%s,%s,%s,%s) ON CONFLICT(owner,service,indicator_key,key_hash)
                DO UPDATE SET payload=excluded.payload,fetched_at=now()""",
                (owner, service, indicator_key, fingerprint, Jsonb(result)))
    return result
