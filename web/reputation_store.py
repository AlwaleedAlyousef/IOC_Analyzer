"""Owner-scoped one-hour cache and shared conservative provider quota."""
import hashlib
import os
from .db import connect
from psycopg.types.json import Jsonb
from ioc_analyzer.reputation import lookup,now


def query(owner,indicator):
    key=os.environ.get('VT_API_KEY','').strip()
    if not key:return lookup(indicator,'')
    key_hash=hashlib.sha256(key.encode()).hexdigest()
    with connect() as db:
        cached=db.execute("""SELECT payload FROM vt_cache WHERE owner=%s AND indicator=%s AND key_hash=%s
            AND fetched_at>now()-interval '1 hour'""",(owner,indicator,key_hash)).fetchone()
        if cached:
            return dict(cached['payload'],cached=True,cache_used_at_utc=now())
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,1))',(key_hash,))
        counts=db.execute("""SELECT count(*) FILTER (WHERE requested_at>now()-interval '60 seconds') AS minute,
            count(*) AS day FROM vt_requests WHERE key_hash=%s AND requested_at>now()-interval '24 hours'""",(key_hash,)).fetchone()
        if counts['minute']>=4 or counts['day']>=500:
            return dict(source='VirusTotal',indicator_type='sha256',indicator=indicator,status='local_quota_deferred',
                        lookup_time_utc=None,checked_at_utc=now(),cached=False)
        db.execute('INSERT INTO vt_requests(key_hash) VALUES (%s)',(key_hash,))
        db.execute("DELETE FROM vt_requests WHERE requested_at<now()-interval '2 days'")
    # Commit the quota reservation before making a bounded network request.
    result=lookup(indicator,key)
    if result['status'] in ('found','not_found'):
        with connect() as db:
            db.execute("""INSERT INTO vt_cache(owner,indicator,key_hash,payload) VALUES (%s,%s,%s,%s)
                ON CONFLICT(owner,indicator,key_hash) DO UPDATE SET payload=excluded.payload,fetched_at=now()""",
                (owner,indicator,key_hash,Jsonb(result)))
    return result
