"""Owner-scoped one-hour cache and shared conservative provider quota."""
import hashlib
import os
from .db import connect
from psycopg.types.json import Jsonb
from ioc_analyzer.reputation import lookup,now

from .privacy import blocked_result, remote_attempt


def query(owner,indicator,kind='sha256'):
    blocked=blocked_result(owner,'VirusTotal',kind,indicator)
    if blocked:return blocked
    from ioc_analyzer.reputation_multi import lookup as multi_lookup
    fetch=lookup if kind=='sha256' else lambda value,key: multi_lookup(kind,value,key)
    cache_id=indicator if kind=='sha256' else kind+':'+hashlib.sha256(indicator.encode()).hexdigest()
    key=os.environ.get('VT_API_KEY','').strip()
    if not key:return fetch(indicator,'')
    key_hash=hashlib.sha256(key.encode()).hexdigest()
    with connect() as db:
        cached=db.execute("""SELECT payload FROM vt_cache WHERE owner=%s AND indicator=%s AND key_hash=%s
            AND fetched_at>now()-interval '1 hour'""",(owner,cache_id,key_hash)).fetchone()
        if cached:
            return dict(cached['payload'],cached=True,cache_used_at_utc=now())
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,1))',(key_hash,))
        counts=db.execute("""SELECT count(*) FILTER (WHERE requested_at>now()-interval '60 seconds') AS minute,
            count(*) AS day FROM vt_requests WHERE key_hash=%s AND requested_at>now()-interval '24 hours'""",(key_hash,)).fetchone()
        if counts['minute']>=4 or counts['day']>=500:
            return dict(source='VirusTotal',indicator_type=kind,indicator=indicator,status='local_quota_deferred',
                        lookup_time_utc=None,checked_at_utc=now(),cached=False)
        db.execute('INSERT INTO vt_requests(key_hash) VALUES (%s)',(key_hash,))
        db.execute("DELETE FROM vt_requests WHERE requested_at<now()-interval '2 days'")
    # Commit the quota reservation before making a bounded network request.
    result=remote_attempt(owner,'VirusTotal',kind,indicator,lambda: fetch(indicator,key))
    if result['status'] in ('found','not_found'):
        with connect() as db:
            db.execute("""INSERT INTO vt_cache(owner,indicator,key_hash,payload) VALUES (%s,%s,%s,%s)
                ON CONFLICT(owner,indicator,key_hash) DO UPDATE SET payload=excluded.payload,fetched_at=now()""",
                (owner,cache_id,key_hash,Jsonb(result)))
    return result
