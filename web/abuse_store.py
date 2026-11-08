import hashlib,os
from psycopg.types.json import Jsonb
from .db import connect
from ioc_analyzer.abuseipdb import lookup
from ioc_analyzer.reputation import now

from .privacy import blocked_result, remote_attempt


def query(owner,indicator):
    blocked=blocked_result(owner,'AbuseIPDB','ip',indicator)
    if blocked:return blocked
    key=os.environ.get('ABUSEIPDB_API_KEY','').strip()
    if not key:return lookup(indicator,'')
    fingerprint=hashlib.sha256(key.encode()).hexdigest()
    with connect() as db:
        cached=db.execute("SELECT payload FROM abuse_cache WHERE owner=%s AND indicator=%s AND key_hash=%s AND fetched_at>now()-interval '1 hour'",(owner,indicator,fingerprint)).fetchone()
        if cached:return dict(cached['payload'],cached=True,cache_used_at_utc=now())
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,2))',(fingerprint,))
        count=db.execute("SELECT count(*) AS daily,count(*) FILTER (WHERE requested_at>now()-interval '60 seconds') AS minute FROM abuse_requests WHERE key_hash=%s AND requested_at>now()-interval '24 hours'",(fingerprint,)).fetchone()
        if count['daily']>=1000 or count['minute']>=4:
            return dict(source='AbuseIPDB',indicator_type='ip',indicator=indicator,status='local_quota_deferred',cached=False,lookup_time_utc=None,checked_at_utc=now(),lookback_days=30)
        db.execute('INSERT INTO abuse_requests(key_hash) VALUES (%s)',(fingerprint,))
        db.execute("DELETE FROM abuse_requests WHERE requested_at<now()-interval '2 days'")
    result=remote_attempt(owner,'AbuseIPDB','ip',indicator,lambda: lookup(indicator,key))
    if result['status']=='found':
        with connect() as db:
            db.execute('INSERT INTO abuse_cache(owner,indicator,key_hash,payload) VALUES (%s,%s,%s,%s) ON CONFLICT(owner,indicator,key_hash) DO UPDATE SET payload=excluded.payload,fetched_at=now()', (owner,indicator,fingerprint,Jsonb(result)))
    return result
