"""Durable PostgreSQL queue with crash recovery via session advisory locks."""
import hashlib
import logging
import time
import psycopg
from psycopg.types.json import Jsonb
from .db import connect, initialize
from ioc_analyzer.core import extract
from ioc_analyzer.email_input import extract_eml
from ioc_analyzer.zeek_dns import parse_dns
from ioc_analyzer.squid import parse_squid
from ioc_analyzer.unified import investigate

MAX_ATTEMPTS = 3
log = logging.getLogger(__name__)


def claim(db):
    # The session lock survives commit. PostgreSQL releases it on connection loss.
    # All workers use the same key; processing status remains visible to readers.
    with db.transaction():
        rows = db.execute("""SELECT id,attempts FROM jobs WHERE
            (status='queued' AND next_attempt_at<=now()) OR status='processing'
            ORDER BY created FOR UPDATE SKIP LOCKED LIMIT 25""").fetchall()
        for row in rows:
            acquired = db.execute('SELECT pg_try_advisory_lock(hashtextextended(%s,0)) AS locked', (str(row['id']),)).fetchone()['locked']
            if not acquired:
                continue
            if row['attempts'] >= MAX_ATTEMPTS:
                db.execute("UPDATE jobs SET status='failed',finished_at=now(),error=%s WHERE id=%s", ('Retry limit reached after worker interruptions or temporary failures.', row['id']))
                db.execute('SELECT pg_advisory_unlock(hashtextextended(%s,0))', (str(row['id']),))
                continue
            row = db.execute("""UPDATE jobs SET status='processing',attempts=attempts+1,
                started_at=now(),finished_at=NULL,error=NULL WHERE id=%s RETURNING *""", (row['id'],)).fetchone()
            return row
    return None


def analyze(row):
    data = bytes(row['message'])
    name = row['message_name']
    obs = extract_eml(data, name) if name.lower().endswith('.eml') else extract(data.decode('utf-8-sig'), name)
    obs['source_file'] = dict(name=name, sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data))
    options=dict(row['options'])
    enabled=options.pop('reputation',False)
    selection=options.pop('reputation_selection',None)
    abuse_enabled=options.pop('abuseipdb',False)
    report = investigate(obs,
        parse_dns(bytes(row['dns']), 'dns.log') if row['dns'] is not None else None,
        parse_squid(bytes(row['proxy']), 'access.log') if row['proxy'] is not None else None,
        **options)
    from ioc_analyzer.reputation import enrich
    from .reputation_store import query
    if enabled and selection is not None:
        from ioc_analyzer.reputation_multi import enrich_selected
        report['reputation']=enrich_selected(obs,selection,lambda kind,value: query(row['owner'],value,kind))
    else:
        report['reputation']=enrich(obs,enabled,lambda indicator: query(row['owner'],indicator))
    if abuse_enabled:
        from ioc_analyzer.abuseipdb import enrich as abuse_enrich
        from .abuse_store import query as abuse_query
        report['abuseipdb']=abuse_enrich(obs,selection or [],lambda value: abuse_query(row['owner'],value))
    return report


def retry_delay(attempt):
    return min(60, 5 * 2 ** (attempt - 1))


def process_one():
    with connect() as db:
        row = claim(db)
        if row is None:
            return False
        try:
            try:
                report = analyze(row)
            except (ValueError, OverflowError, RecursionError) as exc:
                with db.transaction():
                    db.execute("UPDATE jobs SET status='failed',finished_at=now(),error=%s WHERE id=%s", (str(exc)[:1000], row['id']))
            except Exception:
                log.exception('Analysis attempt failed for job %s', row['id'])
                exhausted = row['attempts'] >= MAX_ATTEMPTS
                with db.transaction():
                    db.execute("""UPDATE jobs SET status=%s,error=%s,
                        next_attempt_at=now()+make_interval(secs => %s),
                        finished_at=CASE WHEN %s THEN now() ELSE NULL END WHERE id=%s""",
                        ('failed' if exhausted else 'queued',
                         'Processing failed after three attempts.' if exhausted else 'Temporary processing error; a retry is scheduled.',
                         retry_delay(row['attempts']), exhausted, row['id']))
            else:
                with db.transaction():
                    db.execute('UPDATE jobs SET status=%s,report=%s,error=NULL,finished_at=now() WHERE id=%s',
                        ('completed_with_issues' if report['summary']['rejected_rows'] or any(i['status'] not in ('found','not_found') for provider in ('reputation','abuseipdb') for i in report.get(provider,{}).get('results',[])) else 'completed', Jsonb(report), row['id']))
        finally:
            # If the database connection failed, closing it also releases the lock.
            if not db.closed:
                with db.transaction():
                    db.execute('SELECT pg_advisory_unlock(hashtextextended(%s,0))', (str(row['id']),))
    return True


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    while True:
        try:
            initialize()
            while True:
                if not process_one():
                    time.sleep(1)
        except psycopg.Error:
            log.exception('Database unavailable; worker reconnecting in five seconds')
            time.sleep(5)
