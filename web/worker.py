"""Durable PostgreSQL queue with crash recovery via session advisory locks."""
import hashlib
import logging
import time
import psycopg
from psycopg.types.json import Jsonb
from .db import connect, initialize
from ioc_analyzer.core import extract
from ioc_analyzer.email_input import extract_eml
from ioc_analyzer.sources import parse_source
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
    consent=options.pop('sharing_consent',None)
    requested_options={key:bool(options.get(key)) for key in ('reputation','abuseipdb','urlhaus','threatfox')}
    enabled=options.pop('reputation',False)
    selection=options.pop('reputation_selection',None)
    abuse_enabled=options.pop('abuseipdb',False)
    services=[service for option,service in (('urlhaus','URLhaus'),('threatfox','ThreatFox')) if options.pop(option,False)]
    formats=options.pop('source_formats',None) or {}
    def load(lane):
        choice=formats.get(lane) or {}
        return parse_source(lane, bytes(row[lane]), None, choice.get('format'), choice.get('mapping'))
    report = investigate(obs,
        load('dns') if row['dns'] is not None else None,
        load('proxy') if row['proxy'] is not None else None,
        **options)
    from .privacy import disclosure_plan,consent_valid,sharing_scope,blocked_result,external_enabled,audit_rows
    manifest=disclosure_plan(obs,selection or [],requested_options)
    approved=consent_valid(consent,manifest) and consent.get('message_sha256')==hashlib.sha256(data).hexdigest()
    job=dict(id=row.get('id','offline'),owner=row.get('owner','offline'))
    def perform(provider,kind,value,callback):
        return blocked_result(job['owner'],provider,kind,value) or callback()
    with sharing_scope(job,manifest,approved):
        from ioc_analyzer.reputation import enrich
        from .reputation_store import query
        if enabled and selection is not None:
            from ioc_analyzer.reputation_multi import enrich_selected
            report['reputation']=enrich_selected(obs,selection,lambda kind,value: perform('VirusTotal',kind,value,lambda: query(row['owner'],value,kind)))
        else:
            report['reputation']=enrich(obs,enabled,lambda indicator: perform('VirusTotal','sha256',indicator,lambda: query(row['owner'],indicator)))
        if abuse_enabled:
            from ioc_analyzer.abuseipdb import enrich as abuse_enrich
            from .abuse_store import query as abuse_query
            report['abuseipdb']=abuse_enrich(obs,selection or [],lambda value: perform('AbuseIPDB','ip',value,lambda: abuse_query(row['owner'],value)))
        if services:
            from ioc_analyzer.abusech import enrich as abusech_enrich
            from .abusech_store import query as abusech_query
            report['abusech']=abusech_enrich(obs,selection or [],services,lambda service,kind,value: perform(service,kind,value,lambda: abusech_query(row['owner'],service,kind,value)))
    report['privacy']=dict(default_mode='local',external_enrichment_enabled=external_enabled(),
        requested_services=[name for option,name in (('reputation','VirusTotal'),('abuseipdb','AbuseIPDB'),('urlhaus','URLhaus'),('threatfox','ThreatFox')) if requested_options[option]],
        consent_valid=approved,consent=consent if approved else None,
        disclosure=manifest,audit_events=audit_rows(job['id'],job['owner']) if approved and row.get('id') else [],
        processing_location='Files were uploaded to and processed on this deployment server. Local analysis does not mean processing only in the browser.')
    from ioc_analyzer.interpretation import build
    report['interpretation']=build(report)
    return report


def provider_issues(report):
    providers=[report.get(name,{}) for name in ('reputation','abuseipdb')]
    providers.extend(report.get('abusech',{}).values())
    return any(item['status'] not in ('found','not_found') for provider in providers for item in provider.get('results',[]))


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
                        ('completed_with_issues' if report['summary']['rejected_rows'] or provider_issues(report) else 'completed', Jsonb(report), row['id']))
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
