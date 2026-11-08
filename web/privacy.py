"""Deployment policy, exact disclosure plans and durable outbound-attempt audit."""
import hashlib
import ipaddress
import os
from contextvars import ContextVar
from contextlib import contextmanager
from urllib.parse import urlsplit
from uuid import uuid4
from .db import connect
from ioc_analyzer.reputation import now
from ioc_analyzer.reputation_multi import validate_selection

PROVIDERS={'reputation':('VirusTotal','www.virustotal.com'),
    'abuseipdb':('AbuseIPDB','api.abuseipdb.com'),
    'urlhaus':('URLhaus','urlhaus-api.abuse.ch'),
    'threatfox':('ThreatFox','threatfox-api.abuse.ch')}
_context=ContextVar('sharing_context',default=None)


def external_enabled():
    # Unknown values fail closed. Keys alone never enable external enrichment.
    return os.environ.get('IOC_EXTERNAL_ENRICHMENT','disabled').strip().lower()=='enabled'


def policy():
    return dict(external_enrichment_enabled=external_enabled(),default_mode='local',
        processing_location='Files are uploaded to and processed on this deployment server, which may be operated by your organization or a hosting operator.',
        control_scope='This policy controls the web application enrichment connectors. Infrastructure administrators must use firewall rules for a system-wide network restriction.')


def disclosure_plan(obs,selection,options):
    selected=validate_selection(obs,selection)
    entries=[]
    for option,(provider,host) in PROVIDERS.items():
        if not options.get(option):continue
        for item in selected:
            kind,value=item['kind'],item['indicator']
            supported=not (provider=='AbuseIPDB' and kind!='ip' or provider in ('URLhaus','ThreatFox') and kind=='sha1')
            if provider=='URLhaus' and kind=='ip' and ipaddress.ip_address(value).version!=4:supported=False
            warnings=['External lookup discloses this indicator to the named provider.']
            if kind=='url':
                parsed=urlsplit(value)
                warnings.append('The full URL, including its path and query values, is disclosed. It may contain credentials, tokens or personal information.')
                if parsed.username is not None or parsed.password is not None:warnings.append('The URL contains user information.')
            elif kind in ('domain','ip'):warnings.append('The indicator may reveal infrastructure or investigation context.')
            if not supported:warnings=['This service does not support this selected type; no external request will be sent.']
            entries.append(dict(provider=provider,destination=host,indicator_type=kind,indicator=value,
                action='eligible_for_lookup' if supported else 'not_sent_unsupported',
                occurrence_indices=item['occurrence_indices'],warnings=warnings))
    return entries


def consent_valid(consent,manifest):
    return (isinstance(consent,dict) and consent.get('version')==1 and consent.get('acknowledged') is True
        and bool(consent.get('review_id')) and bool(consent.get('reviewed_at_utc')) and consent.get('manifest')==manifest)


@contextmanager
def sharing_scope(job,manifest,approved):
    token=_context.set(dict(job_id=str(job['id']),owner=str(job['owner']),manifest=manifest,approved=approved))
    try:yield
    finally:_context.reset(token)


def blocked_status(owner,provider,kind,value):
    if not external_enabled():return 'blocked_by_policy'
    ctx=_context.get()
    if not ctx or ctx['owner']!=str(owner) or not ctx['approved']:return 'consent_required'
    if not any(e['provider']==provider and e['indicator_type']==kind and e['indicator']==value for e in ctx['manifest']):return 'not_authorized'
    return None


def blocked_result(owner,provider,kind,value):
    status=blocked_status(owner,provider,kind,value)
    if status:
        return dict(source=provider,indicator_type=kind,indicator=value,status=status,records=[],cached=False,
            checked_at_utc=now(),lookup_time_utc=None,reason='No external request was sent. Deployment policy and reviewed selection are required.')
    return None


def remote_attempt(owner,provider,kind,value,callback):
    # Commit audit intent before calling the network. An unfinished intent is not
    # proof that a provider received anything; process interruption may happen first.
    if blocked_status(owner,provider,kind,value):raise ValueError('External lookup authorization changed')
    ctx=_context.get()
    if not any(e['provider']==provider and e['indicator_type']==kind and e['indicator']==value and e['action']=='eligible_for_lookup' for e in ctx['manifest']):raise ValueError('Unsupported disclosure cannot be sent')
    identifier=uuid4()
    destination=next(host for name,host in PROVIDERS.values() if name==provider)
    with connect() as db:
        row=db.execute('INSERT INTO sharing_audit(id,job_id,owner,provider,indicator_type,indicator,destination) SELECT %s,id,owner,%s,%s,%s,%s FROM jobs WHERE id=%s AND owner=%s RETURNING id',
            (identifier,provider,kind,value,destination,ctx['job_id'],owner)).fetchone()
        if not row:raise ValueError('Sharing audit requires an owned investigation')
    try:
        result=callback()
    except Exception:
        with connect() as db:db.execute("UPDATE sharing_audit SET outcome='processing_error',finished_at=now() WHERE id=%s",(identifier,))
        raise
    with connect() as db:db.execute('UPDATE sharing_audit SET outcome=%s,finished_at=now() WHERE id=%s',(result['status'],identifier))
    return result


def audit_rows(job_id,owner):
    with connect() as db:
        rows=db.execute('SELECT id,provider,indicator_type,indicator,destination,started_at,finished_at,outcome FROM sharing_audit WHERE job_id=%s AND owner=%s ORDER BY started_at,id',(job_id,owner)).fetchall()
    return [{key:value.isoformat() if hasattr(value,'isoformat') else str(value) if key=='id' else value for key,value in row.items()} for row in rows]
