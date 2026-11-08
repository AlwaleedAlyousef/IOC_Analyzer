"""Deterministic eligible indicator selection and existing-report lookups."""
import base64
import hashlib
import ipaddress
import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime,timezone
from .core import normalize
from .reputation import NoRedirect,MAX_RESPONSE,now

MAX_SELECTED=3
MAX_PREVIEW=100


def candidate_id(kind,value):
    return hashlib.sha256((kind+'\0'+value).encode()).hexdigest()


def candidates(obs):
    groups={}
    for index,item in enumerate(obs['occurrences']):
        if item.get('context','').startswith('header:'):continue
        kind=item['kind']
        if kind not in ('md5','sha1','sha256','ip','domain','url'):continue
        value=item['match_key'] if kind=='url' else item['normalized']
        if kind=='url' and len(value.encode())>2048:continue
        if kind=='ip' and not ipaddress.ip_address(value).is_global:continue
        identifier=candidate_id(kind,value)
        if identifier not in groups and len(groups)>=MAX_PREVIEW:continue
        groups.setdefault(identifier,dict(id=identifier,kind=kind,indicator=value,occurrence_indices=[],sensitive=kind=='url'))['occurrence_indices'].append(index)
    return list(groups.values())


def validate_selection(obs,identifiers):
    if not isinstance(identifiers,list) or any(not isinstance(i,str) for i in identifiers):raise ValueError('Invalid indicator selection')
    if len(identifiers)!=len(set(identifiers)) or len(identifiers)>MAX_SELECTED:raise ValueError('Select at most three unique indicators')
    available={i['id']:i for i in candidates(obs)}
    if any(i not in available for i in identifiers):raise ValueError('Selection does not match the supplied message; preview it again')
    return [available[i] for i in identifiers]


def lookup(kind,value,key,opener=None):
    item=normalize(value)
    if item['kind']!=kind or (item['match_key'] if kind=='url' else item['normalized'])!=value:raise ValueError('Invalid normalized indicator')
    if kind=='ip' and not ipaddress.ip_address(value).is_global:raise ValueError('Only global IP addresses are eligible')
    paths={'md5':'files','sha1':'files','sha256':'files','ip':'ip_addresses','domain':'domains','url':'urls'}
    if kind not in paths:raise ValueError('Unsupported indicator type')
    identifier=base64.urlsafe_b64encode(value.encode()).decode().rstrip('=') if kind=='url' else urllib.parse.quote(value,safe='')
    result=dict(source='VirusTotal',indicator_type=kind,indicator=value,status='not_configured',cached=False,checked_at_utc=now(),lookup_time_utc=None)
    if not key.strip():return result
    result['lookup_time_utc']=now()
    request=urllib.request.Request('https://www.virustotal.com/api/v3/'+paths[kind]+'/'+identifier,headers={'x-apikey':key.strip(),'Accept':'application/json'})
    try:
        with (opener or urllib.request.build_opener(NoRedirect)).open(request,timeout=15) as response:
            if response.status!=200:raise ValueError('Unexpected status')
            raw=response.read(MAX_RESPONSE+1)
            if len(raw)>MAX_RESPONSE:raise ValueError('Response too large')
            payload=json.loads(raw)
        resource=payload['data'];attrs=resource['attributes'];rid=resource['id']
        expected='file' if kind in ('md5','sha1','sha256') else 'ip_address' if kind=='ip' else kind
        if resource['type']!=expected or not isinstance(attrs,dict):raise ValueError('Wrong resource type')
        if kind in ('md5','sha1','sha256'):
            if not re.fullmatch('[0-9a-f]{64}',rid):raise ValueError('Invalid file report ID')
            if kind=='sha256' and rid!=value:raise ValueError('File identity mismatch')
            if kind!='sha256' and attrs.get(kind)!=value:raise ValueError('Missing or mismatched requested hash')
            if attrs.get('sha256',rid)!=rid:raise ValueError('Conflicting file SHA-256')
        elif kind=='url':
            if not re.fullmatch('[0-9a-f]{64}',rid) or normalize(attrs['url'])['match_key']!=value:raise ValueError('URL identity mismatch')
        elif kind=='ip':
            if str(ipaddress.ip_address(rid))!=value:raise ValueError('IP identity mismatch')
        elif rid!=value:raise ValueError('Domain identity mismatch')
        stats=attrs.get('last_analysis_stats')
        if stats is not None and (not isinstance(stats,dict) or any(type(n) is not int or n<0 for n in stats.values())):raise ValueError('Invalid statistics')
        stamp=attrs.get('last_analysis_date')
        if stamp is not None and type(stamp) not in (int,float):raise ValueError('Invalid analysis timestamp')
        result.update(status='found',source_report_id=rid,analysis_stats=stats,last_analysis_time_utc=datetime.fromtimestamp(stamp,timezone.utc).isoformat() if stamp is not None else None)
    except urllib.error.HTTPError as exc:
        result.update(status={404:'not_found',401:'authentication_failed',403:'forbidden',429:'rate_limited'}.get(exc.code,'server_error' if exc.code>=500 else 'http_error'),http_status=exc.code);exc.close()
    except (TimeoutError,socket.timeout):result['status']='timeout'
    except urllib.error.URLError:result['status']='network_error'
    except (ValueError,KeyError,TypeError,AttributeError,OverflowError,OSError,RecursionError):result['status']='invalid_response'
    return result


def enrich_selected(obs,identifiers,query):
    selected=validate_selection(obs,identifiers)
    return dict(source='VirusTotal',requested=True,policy='explicit_indicator_selection_v1',selected_indicators=[dict(i) for i in selected],
                results=[dict(query(i['kind'],i['indicator']),occurrence_indices=i['occurrence_indices']) for i in selected],
                status='finished' if selected else 'no_indicators_selected',
                note='Only selected indicators were eligible for external lookup. Provider detections are context, not a verdict.')
