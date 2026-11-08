"""Optional existing SHA-256 report retrieval; never upload or submit scans."""
from datetime import datetime, timezone
import json
import re
import socket
import urllib.error
import urllib.request

SOURCE = 'VirusTotal'
MAX_HASHES = 3
MAX_RESPONSE = 2 * 1024 * 1024

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def now():
    return datetime.now(timezone.utc).isoformat()


def lookup(sha256, api_key, opener=None):
    if not re.fullmatch('[0-9a-f]{64}', sha256):
        raise ValueError('Invalid normalized SHA-256')
    result = dict(source=SOURCE,indicator_type='sha256',indicator=sha256,
                  lookup_time_utc=None,checked_at_utc=now(),cached=False,status='not_configured')
    if not api_key.strip():
        return result
    result['lookup_time_utc']=now()
    request=urllib.request.Request('https://www.virustotal.com/api/v3/files/'+sha256,
                                  headers={'x-apikey':api_key.strip(),'Accept':'application/json'})
    try:
        with (opener or urllib.request.build_opener(NoRedirect)).open(request,timeout=15) as response:
            if response.status != 200:
                raise ValueError('Unexpected HTTP status')
            raw=response.read(MAX_RESPONSE+1)
            if len(raw)>MAX_RESPONSE: raise ValueError('Response exceeds size limit')
            payload=json.loads(raw)
        resource=payload['data'];attrs=resource['attributes']
        if resource['type']!='file' or resource['id']!=sha256 or not isinstance(attrs,dict):
            raise ValueError('Invalid report identity')
        if attrs.get('sha256',sha256)!=sha256: raise ValueError('Conflicting SHA-256')
        stats=attrs.get('last_analysis_stats')
        if stats is not None and (not isinstance(stats,dict) or any(type(n) is not int or n<0 for n in stats.values())):
            raise ValueError('Invalid statistics')
        stamp=attrs.get('last_analysis_date')
        if stamp is not None and type(stamp) not in (int,float): raise ValueError('Invalid timestamp')
        stamp=datetime.fromtimestamp(stamp,timezone.utc).isoformat() if stamp is not None else None
        name=attrs.get('meaningful_name')
        if name is not None and not isinstance(name,str):raise ValueError('Invalid file name')
        result.update(status='found',source_report_id=sha256,analysis_stats=stats,
                      last_analysis_time_utc=stamp,file_name=name[:500] if name else name)
    except urllib.error.HTTPError as exc:
        result.update(status={404:'not_found',401:'authentication_failed',403:'forbidden',429:'rate_limited'}.get(exc.code,'server_error' if exc.code>=500 else 'http_error'),http_status=exc.code)
        exc.close()
    except (TimeoutError,socket.timeout):result['status']='timeout'
    except urllib.error.URLError as exc:result['status']='timeout' if isinstance(exc.reason,TimeoutError) else 'network_error'
    except (ValueError,KeyError,TypeError,AttributeError,OverflowError,OSError,RecursionError):result['status']='invalid_response'
    return result


def enrich(observables, enabled=False, query=None):
    result=dict(source=SOURCE,requested=enabled,policy='existing_sha256_reports_only',
                max_hashes=MAX_HASHES,results=[],excluded_occurrences=[],note='Provider detections are context for review, not a verdict. Not found does not establish safety.')
    if not enabled:
        result['status']='disabled'
        return result
    groups={}
    for index,item in enumerate(observables['occurrences']):
        if item['kind']!='sha256':continue
        if item.get('context','').startswith('header:'):
            result['excluded_occurrences'].append(dict(occurrence_index=index,reason='Unverified header excluded'))
            continue
        groups.setdefault(item['normalized'],[]).append(index)
    result['candidate_hashes']=len(groups)
    for index,(indicator,indices) in enumerate(groups.items()):
        item=query(indicator) if index<MAX_HASHES else dict(source=SOURCE,indicator_type='sha256',indicator=indicator,status='skipped_limit',lookup_time_utc=None,cached=False)
        result['results'].append(dict(item,occurrence_indices=indices))
    result['status']='no_eligible_hashes' if not groups else 'finished'
    return result
