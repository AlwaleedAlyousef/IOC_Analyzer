"""Read-only global IP check. Never submit abuse reports."""
from datetime import datetime,timezone
import ipaddress,json,socket,urllib.request,urllib.error,urllib.parse
from .reputation import NoRedirect,MAX_RESPONSE,now
from .reputation_multi import validate_selection


def lookup(value,key,opener=None):
    address=ipaddress.ip_address(value)
    if str(address)!=value or not address.is_global:raise ValueError('Only normalized global IP addresses are eligible')
    result=dict(source='AbuseIPDB',indicator_type='ip',indicator=value,status='not_configured',cached=False,
                checked_at_utc=now(),lookup_time_utc=None,lookback_days=30)
    if not key.strip():return result
    result['lookup_time_utc']=now()
    request=urllib.request.Request('https://api.abuseipdb.com/api/v2/check?'+urllib.parse.urlencode({'ipAddress':value,'maxAgeInDays':30}),headers={'Key':key.strip(),'Accept':'application/json'})
    try:
        with (opener or urllib.request.build_opener(NoRedirect)).open(request,timeout=15) as response:
            if response.status!=200:raise ValueError('Unexpected response')
            raw=response.read(MAX_RESPONSE+1)
            if len(raw)>MAX_RESPONSE:raise ValueError('Response too large')
            data=json.loads(raw)['data']
        if str(ipaddress.ip_address(data['ipAddress']))!=value:raise ValueError('IP identity mismatch')
        score=data['abuseConfidenceScore']
        if type(score) is not int or not 0<=score<=100:raise ValueError('Invalid provider score')
        for field in ('totalReports','numDistinctUsers'):
            n=data.get(field)
            if n is not None and (type(n) is not int or n<0):raise ValueError('Invalid report count')
        stamp=data.get('lastReportedAt')
        if stamp is not None:
            parsed=datetime.fromisoformat(stamp.replace('Z','+00:00'))
            if parsed.tzinfo is None:raise ValueError('Missing report timezone')
            stamp=parsed.astimezone(timezone.utc).isoformat()
        result.update(status='found',abuse_confidence_score=score,total_reports=data.get('totalReports'),
                      distinct_reporters=data.get('numDistinctUsers'),last_reported_at_utc=stamp)
    except urllib.error.HTTPError as exc:
        result.update(status={401:'authentication_failed',403:'forbidden',404:'not_found',429:'rate_limited'}.get(exc.code,'server_error' if exc.code>=500 else 'http_error'),http_status=exc.code);exc.close()
    except (TimeoutError,socket.timeout):result['status']='timeout'
    except urllib.error.URLError:result['status']='network_error'
    except (ValueError,KeyError,TypeError,AttributeError,OverflowError,OSError,RecursionError):result['status']='invalid_response'
    return result


def enrich(obs,selection,query):
    selected=validate_selection(obs,selection)
    ips=[item for item in selected if item['kind']=='ip']
    return dict(source='AbuseIPDB',requested=True,lookback_days=30,
                results=[dict(query(i['indicator']),occurrence_indices=i['occurrence_indices']) for i in ips],
                excluded_indicators=[dict(kind=i['kind'],indicator=i['indicator'],reason='AbuseIPDB supports IP checks only') for i in selected if i['kind']!='ip'],
                note='Community abuse reports and the provider score are context, not proof of local compromise. Zero reports does not establish safety.')
