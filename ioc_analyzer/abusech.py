"""Read-only abuse.ch queries with explicit relationship semantics."""
import ipaddress,json,socket,urllib.error,urllib.parse,urllib.request
from .core import normalize
from .reputation import NoRedirect,MAX_RESPONSE,now
from .reputation_multi import validate_selection

SUPPORTED={'URLhaus':{'url','domain','ip','md5','sha256'},'ThreatFox':{'url','domain','ip','md5','sha256'}}
MAX_RECORDS=20


def request_spec(service,kind,value):
    if service not in SUPPORTED:raise ValueError('Unknown service')
    if kind not in SUPPORTED[service]:return None
    item=normalize(value)
    if item['kind']!=kind or (item['match_key'] if kind=='url' else item['normalized'])!=value:raise ValueError('Invalid normalized indicator')
    if kind=='ip' and (not ipaddress.ip_address(value).is_global or service=='URLhaus' and ipaddress.ip_address(value).version!=4):return None
    if service=='URLhaus':
        route,field=('url','url') if kind=='url' else ('host','host') if kind in ('domain','ip') else ('payload',kind+'_hash')
        return ('https://urlhaus-api.abuse.ch/v1/'+route+'/',urllib.parse.urlencode({field:value}).encode(),'application/x-www-form-urlencoded')
    body={'query':'search_hash','hash':value} if kind in ('md5','sha256') else {'query':'search_ioc','search_term':value,'exact_match':True}
    return ('https://threatfox-api.abuse.ch/api/v1/',json.dumps(body).encode(),'application/json')


def metadata(row):
    record={}
    for name in ('id','url_id','urlhaus_reference','reference','url_status','threat','threat_type','ioc_type','malware','malware_printable','signature','first_seen','last_seen','firstseen','lastseen','date_added','last_online','reporter'):
        v=row.get(name)
        if v is not None:
            if not isinstance(v,(str,int)) or isinstance(v,bool):raise ValueError('Invalid metadata')
            record[name]=str(v)[:4000]
    if row.get('tags') is not None:
        if not isinstance(row['tags'],list) or any(not isinstance(t,str) for t in row['tags']):raise ValueError('Invalid tags')
        record['tags']=[t[:200] for t in row['tags'][:50]]
    if row.get('confidence_level') is not None:
        n=row['confidence_level']
        if type(n) is not int or not 0<=n<=100:raise ValueError('Invalid confidence')
        record['provider_confidence']=n
    return record


def ip_endpoint(value):
    # A bare-IP selection does not confirm the port in an ip:port observation.
    if value.startswith('['):host,port=value[1:].split(']:',1)
    else:host,port=value.rsplit(':',1)
    if not port.isdigit() or not 1<=int(port)<=65535:raise ValueError('Invalid port')
    return str(ipaddress.ip_address(host))


def parse(service,kind,value,payload):
    if not isinstance(payload,dict):raise ValueError('Expected object')
    status=payload.get('query_status')
    if status in ('no_results','no_result'):
        return dict(status='not_found',records=[],provider_query_status=status)
    if status in ('auth_key_invalid','auth_key_not_found','auth_key_missing','unauthorized'):
        return dict(status='authentication_failed',records=[],provider_query_status=status)
    if status!='ok':return dict(status='provider_error',records=[],provider_query_status=str(status)[:100])
    records=[]
    available=0
    if service=='URLhaus':
        if kind=='url':
            if normalize(payload['url'])['match_key']!=value:raise ValueError('URL identity mismatch')
            records=[dict(metadata(payload),observed_indicator=payload['url'],relation='direct_url_match',identity_verified=True)]
            payloads=payload.get('payloads',[])
            if not isinstance(payloads,list) or len(payloads)>1000:raise ValueError('Invalid payload list')
            available=1+len(payloads)
            for item in payloads[:MAX_RECORDS-1]:
                digest=item.get('response_sha256') or item.get('response_md5')
                if not isinstance(digest,str) or normalize(digest)['kind'] not in ('md5','sha256'):raise ValueError('Invalid related payload hash')
                records.append(dict(metadata(item),observed_indicator=digest,relation='payload_observed_at_selected_url',identity_verified=False))
        elif kind in ('md5','sha256'):
            if payload.get(kind+'_hash')!=value:raise ValueError('Payload identity mismatch')
            records=[dict(metadata(payload),observed_indicator=value,relation='direct_payload_hash_match',identity_verified=True)]
            urls=payload.get('urls',[])
            if not isinstance(urls,list) or len(urls)>1000:raise ValueError('Invalid associated URLs')
            available=1+len(urls)
            for row in urls[:MAX_RECORDS-1]:
                normalized=normalize(row['url'])
                if normalized['kind']!='url':raise ValueError('Invalid URL')
                records.append(dict(metadata(row),observed_indicator=row['url'],relation='payload_download_location',identity_verified=False))
        else:
            rows=payload.get('urls')
            if not isinstance(rows,list) or len(rows)>1000:raise ValueError('Missing host URL records')
            for row in rows:
                if normalize(row['url'])['host']==value:
                    records.append(dict(metadata(row),observed_indicator=row['url'],relation='url_on_selected_host',identity_verified=True))
    else:
        rows=payload.get('data')
        if not isinstance(rows,list) or len(rows)>1000:raise ValueError('Invalid IOC list')
        for row in rows:
            observed=row['ioc'];ioc_type=row['ioc_type']
            if not isinstance(observed,str) or len(observed)>4096:raise ValueError('Invalid IOC')
            verified=False
            if kind in ('md5','sha256'):
                samples=row.get('malware_samples')
                if samples is not None:
                    if not isinstance(samples,list) or len(samples)>1000:raise ValueError('Invalid samples')
                    if not any(s.get(kind+'_hash')==value for s in samples):continue
                    verified=True
                relation='provider_hash_search_relation'
            elif kind=='ip' and ioc_type=='ip:port':
                if ip_endpoint(observed)!=value:continue
                relation='selected_ip_with_observed_port';verified=True
            else:
                normalized=normalize(observed)
                key=normalized['match_key'] if kind=='url' else normalized['normalized']
                if normalized['kind']!=kind or key!=value:continue
                if ioc_type not in (kind,'ip:port' if kind=='ip' else kind):continue
                relation='direct_indicator_match';verified=True
            record=dict(metadata(row),observed_indicator=observed,relation=relation,identity_verified=verified)
            if kind in ('md5','sha256') and verified:record['matched_sample_hash']=value
            records.append(record)
    if not records:raise ValueError('No verifiable or provider-scoped relationship')
    available=max(available,len(records))
    return dict(status='found',records=records[:MAX_RECORDS],returned_relationships=available,truncated=available>MAX_RECORDS,provider_query_status=status,provider_times_timezone='UTC')


def lookup(service,kind,value,key,opener=None):
    spec=request_spec(service,kind,value)
    result=dict(source=service,indicator_type=kind,indicator=value,status='unsupported',records=[],cached=False,checked_at_utc=now(),lookup_time_utc=None)
    if spec is None:
        result['reason']='SHA-1 is unsupported. URLhaus host queries support IPv4 only; non-global IPs are excluded.'
        return result
    result['status']='not_configured'
    if not key.strip():return result
    url,body,content_type=spec
    result['lookup_time_utc']=now()
    req=urllib.request.Request(url,data=body,headers={'Auth-Key':key.strip(),'Content-Type':content_type,'Accept':'application/json'})
    try:
        with (opener or urllib.request.build_opener(NoRedirect)).open(req,timeout=15) as response:
            if response.status!=200:raise ValueError('Unexpected status')
            raw=response.read(MAX_RESPONSE+1)
            if len(raw)>MAX_RESPONSE:raise ValueError('Response too large')
            payload=json.loads(raw)
        result.update(parse(service,kind,value,payload))
    except urllib.error.HTTPError as exc:
        result.update(status={401:'authentication_failed',403:'forbidden',429:'rate_limited'}.get(exc.code,'server_error' if exc.code>=500 else 'http_error'),http_status=exc.code);exc.close()
    except (TimeoutError,socket.timeout):result['status']='timeout'
    except urllib.error.URLError:result['status']='network_error'
    except (ValueError,KeyError,TypeError,AttributeError,OverflowError,OSError,RecursionError):result['status']='invalid_response'
    return result


def enrich(obs,selection,services,query):
    selected=validate_selection(obs,selection)
    result={}
    for service in services:
        if service not in SUPPORTED:raise ValueError('Unknown service')
        result[service]=dict(source=service,requested=True,results=[dict(query(service,i['kind'],i['indicator']),occurrence_indices=i['occurrence_indices']) for i in selected],
            note='Provider relationships are attributed context, not local execution evidence. Missing results do not establish safety. ThreatFox excludes expired IOCs from its API.')
    return result
