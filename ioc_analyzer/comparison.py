"""Deterministic comparison of saved evidence. Never rerun analysis or providers."""
from collections import Counter,defaultdict
from hashlib import sha256
import json
from .unified import time_bound

PAGE_SIZE=25
SCOPE_KEYS=('start','end','client_ip','include_headers','boundaries')
SERVICES=(('VirusTotal',('reputation',)),('AbuseIPDB',('abuseipdb',)),
          ('URLhaus',('abusech','URLhaus')),('ThreatFox',('abusech','ThreatFox')))


def canonical(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':'))


def event_key(source,event):
    # Source positions are references, not record identities. Preserve all saved
    # facts and raw line content; ignore only line-ending differences/positions.
    facts={key:value for key,value in event.items() if key!='evidence'}
    raw=event.get('evidence',{}).get('raw_line')
    return sha256(canonical([source,facts,raw.rstrip('\r\n') if isinstance(raw,str) else raw]).encode()).hexdigest()


def reference(source,index,kind='event'):
    return dict(type=kind,path=f'/evidence/{source}/'+('events/' if kind=='event' else 'occurrences/')+str(index),
                **(dict(source=source,event_index=index) if kind=='event' else dict(occurrence_index=index)))


def snapshot(report):
    if not isinstance(report,dict) or report.get('report_type')!='unified-investigation':
        raise ValueError('This saved report format cannot be compared')
    evidence=report.get('evidence')
    if not isinstance(evidence,dict) or not isinstance(evidence.get('observables',{}).get('occurrences'),list):
        raise ValueError('Saved evidence is incomplete and cannot be compared')
    occurrences=evidence['observables']['occurrences'];groups={};indices={}
    include_headers=report.get('scope',{}).get('include_headers',False)
    for index,item in enumerate(occurrences):
        kind=item['kind'];value=item.get('match_key') if kind=='url' else item.get('normalized')
        if value is None:value=item.get('normalized','')
        key=(kind,value);indices[index]=key
        group=groups.setdefault(key,dict(kind=kind,value=value,occurrences=0,eligible=0,matched=set(),rules=Counter(),ref=reference('observables',index,'occurrence')))
        group['occurrences']+=1
        if include_headers or not item.get('context','').startswith('header:'):group['eligible']+=1
    events={};buckets=defaultdict(list)
    for entry in report['timeline']:
        source,index=entry['source'],entry['event_index']
        if source not in ('dns','proxy') or not isinstance(index,int) or index<0:raise ValueError('Invalid saved event reference')
        if (source,index) in events:continue
        event=evidence[source]['events'][index];fingerprint=event_key(source,event)
        ref=reference(source,index);ref['line']=event.get('evidence',{}).get('line')
        compact=dict(source=source,time_utc=event.get('timestamp_utc'),client_ip=event.get('client_ip'),
            target=event.get('query') if source=='dns' else event.get('target'),method=event.get('method'),
            result=event.get('rcode_name') or event.get('rcode') if source=='dns' else event.get('http_status'),
            observation=event.get('observation'),reference=ref)
        events[(source,index)]=(fingerprint,compact);buckets[fingerprint].append(compact)
    for match in report['matches']:
        event=(match['source'],match['event_index'])
        if event not in events:raise ValueError('Saved match has no corresponding timeline record')
        # One event may support several message occurrences of the same value.
        for key in {indices[index] for index in match.get('occurrence_indices',[])}:
            group=groups[key];group['matched'].add(event)
            group['rules'][(match['rule'],events[event][0])]+=1
            if group['ref']['type']!='event':group['ref']=events[event][1]['reference']
    for group in groups.values():
        group['record_signature']=tuple(sorted(Counter(events[key][0] for key in group['matched']).items()))
        group['matched_events']=len(group.pop('matched'))
        names=Counter()
        for (rule,_),count in group['rules'].items():names[rule]+=count
        group['rule_names']=dict(sorted(names.items()))
        group['signature']=(group['occurrences'],group['eligible'],tuple(sorted(group['rules'].items())))
        group.pop('rules')
    return groups,buckets


def paged(rows,page):
    start=page*PAGE_SIZE
    return dict(items=rows[start:start+PAGE_SIZE],page=page,total_rows=len(rows),
                next_page=page+1 if start+PAGE_SIZE<len(rows) else None)


def compact_indicator(group):
    return None if group is None else {key:group[key] for key in ('occurrences','eligible','matched_events','ref','rule_names')}


def input_record(row,source):
    blob=row.get('message' if source=='message' else source)
    if blob is None:return dict(supplied=False,name=None,size_bytes=None,sha256=None)
    raw=bytes(blob)
    name=row['message_name'] if source=='message' else row['report'].get('evidence',{}).get(source,{}).get('source_file',{}).get('name')
    return dict(supplied=True,name=name,size_bytes=len(raw),sha256=sha256(raw).hexdigest())


def scope_value(scope,key):
    if key not in scope:return None,False
    value=scope[key]
    if key in ('start','end') and value is not None:
        try:return str(time_bound(value)),True
        except (ValueError,TypeError):return value,False
    return value,True


def compare(baseline,selected,indicator_page=0,event_page=0):
    if type(indicator_page) is not int or type(event_page) is not int or not 0<=indicator_page<=1000000 or not 0<=event_page<=1000000:
        raise ValueError('Invalid comparison page')
    left,right=baseline['report'],selected['report'];a,ae=snapshot(left);b,be=snapshot(right)
    inputs=[]
    for source in ('message','dns','proxy'):
        before,after=input_record(baseline,source),input_record(selected,source)
        inputs.append(dict(source=source,baseline=before,selected=after,
            changed=(before['supplied'],before['sha256'])!=(after['supplied'],after['sha256']),name_changed=before['name']!=after['name']))
    scopes=[]
    for key in SCOPE_KEYS:
        lv,lk=scope_value(left.get('scope',{}),key);rv,rk=scope_value(right.get('scope',{}),key)
        scopes.append(dict(field=key,baseline=left.get('scope',{}).get(key),selected=right.get('scope',{}).get(key),
            baseline_recorded=lk,selected_recorded=rk,state='unknown' if not(lk and rk) else 'same' if lv==rv else 'different'))
    policies=[]
    for source in ('observables','dns','proxy'):
        l=left['evidence'].get(source);r=right['evidence'].get(source)
        if l is None and r is None:continue
        policies.append(dict(source=source,baseline={k:l.get(k) for k in ('schema_version','policy','input_type')} if l else None,
            selected={k:r.get(k) for k in ('schema_version','policy','input_type')} if r else None))
    input_changed=any(item['changed'] for item in inputs)
    scope_changed=any(item['state']=='different' for item in scopes)
    policy_changed=any(item['baseline']!=item['selected'] for item in policies) or left.get('schema_version')!=right.get('schema_version')
    context='different' if input_changed or scope_changed or policy_changed else 'unknown' if any(item['state']=='unknown' for item in scopes) else 'same'
    indicators=[];icounts=Counter(only_in_baseline=0,only_in_selected=0,changed=0,unchanged=0)
    for key in sorted(set(a)|set(b)):
        before,after=a.get(key),b.get(key)
        state='only_in_selected' if before is None else 'only_in_baseline' if after is None else 'changed' if before['signature']!=after['signature'] else 'unchanged'
        icounts[state]+=1
        if state!='unchanged':
            reasons=[]
            if before and after:
                for field,code in [('occurrences','message_occurrences'),('eligible','eligibility'),('rule_names','match_rules'),('record_signature','matching_records')]:
                    if before[field]!=after[field]:reasons.append(code)
                if not reasons:reasons.append('matching_links')
            indicators.append(dict(kind=key[0],value=key[1],state=state,reasons=reasons,baseline=compact_indicator(before),selected=compact_indicator(after)))
    events=[];ecounts=Counter(only_in_baseline=0,only_in_selected=0,unchanged=0)
    for key in sorted(set(ae)|set(be)):
        before,after=ae.get(key,[]),be.get(key,[]);common=min(len(before),len(after));ecounts['unchanged']+=common
        for side,rows in (('baseline',before[common:]),('selected',after[common:])):
            ecounts['only_in_'+side]+=len(rows)
            for row in rows:events.append(dict(side=side,**row))
    events.sort(key=lambda row:(row['time_utc'] or '',row['source'],row['side'],row['reference']['event_index']))
    coverage=[]
    for source in ('dns','proxy'):
        def counts(report):
            if source not in report['evidence']:return None
            source_counts=report.get('summary',{}).get('sources',{}).get(source,{})
            return {key:source_counts.get(key) for key in ('accepted_rows','rejected_rows','in_scope_events','filtered_events')}
        coverage.append(dict(source=source,baseline=counts(left),selected=counts(right)))
    external=[]
    for name,path in SERVICES:
        def data(report):
            value=report
            for part in path:value=value.get(part,{})
            return value
        l,r=data(left),data(right)
        def external_summary(value):
            statuses=Counter(item.get('status','unknown') for item in value.get('results',[]))
            return dict(requested=value.get('requested',False),statuses=dict(sorted(statuses.items())))
        external.append(dict(provider=name,baseline=external_summary(l),selected=external_summary(r),saved_context_changed=l!=r))
    identity=lambda row:dict(id=str(row['id']),created=row['created'].isoformat() if hasattr(row['created'],'isoformat') else row['created'],message_name=row['message_name'])
    return dict(schema_version='1.0',baseline=identity(baseline),selected=identity(selected),context=context,
        inputs=inputs,scope=scopes,policies=policies,
        indicators=dict(counts=dict(icounts),baseline_total=len(a),selected_total=len(b),**paged(indicators,indicator_page)),
        events=dict(counts=dict(ecounts),baseline_total=sum(map(len,ae.values())),selected_total=sum(map(len,be.values())),**paged(events,event_page)),
        coverage=coverage,external=external)
