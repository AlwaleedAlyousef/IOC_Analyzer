"""Deterministic interpretation of saved evidence; no I/O or provider requests."""
import hashlib

SCHEMA='1.0'
POLICY='evidence-interpretation-v1'
MAX_INDICATORS=200
MAX_REFERENCES=50
PROVIDERS=(('VirusTotal','reputation'),('AbuseIPDB','abuseipdb'),('URLhaus','abusech/URLhaus'),('ThreatFox','abusech/ThreatFox'))


def pointer(report,path):
    value=report
    for key in path.strip('/').split('/'):
        value=value[int(key)] if isinstance(value,list) else value[key]
    return value


def ref(kind,path,**values):
    return dict(type=kind,path=path,**values)


def event_ref(report,source,index):
    event=report['evidence'][source]['events'][index]
    evidence=event.get('evidence',{})
    return ref('event',f'/evidence/{source}/events/{index}',source=source,event_index=index,
        line=evidence.get('line'),byte_start=evidence.get('byte_start'),byte_end=evidence.get('byte_end'))


def event_bundle(report,keys):
    ordered=sorted(keys)
    return dict(event_count=len(ordered),event_refs=[event_ref(report,*key) for key in ordered[:MAX_REFERENCES]],references_truncated=len(ordered)>MAX_REFERENCES)


def providers(report):
    for name,path in PROVIDERS:
        try:data=pointer(report,'/'+path)
        except (KeyError,IndexError):data={}
        yield name,path,data


def build(report):
    evidence=report.get('evidence',{})
    obs=evidence.get('observables',{})
    occurrences=obs.get('occurrences',[])
    scope=report.get('scope',{})
    include_headers=scope.get('include_headers',False)
    groups={};occurrence_group={}
    for index,item in enumerate(occurrences):
        kind=item['kind'];value=item.get('match_key') if kind=='url' else item.get('normalized')
        if value is None:value=item.get('normalized','')
        key=(kind,value)
        if key not in groups:
            groups[key]=dict(id=hashlib.sha256((kind+'\0'+value).encode()).hexdigest(),kind=kind,value=value,
                occurrence_indices=[],eligible_indices=[],excluded_header_indices=[],event_keys=set(),match_indices=set(),rule_keys={},provider_refs=[])
        group=groups[key];group['occurrence_indices'].append(index);occurrence_group[index]=key
        if item.get('context','').startswith('header:') and not include_headers:group['excluded_header_indices'].append(index)
        else:group['eligible_indices'].append(index)

    categories={key:set() for key in ('dns','proxy','full_url','host_only','connect_host','proxy_denied','http_2xx','http_403_without_denial')}
    matched_keys=set()
    for item in report.get('timeline',[]):
        source,index=item['source'],item['event_index']
        matched_keys.add((source,index));categories[source].add((source,index))
        if source=='proxy':
            event=evidence[source]['events'][index]
            denied=event.get('observation')=='proxy_denied'
            if denied:categories['proxy_denied'].add((source,index))
            if event.get('method')!='CONNECT' and not denied:
                status=event.get('http_status',0)
                if 200<=status<300:categories['http_2xx'].add((source,index))
                if status==403:categories['http_403_without_denial'].add((source,index))
    rules={'proxy_url_exact_v1':'full_url','proxy_host_exact_v1':'host_only','proxy_connect_host_v1':'connect_host'}
    for match_index,match in enumerate(report.get('matches',[])):
        key=(match['source'],match['event_index'])
        if key not in matched_keys:continue
        rule=match['rule']
        if rule in rules:categories[rules[rule]].add(key)
        # Several source occurrences of the same normalized value are one row.
        for group_key in {occurrence_group[i] for i in match.get('occurrence_indices',[]) if i in occurrence_group}:
            group=groups[group_key]
            group['event_keys'].add(key);group['match_indices'].add(match_index)
            group['rule_keys'].setdefault(rule,set()).add(key)

    gaps=[]
    def gap(code,title,statement,count,references):
        gaps.append(dict(code=code,title=title,statement=statement,count=count,refs=references[:MAX_REFERENCES],references_truncated=len(references)>MAX_REFERENCES))
    coverage=[]
    for source in ('dns','proxy'):
        data=evidence.get(source)
        if data is None:
            coverage.append(dict(source=source,supplied=False,accepted_rows=None,rejected_rows=None,in_scope_events=None,filtered_events=None))
            gap('missing_'+source,'Missing '+source.upper()+' source',f'No {source.upper()} log was supplied. Activity in this source cannot be assessed.',1,[ref('source','/evidence/'+source,source=source)])
            continue
        counts=data.get('counts',{})
        saved_counts=report.get('summary',{}).get('sources',{}).get(source,{})
        accepted=counts.get('accepted_rows',len(data.get('events',[])))
        rejected=counts.get('rejected_rows',0)
        in_scope=saved_counts.get('in_scope_events')
        filtered=saved_counts.get('filtered_events')
        coverage.append(dict(source=source,supplied=True,accepted_rows=accepted,rejected_rows=rejected,in_scope_events=in_scope,filtered_events=filtered))
        if rejected:
            refs=[ref('issue',f'/evidence/{source}/issues/{i}',source=source,issue_index=i) for i in range(len(data.get('issues',[])))]
            gap('rejected_'+source,'Rejected '+source.upper()+' rows','These rows were not analyzed as valid events. Review the original source diagnostics.',rejected,refs)
        if not accepted:gap('empty_'+source,'No accepted '+source.upper()+' events','This source supplied no accepted events; this is not evidence that no activity occurred.',0,[ref('source','/evidence/'+source,source=source)])
        warned=[i for i,event in enumerate(data.get('events',[])) if event.get('warnings')]
        if warned:gap('warnings_'+source,'Source parsing notes','Accepted rows have parsing notes. Some fields may be unavailable or unsuitable for matching.',len(warned),[event_ref(report,source,i) for i in warned])
        if filtered:
            gap('filtered_'+source,'Events outside the selected scope','These accepted events were excluded by time or client filters, but remain in the saved evidence.',filtered,[ref('scope','/scope'),ref('source','/summary/sources/'+source,source=source)])
    if any(scope.get(key) for key in ('start','end','client_ip')):
        gap('scope_filters','Restricted investigation scope','Findings apply only to the saved time/client scope. Time boundaries are inclusive.',1,[ref('scope','/scope')])

    message_issues=obs.get('issues',[])
    attachments=[i for i,issue in enumerate(message_issues) if issue.get('reason')=='Attachment not analyzed']
    attachment_indices=set(attachments)
    other_notes=[i for i in range(len(message_issues)) if i not in attachment_indices]
    if attachments:
        gap('attachments_skipped','Message attachment parts skipped','Contents of these attachment parts were not analyzed. Findings cover the supported message sections only.',len(attachments),[ref('issue',f'/evidence/observables/issues/{i}',source='observables',issue_index=i) for i in attachments])
    if other_notes:
        gap('message_notes','Message extraction notes','Extraction or decoding notes may limit the message content available for correlation.',len(other_notes),[ref('issue',f'/evidence/observables/issues/{i}',source='observables',issue_index=i) for i in other_notes])
    header_indices=[i for i,item in enumerate(occurrences) if item.get('context','').startswith('header:')]
    if header_indices:
        gap('header_policy','Unverified message headers','Header observables were included by the saved scope; header claims remain unverified.' if include_headers else 'Header observables were excluded from local matching by the saved scope. They remain available as evidence.',len(header_indices),[ref('occurrence',f'/evidence/observables/occurrences/{i}',occurrence_index=i) for i in header_indices])
    warnings=[i for i,item in enumerate(occurrences) if item.get('warning')]
    if warnings:gap('observable_warnings','Observable normalization notes','Some extracted values need source review, such as retained trailing punctuation.',len(warnings),[ref('occurrence',f'/evidence/observables/occurrences/{i}',occurrence_index=i) for i in warnings])

    provider_summary=[]
    for name,path,data in providers(report):
        results=data.get('results',[])
        found=sum(item['status']=='found' for item in results)
        missing=sum(item['status']=='not_found' for item in results)
        provider_summary.append(dict(provider=name,requested=bool(data.get('requested')),found=found,not_found=missing,unresolved=len(results)-found-missing))
        unresolved=[]
        for index,item in enumerate(results):
            reference=ref('provider','/'+path+'/results/'+str(index),provider=name,result_index=index)
            kind=item.get('indicator_type','sha256' if name=='VirusTotal' else 'ip' if name=='AbuseIPDB' else None)
            key=(kind,item.get('indicator'))
            if key in groups:
                groups[key]['provider_refs'].append(dict(reference,status=item['status'],cached=bool(item.get('cached')),lookup_time_utc=item.get('lookup_time_utc')))
            if item['status'] not in ('found','not_found'):unresolved.append(reference)
        if unresolved:gap('unresolved_'+name,'Incomplete '+name+' lookups','Unsupported, blocked, deferred, missing-key and failed outcomes remain unresolved; they are not negative findings.',len(unresolved),unresolved)
        if data.get('requested') and not results:
            gap('no_results_'+name,'No '+name+' lookup results','This service was requested but no eligible result entries are saved. Review selection and service support.',0,[ref('provider','/'+path,provider=name)])

    all_groups=list(groups.values())
    dns_only=[g for g in all_groups if any(s=='dns' for s,_ in g['event_keys']) and not any(s=='proxy' for s,_ in g['event_keys'])]
    unsupported=[g for g in all_groups if g['eligible_indices'] and g['kind'] not in ('domain','url','ip')]
    if unsupported:
        gap('not_observable_in_logs','Some indicator types cannot be matched in these logs','File hashes are not observable in the supplied DNS/proxy destination fields. External file context does not establish local file activity.',len(unsupported),[ref('occurrence',f"/evidence/observables/occurrences/{g['eligible_indices'][0]}",occurrence_index=g['eligible_indices'][0]) for g in unsupported])
    if not occurrences:gap('no_observables','No supported message observables','No supported observables were extracted. Review message format and extraction coverage before interpreting missing matches.',0,[ref('source','/evidence/observables',source='observables')])

    definitions=[
        ('dns','DNS query observations','DNS query matches were recorded in the supplied scope. A lookup does not establish a later connection.'),
        ('full_url','Full URL observations','Proxy events matched complete URL keys, including preserved path/query values. They do not prove user intent, a download or execution.'),
        ('host_only','Host-only observations','The destination host matched. The full URL path, query, scheme or port is not established by this rule.'),
        ('connect_host','CONNECT destination observations','The proxy recorded tunnel destinations. Encrypted request URLs and content are not visible.'),
        ('proxy_denied','Explicit proxy denials','The proxy log recorded a proxy-denial classification for these matching events.'),
        ('http_2xx','HTTP 2xx recorded','Matching HTTP transactions recorded a 2xx status. Status alone does not establish a file download or compromise.'),
        ('http_403_without_denial','HTTP 403 without explicit proxy denial','A 403 status was logged without a proxy-denial classification. This differs from an explicit proxy denial; origin attribution needs context.'),
    ]
    findings=[]
    for key,title,statement in definitions:
        if categories[key]:findings.append(dict(code=key,title=title,statement=statement,**event_bundle(report,categories[key])))
    if not matched_keys:findings.append(dict(code='no_matches',title='No matching local events',statement='No local events matched the extracted indicators under the supplied scope. This does not establish safety or absence of activity.',event_count=0,event_refs=[],references_truncated=False))

    indicators=[]
    # Prioritize rows with local evidence, then external context, without changing
    # source/event counts. The full original occurrences remain in the report.
    ordered=sorted(all_groups,key=lambda g:(not bool(g['event_keys']),not bool(g['provider_refs']),g['occurrence_indices'][0]))
    for group in ordered[:MAX_INDICATORS]:
        eligible=group['eligible_indices'];keys=group['event_keys']
        state='excluded_header' if not eligible else 'matched' if keys else 'not_observable_in_logs' if group['kind'] not in ('domain','url','ip') else 'no_match_in_scope'
        indicators.append(dict(id=group['id'],kind=group['kind'],value=group['value'],local_state=state,
            occurrence_count=len(group['occurrence_indices']),eligible_occurrence_count=len(eligible),excluded_header_count=len(group['excluded_header_indices']),
            occurrence_refs=[ref('occurrence',f'/evidence/observables/occurrences/{i}',occurrence_index=i) for i in group['occurrence_indices'][:MAX_REFERENCES]],
            occurrence_refs_truncated=len(group['occurrence_indices'])>MAX_REFERENCES,
            rule_event_counts={rule:len(events) for rule,events in group['rule_keys'].items()},
            dns_events=sum(s=='dns' for s,_ in keys),proxy_events=sum(s=='proxy' for s,_ in keys),
            provider_refs=group['provider_refs'],**event_bundle(report,keys)))
    if len(all_groups)>MAX_INDICATORS:gap('indicator_limit','Indicator table display limit','Only the first evidence-prioritized indicator rows are summarized. All extracted occurrences remain in the original saved evidence.',len(all_groups)-MAX_INDICATORS,[ref('source','/evidence/observables',source='observables')])
    totals=dict(matched_events=len(matched_keys),distinct_indicators=len(all_groups),matched_indicators=sum(bool(g['event_keys']) for g in all_groups),dns_events=len(categories['dns']),proxy_events=len(categories['proxy']),
        dns_only_indicators=len(dns_only),rejected_rows=report.get('summary',{}).get('rejected_rows',0),message_notes=len(message_issues),attachment_parts_skipped=len(attachments))
    return dict(schema_version=SCHEMA,policy=POLICY,basis_report_id=report.get('report_id'),basis_generated_at=report.get('generated_at'),
        totals=totals,findings=findings,indicators=indicators,coverage=coverage,gaps=gaps,provider_summary=provider_summary,
        limits=dict(indicator_rows=MAX_INDICATORS,reference_samples=MAX_REFERENCES,indicators_truncated=len(all_groups)>MAX_INDICATORS),
        notes=['Counts describe observations and normalized indicators, not people, unique transactions or incidents.',
            'An event may support multiple indicators and finding categories. Category counts are not additive. Duplicate log rows remain separate events.',
            'DNS-only means no proxy match in the supplied scope; it does not establish that no connection happened.',
            'External provider results remain separate context. Found is not a local compromise verdict; not found is not a safety verdict.',
            'This interpretation uses the saved evidence only and does not identify a person, infer a campaign or assign an automated risk score.'])


def for_report(report):
    saved=report.get('interpretation')
    if isinstance(saved,dict) and saved.get('schema_version')==SCHEMA and saved.get('basis_report_id')==report.get('report_id'):
        return saved,'saved'
    return build(report),'derived_from_saved_report'


def reference_label(reference):
    kind=reference['type']
    if kind=='event':return reference['source'].upper()+' event '+str(reference['event_index'])+' / line '+str(reference.get('line'))+' / bytes ['+str(reference.get('byte_start'))+', '+str(reference.get('byte_end'))+')'
    if kind=='occurrence':return 'Message occurrence '+str(reference['occurrence_index'])
    if kind=='issue':return reference['source'].upper()+' diagnostic '+str(reference['issue_index'])
    if kind=='provider':return reference['provider']+' context'+(' result '+str(reference['result_index']) if 'result_index' in reference else '')
    if kind=='scope':return 'Saved investigation scope'
    return 'Saved '+reference.get('source','report')+' evidence'
