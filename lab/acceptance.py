"""Explicit expectations for web investigations using the controlled live lab."""
from email.message import EmailMessage
from email import policy
from datetime import datetime,timedelta,timezone
import hashlib
from .verify import verify

CORE_FIELDS=('scope','evidence','matches','timeline','summary')


def matched_events(report,source):
    return [(item,report['evidence'][source]['events'][item['event_index']])
        for item in report['timeline'] if item['source']==source]


def source_hashes(files):
    return {name:hashlib.sha256(data).hexdigest() for name,data in files.items()}


def cases(files,reference):
    # Derived cases deliberately edit a copy. Original sensor evidence is retained.
    source=reference['evidence']
    portal_dns=next(event for event in source['dns']['events'] if event.get('query_key')=='portal.lab.test')
    first=min(datetime.fromisoformat(event['timestamp_utc']) for name in ('dns','proxy') for event in source[name]['events'])
    before=(first-timedelta(seconds=1)).astimezone(timezone.utc).isoformat()
    exact=b'http://portal.lab.test:8080/Login?Token=AbC'
    if files['message'].count(exact)!=1:raise ValueError('Expected one exact lab URL in the message')
    newline=b'' if files['dns'].endswith(b'\n') else b'\n'
    raw_line=portal_dns['evidence']['raw_line'].encode('utf-8')
    # Parser evidence may retain or omit the final line terminator.
    duplicate=raw_line.rstrip(b'\r\n')+b'\n'
    email=EmailMessage()
    email['From']='lab-notice@sender.lab.test'
    email['To']='analyst@review.lab.test'
    email['Subject']='Controlled account verification scenario'
    email['Authentication-Results']='portal.lab.test.evil.lab.test; spf=pass'
    email.set_content(files['message'].decode('utf-8'),cte='quoted-printable')
    email.add_alternative('<p>Controlled message, no real account.</p><a href="http://portal.lab.test:8080/Login?Token=AbC">Review local portal</a><a href="http://blocked.lab.test:8080/Blocked">Second local destination</a><p>quiet.lab.test</p>',subtype='html')
    email.add_attachment(b'http://portal.lab.test.evil.lab.test:8080/Other\n',maintype='application',subtype='octet-stream',filename='ignored-evidence.txt')
    definitions=[
        ('full-evidence',files,{},'Unmodified live Zeek/Squid evidence through the web queue.'),
        ('time-excluded',files,{'end':before},'All source events are outside the time scope; evidence remains retained.'),
        ('query-case-change',dict(files,message=files['message'].replace(exact,exact.replace(b'AbC',b'abc'))),{},'Edited message only: query values differ, so the original login URL is a host-only match.'),
        ('malformed-row',dict(files,dns=files['dns']+newline+b'not-json\n'),{},'Edited DNS copy: one deliberate invalid row must remain visible in diagnostics.'),
        ('duplicate-row',dict(files,dns=files['dns']+newline+duplicate),{},'Edited DNS copy: one repeated portal observation must remain a separate matching event.'),
        ('dns-only',dict(files,message=b'Controlled DNS-only indicator: quiet.lab.test\n'),{},'Edited message: the DNS-only destination has no matching proxy event.'),
        ('mime-envelope',dict(files,message=email.as_bytes(policy=policy.SMTP)),{},'Generated multipart EML: quoted-printable text, HTML links, unverified headers and an intentionally skipped attachment.'),
    ]
    return [dict(name=name,message_name='message.eml' if name=='mime-envelope' else 'message.txt',files={k:bytes(v) for k,v in data.items()},options=options,description=description) for name,data,options,description in definitions]


def evaluate(name,report,reference,files,status):
    privacy=report.get('privacy',{})
    enabled=[report.get('reputation',{}),report.get('abuseipdb',{}),*report.get('abusech',{}).values()]
    fingerprints=source_hashes(files)
    checks={
        'local_only_no_providers_requested':not any(p.get('requested') for p in enabled) and privacy.get('requested_services')==[],
        'no_outbound_attempts_recorded':privacy.get('audit_events')==[],
        'uploaded_source_fingerprints_preserved':all(report['evidence'][source]['source_file']['sha256']==fingerprints[field] for field,source in [('message','observables'),('dns','dns'),('proxy','proxy')]),
        'expected_job_status':status==('completed_with_issues' if name=='malformed-row' else 'completed'),
    }
    interpretation=report.get('interpretation',{})
    checks['interpretation_saved_for_this_report']=interpretation.get('basis_report_id')==report['report_id']
    checks['interpretation_preserves_event_count']=interpretation.get('totals',{}).get('matched_events')==report['summary']['matched_events']
    dns=matched_events(report,'dns');proxy=matched_events(report,'proxy')
    if name=='full-evidence':
        checks.update({'scenario_'+key:value for key,value in verify(report)['checks'].items()})
        checks['web_core_equals_offline_reference']=all(report.get(key)==reference.get(key) for key in CORE_FIELDS)
    elif name=='time-excluded':
        checks.update(no_matching_events=not report['timeline'],all_events_filtered=all(v['in_scope_events']==0 and v['filtered_events']==v['accepted_rows'] for v in report['summary']['sources'].values()),
            original_network_evidence_retained=all(report['evidence'][key]==reference['evidence'][key] for key in ('dns','proxy')))
    elif name=='query-case-change':
        target='http://portal.lab.test:8080/Login?Token=AbC'
        login=[item for item,event in proxy if event['target']==target]
        rules=[report['matches'][index]['rule'] for item in login for index in item['match_indices']]
        checks.update(original_login_observation_still_matches_host=bool(login),query_case_not_exact_match=bool(rules) and set(rules)=={'proxy_host_exact_v1'},
            event_count_preserved=report['summary']['matched_events']==reference['summary']['matched_events'])
    elif name=='malformed-row':
        checks.update(one_rejected_row=report['summary']['rejected_rows']==1,invalid_row_preserved=any(issue.get('evidence',issue).get('raw_line','').strip()=='not-json' for issue in report['evidence']['dns']['issues']),
            valid_matches_preserved=report['timeline']==reference['timeline'] and report['matches']==reference['matches'])
    elif name=='duplicate-row':
        checks.update(one_more_matching_event=report['summary']['matched_events']==reference['summary']['matched_events']+1,
            duplicate_counted_separately=len(dns)==len(matched_events(reference,'dns'))+1,
            no_rejected_rows=report['summary']['rejected_rows']==0)
    elif name=='dns-only':
        expected=sum(event.get('query_key')=='quiet.lab.test' for event in reference['evidence']['dns']['events'])
        checks.update(dns_only_destination_observed=bool(dns) and len(dns)==expected and all(event['query_key']=='quiet.lab.test' for _,event in dns),no_matching_proxy_events=not proxy,
            unmatched_proxy_evidence_retained=report['evidence']['proxy']==reference['evidence']['proxy'])
    elif name=='mime-envelope':
        obs=report['evidence']['observables']
        matched=[index for match in report['matches'] for index in match['occurrence_indices']]
        checks.update(mime_message_parsed=obs.get('input_type')=='eml',
            live_lab_expectations_preserved=verify(report)['passed'],
            headers_not_used_for_matches=all(not obs['occurrences'][index].get('context','').startswith('header:') for index in matched),
            header_claims_unverified=bool(obs.get('headers')) and all(h['trust']=='unverified_message_content' for h in obs['headers']),
            attachment_skip_disclosed=any(issue.get('reason')=='Attachment not analyzed' for issue in obs['issues']))
    if name not in ('full-evidence','time-excluded','query-case-change','malformed-row','duplicate-row','dns-only','mime-envelope'):raise ValueError('Unknown acceptance case')
    if name=='malformed-row':checks['rejection_explained']=any(g['code']=='rejected_dns' and g['count']==1 for g in interpretation.get('gaps',[]))
    if name=='mime-envelope':checks['attachment_gap_explained']=any(g['code']=='attachments_skipped' for g in interpretation.get('gaps',[]))
    if name=='query-case-change':
        portal=next((row for row in interpretation.get('indicators',[]) if row['value']=='http://portal.lab.test:8080/Login?Token=abc'),{})
        checks['changed_query_not_described_as_exact']='proxy_url_exact_v1' not in portal.get('rule_event_counts',{}) and portal.get('rule_event_counts',{}).get('proxy_host_exact_v1',0)>0
    return dict(name=name,passed=all(checks.values()),checks=checks)
