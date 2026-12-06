"""Readable PDF summary of the saved report, without fresh analysis."""
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from collections import Counter
from ioc_analyzer.interpretation import for_report,reference_label
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.graphics.shapes import Drawing, Rect, String
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether, CondPageBreak

FONT_DIR = Path(__file__).parent / 'fonts'
pdfmetrics.registerFont(TTFont('ReportSans', str(FONT_DIR / 'DejaVuSans.ttf')))
pdfmetrics.registerFont(TTFont('ReportSansBold', str(FONT_DIR / 'DejaVuSans-Bold.ttf')))

RULES={'dns_query_exact_v1':'Domain lookup match','proxy_url_exact_v1':'Full URL match','proxy_host_exact_v1':'Host match only','proxy_connect_host_v1':'Tunnel host match only'}

def render(row):
    r=row['report'];interpretation,interpretation_origin=for_report(r);out=BytesIO();navy=colors.HexColor('#14263D');teal=colors.HexColor('#087F80')
    styles={name:ParagraphStyle(name,fontName=font,fontSize=size,leading=leading,textColor=color,spaceAfter=8,splitLongWords=True,keepWithNext=name in ('heading','title')) for name,font,size,leading,color in [
        ('title','ReportSansBold',22,29,navy),('heading','ReportSansBold',12,17,navy),('body','ReportSans',10,15,navy),('small','ReportSans',8,12,colors.HexColor('#536579')),('metric','ReportSansBold',24,30,teal)]}
    def p(value,style='body'):
        safe=str(value).encode('cp1252','backslashreplace').decode('cp1252')
        return Paragraph(escape(safe),styles[style])
    def stamp(value):
        return datetime.fromisoformat(value.replace('Z','+00:00')).astimezone(timezone.utc).strftime('%d %b %Y, %H:%M:%S UTC')
    timeline=r['timeline'];dns=sum(e['source']=='dns' for e in timeline);proxy=len(timeline)-dns
    denied=sum(r['evidence'][e['source']]['events'][e['event_index']].get('observation')=='proxy_denied' for e in timeline)
    story=[p('IOC ANALYZER','small'),p('Network investigation report','title'),p('Evidence summary | '+stamp(r['generated_at']),'small'),Spacer(1,10)]
    table=Table([[p(str(len(timeline)),'metric'),p(str(dns),'metric'),p(str(proxy),'metric')],[p('Matching events','small'),p('DNS observations','small'),p('Proxy observations','small')]],colWidths=[170]*3)
    table.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,-1),colors.HexColor('#F0F4FA')),('TOPPADDING',(0,0),(-1,0),12),('BOTTOMPADDING',(0,-1),(-1,-1),9),('LEFTPADDING',(0,0),(-1,-1),12)]))
    story += [table,Spacer(1,16),p('Executive summary','heading')]
    totals=interpretation['totals']
    story.append(p(f"The supplied scope contains {totals['matched_events']} matching source events across {totals['matched_indicators']} normalized indicators. DNS matches: {totals['dns_events']}; proxy matches: {totals['proxy_events']}. Observations do not establish user intent, downloads or compromise."))
    supplied=sum(item['supplied'] for item in interpretation['coverage'])
    story.append(p(f"Coverage: {supplied}/2 log sources supplied | Rejected rows: {totals['rejected_rows']} | Message extraction notes: {totals['message_notes']} | Attachment parts skipped: {totals['attachment_parts_skipped']}. Review the interpretation section for gaps.",'small'))
    story.append(p('External context at a glance','heading'))
    rows=[[p(label,'small') for label in ('Source','Found','Not found','Unresolved','Requested')]]
    for item in interpretation['provider_summary']:
        name=('abuse.ch / ' if item['provider'] in ('URLhaus','ThreatFox') else '')+item['provider']
        rows.append([p(name,'small'),p(str(item['found']),'small'),p(str(item['not_found']),'small'),p(str(item['unresolved']),'small'),p('Yes' if item['requested'] else 'No','small')])
    context_table=Table(rows,colWidths=[180,65,85,95,85],repeatRows=1)
    context_table.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#DCE6F4')),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.HexColor('#F2F5FA'),colors.white]),('VALIGN',(0,0),(-1,-1),'TOP'),('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),3)]))
    story += [context_table,p('Found counts reports or relationships, not local incidents. Unsupported, blocked, missing-key and failed lookups are unresolved. No result does not establish safety.','small')]
    privacy=r.get('privacy')
    if privacy:
        story.append(p('Sharing: '+(', '.join(privacy.get('requested_services',[])) or 'Local analysis only')+' | Outbound attempts recorded: '+str(len(privacy.get('audit_events',[])))+'. Files processed on this deployment server.','small'))
    else:story.append(p('This saved report predates the sharing audit; historical transmission cannot be inferred.','small'))
    def bars(title, values, color):
        chart=Drawing(245,130)
        chart.add(Rect(0,0,245,130,fillColor=colors.HexColor('#F3F6FB'),strokeColor=None))
        chart.add(String(12,110,title,fontName='ReportSansBold',fontSize=9,fillColor=navy))
        maximum=max([v for _,v in values]+[1])
        for index,(label,value) in enumerate(values):
            y=86-index*24
            chart.add(String(12,y,label,fontName='ReportSans',fontSize=8,fillColor=navy))
            chart.add(String(232,y,str(value),fontName='ReportSansBold',fontSize=8,textAnchor='end',fillColor=navy))
            chart.add(Rect(12,y-11,220,5,fillColor=colors.HexColor('#DFE7F1'),strokeColor=None))
            chart.add(Rect(12,y-11,220*value/maximum,5,fillColor=color,strokeColor=None))
        return chart
    rules=Counter(m['rule'] for m in r['matches'])
    charts=Table([[bars('Matched events by source',[('DNS',dns),('Proxy',proxy)],colors.HexColor('#6488BE')),bars('Match groups by rule',[(label,rules[key]) for key,label in [('dns_query_exact_v1','Domain lookup'),('proxy_url_exact_v1','Full URL'),('proxy_host_exact_v1','Host only'),('proxy_connect_host_v1','Tunnel host')]],teal)]],colWidths=[255,255])
    charts.setStyle(TableStyle([('LEFTPADDING',(0,0),(-1,-1),0),('TOPPADDING',(0,0),(-1,-1),0)]))
    story += [Spacer(1,6),charts,Spacer(1,13),p('Destinations to review','heading')]
    destinations=Counter()
    for item in timeline:
        event=r['evidence'][item['source']]['events'][item['event_index']]
        destinations[event.get('query_key') or event.get('host_key') or 'Unknown']+=1
    rows=[[p('Destination','small'),p('Matched events','small')]]
    rows += [[p(host,'small'),p(str(count),'small')] for host,count in destinations.most_common(5)]
    if not destinations: rows.append([p('No matching destinations','small'),p('0','small')])
    t=Table(rows,colWidths=[390,120],repeatRows=1,hAlign='LEFT')
    t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#DCE6F4')),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.HexColor('#F2F5FA'),colors.white]),('VALIGN',(0,0),(-1,-1),'TOP'),('TOPPADDING',(0,0),(-1,-1),7),('BOTTOMPADDING',(0,0),(-1,-1),5)]))
    story.append(t)
    story += [PageBreak(),p('Evidence-linked interpretation','title'),p('Policy: '+interpretation['policy']+' | Basis report: '+str(interpretation['basis_report_id']),'small'),
        p('Derived from saved evidence for this export. Original saved JSON is unchanged; no provider requests were made.' if interpretation_origin=='derived_from_saved_report' else 'This interpretation is included in the saved JSON report.','small')]
    for item in interpretation['findings']:
        story += [p(item['title']+' / '+str(item['event_count']),'heading'),p(item['statement'],'small')]
        if item['event_refs']:story.append(p('Evidence: '+'; '.join(reference_label(ref) for ref in item['event_refs'][:3]),'small'))
        if item['event_count']>3:story.append(p('Reference sample shown; complete source events remain in the saved JSON.','small'))
    story += [PageBreak(),p('Coverage and evidence gaps','title'),p('Source coverage','heading')]
    for item in interpretation['coverage']:
        story.append(p(item['source'].upper()+': '+('Supplied' if item['supplied'] else 'Not supplied')+' | Accepted: '+str(item['accepted_rows'] if item['accepted_rows'] is not None else 'Unknown')+' | In scope: '+str(item['in_scope_events'] if item['in_scope_events'] is not None else 'Unknown')+' | Filtered: '+str(item['filtered_events'] if item['filtered_events'] is not None else 'Unknown'),'small'))
    story += [p('Coverage gaps and review notes','heading')]
    if not interpretation['gaps']:story.append(p('No additional input diagnostics recorded. Telemetry completeness is not established.','small'))
    for item in interpretation['gaps']:
        story += [p(item['title']+' / '+str(item['count']),'heading'),p(item['statement']),p('Evidence: '+'; '.join(reference_label(ref) for ref in item['refs'][:3]),'small')]
    for note in interpretation['notes']:story.append(p(note,'small'))
    story += [CondPageBreak(420),Spacer(1,14),p('Indicator overview','title'),p('Normalized message values. Local observation counts and provider context remain separate. An event can support more than one indicator.','small')]
    story.append(p('Showing '+str(min(50,len(interpretation['indicators'])))+' of '+str(interpretation['totals']['distinct_indicators'])+' distinct values. PDF shows at most 50 rows; the web/interpretation JSON summarizes at most 200. Complete original occurrences and events remain in saved JSON. Long values and references are shortened for display only.','small'))
    story.append(p('DNS-only means no matching proxy events in the supplied scope. Unsupported indicator types, excluded headers and absent matches do not establish safety.','small'))
    state_labels={'matched':'Local match','no_match_in_scope':'No match in scope','excluded_header':'Header excluded','not_observable_in_logs':'Not observable in log fields'}
    indicator_rows=[[p(label,'small') for label in ('Indicator / evidence sample','Local finding','DNS / Proxy','External context')]]
    for item in interpretation['indicators'][:50]:
        value=item['value'] if len(item['value'])<=140 else item['value'][:140]+' [display shortened; see JSON]'
        references=item['event_refs'][:2] or item['occurrence_refs'][:2]
        linked='; '.join(ref['provider']+': '+ref['status'].replace('_',' ') for ref in item['provider_refs'])
        if not linked:linked='No linked result' if any(provider['requested'] for provider in interpretation['provider_summary']) else 'Not requested'
        indicator_rows.append([p(item['kind'].upper()+' / '+value+' | '+ '; '.join(reference_label(ref) for ref in references),'small'),
            p(state_labels[item['local_state']],'small'),p(str(item['dns_events'])+' / '+str(item['proxy_events']),'small'),p(linked,'small')])
    if len(indicator_rows)>1:
        indicator_table=Table(indicator_rows,colWidths=[220,105,50,135],repeatRows=1,hAlign='LEFT')
        indicator_table.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#DCE6F4')),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.HexColor('#F2F5FA'),colors.white]),('VALIGN',(0,0),(-1,-1),'TOP'),('TOPPADDING',(0,0),(-1,-1),8),('BOTTOMPADDING',(0,0),(-1,-1),6)]))
        story.append(indicator_table)
    else:story.append(p('No supported message indicators were extracted.'))
    story += [PageBreak(),p('Review guidance and scope','title')]
    for heading,body in [
        ('1. Validate the observation window','Confirm the selected time range and client address are appropriate. Check log coverage and source clock differences before interpreting the order of events.'),
        ('2. Review the matching evidence','Distinguish full URL matches from host-only and tunnel-host matches. Expand the saved report evidence to review the original source line.'),
        ('3. Corroborate before responding','Use endpoint telemetry or other evidence before concluding that a download, user action or compromise occurred. A proxy-denied request and a 403 status without that classification are different observations.')]:
        card=Table([[p(heading,'heading')],[p(body)]],colWidths=[510])
        card.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,-1),colors.HexColor('#F3F6FB')),('LEFTPADDING',(0,0),(-1,-1),13),('RIGHTPADDING',(0,0),(-1,-1),13),('TOPPADDING',(0,0),(-1,0),12),('BOTTOMPADDING',(0,-1),(-1,-1),12)]))
        story += [KeepTogether([card]),Spacer(1,12)]
    story += [p('Applied scope','heading'),p('Message file: '+row['message_name'])]
    for label,key in [('Start','start'),('End','end'),('Client IP','client_ip')]:
        value=r['scope'].get(key)
        story.append(p(label+': '+(stamp(value) if value and key!='client_ip' else str(value or 'No filter applied'))))
    story.append(p('Time boundaries are inclusive. These are review suggestions, not an automated incident response plan.','small'))
    reputation=r.get('reputation',{})
    if reputation.get('requested'):
        story += [PageBreak(),p('External reputation context','title'),p('Source: VirusTotal. These results are separate from locally observed network activity. Provider engine detections are context, not a final safety verdict.')]
        if not reputation.get('results'):story.append(p('No eligible message SHA-256 indicators were found.'))
        for item in reputation.get('results',[]):
            story += [p(item.get('indicator_type','sha256').upper()+' / '+item['indicator'],'small'),p('Lookup status: '+item['status'].replace('_',' '),'heading'),p('Retrieved: '+str(item.get('lookup_time_utc') or 'No request sent')+' | Cached: '+str(item.get('cached',False)),'small')]
            if item.get('last_analysis_time_utc'):story.append(p('Provider analysis date: '+item['last_analysis_time_utc'],'small'))
            if item.get('analysis_stats') is not None:story.append(p('Provider engine counts: '+str(item['analysis_stats']),'small'))
            story.append(p('Message occurrence references: '+', '.join(map(str,item['occurrence_indices'])),'small'))
        story.append(p('No report found does not establish safety. Errors, quota deferrals and skipped indicators are unresolved lookups, not negative findings.','small'))
    abuse=r.get('abuseipdb',{})
    if abuse.get('requested'):
        story += [PageBreak(),p('AbuseIPDB IP context','title'),p('Community report evidence is separate from VirusTotal engine detections. The provider score is not an IOC Analyzer risk score.')]
        for item in abuse.get('results',[]):
            story += [p(item['indicator']+' / '+item['status'].replace('_',' '),'heading'),p('Source: AbuseIPDB | Requested: '+str(item.get('lookup_time_utc') or 'No request sent')+' | Cached: '+str(item.get('cached',False)),'small')]
            if item['status']=='found':
                story += [p('Provider abuse confidence: '+str(item['abuse_confidence_score'])+'/100'),p('Reports in 30 days: '+str(item.get('total_reports') if item.get('total_reports') is not None else 'Unknown')+' | Distinct reporters: '+str(item.get('distinct_reporters') if item.get('distinct_reporters') is not None else 'Unknown')),p('Last reported: '+str(item.get('last_reported_at_utc') or 'Not supplied'),'small')]
            story.append(p('Message occurrence references: '+', '.join(map(str,item['occurrence_indices'])),'small'))
        story.append(p('A zero score or zero reports does not establish safety. Shared infrastructure and changing address ownership require context.','small'))
    relation_labels={
        'direct_url_match':'Direct URL match',
        'direct_payload_hash_match':'Direct payload hash match',
        'direct_indicator_match':'Direct indicator match',
        'url_on_selected_host':'URL on selected host (host relationship)',
        'payload_download_location':'Provider-reported payload download location',
        'payload_observed_at_selected_url':'Provider-reported payload at selected URL',
        'selected_ip_with_observed_port':'Selected IP with provider-observed port',
        'provider_hash_search_relation':'Provider-reported IOC associated with selected hash'}
    for service,data in r.get('abusech',{}).items():
        if not data.get('requested'):continue
        story += [PageBreak(),p('abuse.ch / '+service,'title'),p(data.get('note',''),'small')]
        for item in data.get('results',[]):
            story += [p(item['indicator_type'].upper()+' / '+item['indicator'],'heading'),
                p('Lookup: '+item['status'].replace('_',' ')+' | Source: '+service),
                p('Retrieved: '+str(item.get('lookup_time_utc') or 'No request sent')+' | Cached: '+str(item.get('cached',False)),'small'),
                p('Message occurrence references: '+', '.join(map(str,item['occurrence_indices'])),'small')]
            if item.get('cache_used_at_utc'):story.append(p('Snapshot reused: '+item['cache_used_at_utc'],'small'))
            if item.get('reason'):story.append(p(item['reason'],'small'))
            if item.get('truncated'):story.append(p(f"Showing {len(item['records'])} of {item['returned_relationships']} returned relationships. The provider may also limit results.",'small'))
            for record in item.get('records',[]):
                story += [Spacer(1,6),p(relation_labels.get(record['relation'],record['relation']),'heading'),p(record['observed_indicator']),
                    p('Selected identity or relationship checked against returned fields.' if record['identity_verified'] else 'Provider-reported association; selected identity is not independently echoed in this record.','small')]
                for key,label in [('matched_sample_hash','Matched sample hash'),('malware_printable','Provider malware label'),('malware','Provider malware identifier'),('signature','Provider payload signature'),('threat_type','Provider threat type'),('threat','Provider threat'),('url_status','URL status'),('provider_confidence','Provider confidence (not an application risk score)'),('id','Provider record ID'),('url_id','URL record ID'),('urlhaus_reference','Provider reference'),('reference','External reference'),('tags','Provider tags')]:
                    if key in record:story.append(p(label+': '+str(record[key]),'small'))
                for key in ('first_seen','last_seen','firstseen','lastseen','date_added','last_online'):
                    if key in record:story.append(p('Provider '+key.replace('_',' ')+' (UTC): '+record[key],'small'))
        story.append(p('These relationships do not establish local execution, campaign attribution or device compromise. IP selection does not confirm the returned port was observed locally. URLs are evidence text, not download instructions.','small'))
    if r.get('privacy'):
        privacy=r['privacy']
        story += [PageBreak(),p('Privacy and sharing record','title'),p(privacy['processing_location']),p('Requested services: '+(', '.join(privacy.get('requested_services',[])) or 'None (local analysis only)'))]
        consent=privacy.get('consent')
        if consent:
            story += [p('Acknowledged: '+str(consent.get('acknowledged_at_utc')),'small'),p('Review ID: '+str(consent.get('review_id')),'small')]
        else:story.append(p('No valid reviewed disclosure was recorded for this processing attempt. External requests require deployment permission and valid review.','small'))
        story.append(p('Outbound attempts','heading'))
        if not privacy.get('audit_events'):story.append(p('No outbound attempts recorded for this investigation.','small'))
        for event in privacy.get('audit_events',[]):
            story += [p(event['provider']+' / '+event['outcome'].replace('_',' '),'heading'),p(event['indicator_type'].upper()+' / '+event['indicator']),p('Recipient: '+event['destination'],'small'),p('Attempt started: '+event['started_at']+' | Finished: '+str(event.get('finished_at') or 'Unknown / interrupted'),'small')]
        story.append(p('An attempt does not prove provider receipt. Unfinished attempts have unknown outcomes. Cache reuse and blocked requests do not create outbound attempts. The audit contains sensitive indicator values and is not a tamper-proof compliance log.','small'))
    story += [PageBreak(),p('Matching event timeline','title'),p('Ordered by source timestamps. Clock differences and different timestamp meanings limit conclusions about event order.','small')]
    if not timeline:story.append(p('No matching events to display.'))
    for number,item in enumerate(timeline,1):
        source=item['source'];event=r['evidence'][source]['events'][item['event_index']];ev=event['evidence']
        block=[p(f"{number:02d} / {source.upper()} / {stamp(item['timestamp_utc'])}",'heading'),p(event.get('query') or event.get('target') or 'No destination'),p('Match: '+', '.join(RULES.get(r['matches'][i]['rule'],r['matches'][i]['rule']) for i in item['match_indices'])),p('Observed client IP: '+item['client_ip'],'small')]
        if source=='proxy':
            block.append(p(f"HTTP {event['http_status']}"+(f" | Squid: {event['squid_result']}" if event.get('squid_result') else ''),'small'))
            block.append(p('Explicit proxy denial recorded.' if event['observation']=='proxy_denied' else 'Tunnel destination observed; encrypted URL is not visible.' if event['method']=='CONNECT' else 'HTTP transaction recorded. The status alone does not establish proxy blocking.','small'))
        else:block.append(p('DNS response: '+str(event.get('rcode_name') if event.get('rcode_name') is not None else event.get('rcode','Not supplied'))+'. A query match does not establish a later connection.','small'))
        block += [p(f"Evidence: {source} event {item['event_index']}; line {ev['line']}; byte range [{ev['byte_start']}, {ev['byte_end']}).",'small'),Spacer(1,12)]
        story.append(KeepTogether(block))
    story += [PageBreak(),p('Evidence and traceability','title'),p('Reference details','heading'),p('Investigation ID: '+str(row['id']),'small'),p('Saved report ID: '+r['report_id'],'small')]
    if row.get('parent_id'):story.append(p('Previous investigation: '+str(row['parent_id']),'small'))
    story.append(p('Source file fingerprints','heading'))
    for name,source in r['evidence'].items():
        info=source.get('source_file',{})
        story += [p(name.upper()+' / '+str(info.get('name','Not supplied'))),p('SHA-256: '+str(info.get('sha256','Not supplied')),'small')]
    story.append(p('Interpretation limits','heading'))
    for limit in r['limitations']:story.append(p(limit,'small'))
    story.append(p('This PDF summarizes the saved report. Keep the JSON and original files for complete message occurrences, raw source lines, exact timestamps and rejected-row diagnostics. Unsupported characters appear as escape sequences.','small'))
    def footer(canvas,doc):
        width,height=doc.pagesize;canvas.setFillColor(colors.HexColor('#355F9F'));canvas.rect(0,height-5,width,5,fill=1,stroke=0);canvas.setStrokeColor(colors.HexColor('#D9E3EB'));canvas.line(42,40,width-42,40);canvas.setFont('ReportSans',8);canvas.setFillColor(colors.HexColor('#536579'));canvas.drawString(42,26,'IOC Analyzer | Evidence review');canvas.drawRightString(width-42,26,f'Page {doc.page}')
    SimpleDocTemplate(out,leftMargin=42,rightMargin=42,topMargin=40,bottomMargin=56).build(story,onFirstPage=footer,onLaterPages=footer)
    return out.getvalue()
