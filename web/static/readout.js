/* Deterministic readout of saved observations. No network access or generated verdict. */
function explainReport(r){
 const m=r.interpretation,t=m.totals,observations=[];
 const lookup=(source,index)=>r.evidence?.[source]?.events?.[index];
 for(const match of r.matches||[]){const event=lookup(match.source,match.event_index);if(event)observations.push({match,event,source:match.source,index:match.event_index,path:'/evidence/'+match.source+'/events/'+match.event_index});}
 const proxy=observations.filter(o=>o.source==='proxy');
 const exact=proxy.filter(o=>o.match.rule==='proxy_url_exact_v1'&&o.event.method&&o.event.method!=='-'&&o.event.method!=='CONNECT');
 const recordedExact=exact.find(o=>o.event.observation!=='proxy_denied');
 const deniedExact=exact.find(o=>o.event.observation==='proxy_denied');
 const denied=proxy.find(o=>o.event.observation==='proxy_denied');
 const tunnel=proxy.find(o=>o.event.method==='CONNECT');
 const hostOnly=proxy.find(o=>o.match.rule==='proxy_host_exact_v1');
 const dns=observations.find(o=>o.source==='dns');
 const chosen=recordedExact||deniedExact||denied||tunnel||hostOnly||dns;
 const ids=new Set(chosen?.match.occurrence_indices||[]);
 const indicator=chosen?m.indicators.find(i=>i.occurrence_refs.some(ref=>ids.has(ref.occurrence_index))):null;
 let host=chosen?.event.host_key||chosen?.event.query_key||chosen?.event.query||'';
 if(!host&&indicator?.kind==='domain')host=indicator.value;
 if(!host&&indicator?.kind==='url'){try{host=new URL(indicator.value).hostname;}catch{}}
 const sameHost=host?m.indicators.filter(i=>{if(!i.event_count)return false;if(i.kind==='domain')return i.value===host;if(i.kind==='url'){try{return new URL(i.value).hostname===host;}catch{}}return false;}):[];
 const dnsForHost=host?(r.timeline||[]).filter(e=>e.source==='dns'&&lookup('dns',e.event_index)?.query_key===host):[];
 const proof=[];
 if(chosen)proof.push({label:(chosen.source==='proxy'?'Proxy':'DNS')+' · source line '+(chosen.event.evidence?.line??'not recorded')+' · '+(chosen.match.rule==='proxy_url_exact_v1'?'complete URL match':chosen.match.rule==='proxy_connect_host_v1'?'CONNECT destination':chosen.source==='dns'?'query match':'host match'),path:chosen.path});
 if(chosen?.source==='proxy'&&dnsForHost.length){const item=dnsForHost[0],event=lookup('dns',item.event_index);proof.push({label:dnsForHost.length+' matching DNS '+(dnsForHost.length===1?'query':'queries')+' for '+host+' · first at source line '+(event.evidence?.line??'not recorded'),path:'/evidence/dns/events/'+item.event_index});}
 let headline,observation,meaning,unknown,next;
 const responseNote=chosen?.source==='proxy'&&chosen.event.http_status===403&&chosen.event.observation!=='proxy_denied'?' An HTTP 403 was logged without a proxy-denial classification; attributing the refusal needs more context.':'';
 if(recordedExact){
  headline='A URL from the message appears in a recorded proxy request.';
  observation='The proxy log recorded a request matching the complete message URL'+(host?' for '+host:'')+'.'+(dnsForHost.length?' DNS records also show queries for that host.':'');
  meaning='The supplied logs support a recorded request to that URL. The full-URL rule preserves the path and query values.';
  unknown='The record does not establish a human click, a file download or execution.'+responseNote;
 }else if(deniedExact||denied){
  headline=deniedExact?'The proxy denied a recorded request matching a message URL.':'The proxy log recorded a denial for a matching host.';
  observation='The matching source record carries an explicit proxy-denial classification'+(host?' for '+host:'')+'.';
  meaning='This supports proxy enforcement for this recorded request.'+(deniedExact?' The complete message URL matched.':' A host match does not establish the full URL path or query.');
  unknown='This record does not establish that all other attempts or access routes were blocked. It does not prove compromise.';
 }else if(tunnel){
  headline='A matching host appears in a proxy tunnel request.';
  observation='The proxy recorded CONNECT'+(host?' for '+host:'')+'.';
  meaning='This supports a recorded tunnel-destination request. The encrypted request URL and content are not visible in this field.';
  unknown='The complete message URL, user intent, downloads and execution are not established by a tunnel destination.';
 }else if(hostOnly){
  headline='The proxy recorded activity to a matching message host.';
  observation='A proxy destination host matched'+(host?' '+host:'')+'. No complete-URL match supports this readout.';
  meaning='The host is linked to a recorded proxy event. This does not establish a request to the message URL\'s exact path and query.';
  unknown='A human click, file download and execution remain unestablished.'+responseNote;
 }else if(dns){
  headline='A message host was queried in DNS.';
  observation='The supplied DNS records contain a matching query'+(host?' for '+host:'')+'.';
  meaning='This supports a recorded name lookup. A DNS lookup does not establish a later web request or connection.';
  unknown=r.evidence?.proxy?'No matching proxy event is supplied for this readout; subsequent access is not established.':'No proxy log was supplied, so this upload cannot assess proxy requests.';
 }else if(!t.distinct_indicators){
  headline='No supported message indicators were available for correlation.';
  observation='The saved extraction contains no supported indicator values.';
  meaning='These results cannot link message indicators to local events until supported values are available.';
  unknown='This does not establish that the message had no relevant content. Supported formats, decoding and skipped content need review.';
 }else{
  headline='These uploads do not establish matching local activity.';
  observation='No source event matched the extracted indicators under the supplied scope.';
  meaning='The current evidence provides no local match to interpret. Missing matches are not a safety verdict.';
  unknown='Activity outside the supplied sources, timestamps or client scope remains unknown.';
 }
 const unmatched=m.indicators.filter(i=>i.local_state==='no_match_in_scope').length;
 const unobservable=m.indicators.filter(i=>i.local_state==='not_observable_in_logs').length;
 if(unmatched)unknown+=' '+unmatched+' '+(chosen?'other ':'')+'extracted '+(unmatched===1?'indicator has':'indicators have')+' no match in the supplied scope.';
 if(unobservable)unknown+=' File-hash activity cannot be assessed with these DNS/proxy destination fields.';
 if(t.rejected_rows)unknown+=' '+t.rejected_rows+' source '+(t.rejected_rows===1?'row was':'rows were')+' rejected.';
 let relationship='';
 if(sameHost.length===2&&sameHost.some(i=>i.kind==='domain')&&sameHost.some(i=>i.kind==='url'))relationship='The matched domain and URL refer to the same host. Shared source events are counted once.';
 else if(sameHost.length>1)relationship=sameHost.length+' matched message values refer to this same host. Shared events are counted once; this is not a count of separate destinations.';
 const selectedPaths=new Set((indicator?.event_refs||[]).map(ref=>ref.source+'/'+ref.event_index));
 const clients=[...new Set((r.timeline||[]).filter(e=>selectedPaths.has(e.source+'/'+e.event_index)).map(e=>e.client_ip).filter(Boolean))];
 if(!t.distinct_indicators)next='Review message format and extraction diagnostics, including skipped parts, before repeating correlation.';
 else if(!chosen)next='Review the saved scope and log collection coverage. Confirm that the relevant time window and client records were supplied.';
 else if(chosen.source==='dns'&&!r.evidence?.proxy)next='Add relevant proxy records to investigate web requests. Use endpoint telemetry if you need to establish downloads or execution.';
 else if(!recordedExact&&(deniedExact||denied))next='Review the denial record and surrounding proxy events. Check other relevant sources before concluding whether access occurred by another route.';
 else next='Correlate '+(clients.length===1?'the recorded client address '+clients[0]:'the matching client records')+' and source timestamps with endpoint or user-action telemetry to investigate clicks, downloads or execution.';
 return {headline,observation,meaning,unknown,next,relationship,proof,primaryIndicatorId:indicator?.id||null,preferredPath:chosen?.path||null,counts:{matched:t.matched_indicators,extracted:t.distinct_indicators,events:t.matched_events},host};
}
function explainIndicator(r,item){
 const proxyEvents=item.event_refs.filter(ref=>ref.source==='proxy').map(ref=>r.evidence.proxy.events[ref.event_index]);
 const denied=proxyEvents.length>0&&proxyEvents.every(event=>event.observation==='proxy_denied');
 if(item.local_state==='excluded_header')return {label:'– Header excluded',meaning:'This message-header value was excluded from matching by the saved scope. The header claim remains unverified.',limit:'Review the message context and saved header policy before drawing a local-activity conclusion.'};
 if(item.local_state==='not_observable_in_logs')return {label:'– Needs file telemetry',meaning:'This value is a file hash. DNS/proxy destination fields do not show whether that file existed or ran locally.',limit:'Use endpoint file/process records to investigate local file activity. An external hash report cannot establish local execution.'};
 if(!item.event_count)return {label:'○ No match in scope',meaning:'No saved in-scope event is linked to this value. This is an absence of matching evidence, not an absence-of-activity finding.',limit:'Confirm log coverage, client/time filters and extraction context before treating a missing match as meaningful.'};
 if(denied)return {label:'◐ Proxy denial recorded',meaning:'The linked proxy records classify these matching requests as denied.'+(item.rule_event_counts.proxy_url_exact_v1?' A complete message URL also matched.':''),limit:'This does not establish that all attempts or other routes were blocked. Review the original records and other relevant sources.'};
 if(item.rule_event_counts.proxy_url_exact_v1)return {label:'✓ Full URL recorded',meaning:'A proxy record matched the complete extracted URL, preserving path and query values.'+(item.dns_events?' DNS records also show queries for its host.':''),limit:'A recorded request does not establish a human click, a file download or execution.'};
 if(proxyEvents.length&&proxyEvents.every(event=>event.method==='CONNECT'))return {label:'◐ Tunnel host recorded',meaning:'The proxy recorded a CONNECT destination for this host. The encrypted URL path and content are not visible.',limit:'This does not establish the complete message URL or local file activity.'};
 if(item.proxy_events)return {label:'✓ Host activity recorded',meaning:'The destination host is linked to a proxy record'+(item.dns_events?' and DNS query records':'')+'. A host match does not establish the complete message URL.',limit:'Review URL-level and endpoint evidence to investigate a particular path, user action, download or execution.'};
 return {label:'◐ DNS queries only',meaning:'The saved matches show a DNS lookup for this value or its host. A subsequent proxy request is not established.',limit:'Check relevant proxy or endpoint records before inferring a connection or user action.'};
}
if(typeof module!=='undefined'&&module.exports)module.exports={explainReport,explainIndicator};
