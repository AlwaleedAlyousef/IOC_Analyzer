'use strict';
const $=id=>document.getElementById(id);
const state={user:null,jobs:[],selected:null,row:null,mode:'login',view:'history',loading:false,reportSignature:null,privacyPolicy:null};
const labels={completed:'Completed',completed_with_issues:'Completed with issues',queued:'Queued',processing:'Processing',failed:'Failed'};
const rules={dns_query_exact_v1:'Domain lookup match',proxy_url_exact_v1:'Full URL match',proxy_host_exact_v1:'Host match only',proxy_connect_host_v1:'Tunnel host match only'};
function node(tag,className,text){const el=document.createElement(tag);if(className)el.className=className;if(text!==undefined)el.textContent=text;return el;}
function date(value){return new Date(value).toLocaleString('en-GB',{timeZone:'UTC',day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false})+' UTC';}
function toast(message){$('notification').textContent=message;$('notification').hidden=false;clearTimeout(toast.timer);toast.timer=setTimeout(()=>$('notification').hidden=true,6500);}
function clearSession(){if($('sharing-dialog').open)$('sharing-dialog').close('cancel');$('sharing-manifest').replaceChildren();$('privacy-tab').replaceChildren();state.privacyPolicy=null;setLocalMode();state.user=null;state.jobs=[];state.selected=null;state.row=null;state.reportSignature=null;$('workspace').hidden=true;$('auth-view').hidden=false;$('history-body').replaceChildren();$('timeline').replaceChildren();$('raw-json').textContent='';$('sources-tab').replaceChildren();$('reputation-tab').replaceChildren();$('report-actions').replaceChildren();$('report-content').hidden=true;}
async function api(path,options={}){const response=await fetch(path,{...options,headers:{'X-IOC-Client':'web',...options.headers}});let data;try{data=await response.json();}catch{throw Error('The server returned an unexpected response. Please try again.');}if(!response.ok){if(response.status===401&&state.user)clearSession();throw Error(typeof data.detail==='string'?data.detail:JSON.stringify(data.detail||'Request failed'));}return data;}
async function setUser(user){state.user=user;$('loading').hidden=true;$('auth-view').hidden=true;$('workspace').hidden=false;$('account-name').textContent=user.username;$('avatar').textContent=user.username.slice(0,1).toUpperCase();await loadPrivacy();}
function view(name){state.view=name;for(const item of ['history','new','report'])$(item+'-view').hidden=item!==name;$('breadcrumb').textContent=name==='new'?'New investigation':name==='report'?'Investigation report':'Investigations';document.querySelectorAll('.nav-item').forEach(b=>b.classList.toggle('active',b.dataset.view===name||(name==='report'&&b.dataset.view==='history')));}
function stats(target,values){target.replaceChildren();for(const [label,value,note,icon]of values){const card=node('div','stat');card.append(node('span','stat-label',label),node('span','stat-icon',icon),node('strong','',value),node('small','',note));target.append(card);}}
function renderHistory(){const jobs=state.jobs;stats($('history-stats'),[['Investigations',jobs.length,'Latest 100 in your workspace','▦'],['Completed',jobs.filter(j=>j.status.startsWith('completed')).length,'Saved reports ready to review','✓'],['In progress',jobs.filter(j=>['queued','processing'].includes(j.status)).length,'Queued or currently processing','◷']]);$('nav-count').textContent=jobs.length;const query=$('search').value.toLowerCase(),filter=$('status-filter').value;const rows=jobs.filter(j=>j.message_name.toLowerCase().includes(query)&&(filter==='all'||filter===j.status));const body=$('history-body');body.replaceChildren();$('history-empty').hidden=rows.length>0;$('history-empty').querySelector('h3').textContent=jobs.length?'No matching investigations':'No investigations yet';$('history-empty').querySelector('p').textContent=jobs.length?'Try a different filename or status filter.':'Start with a message and at least one network log.';for(const j of rows){const tr=node('tr'),cell=node('td'),wrap=node('div','message-cell'),name=node('div');name.append(node('strong','',j.message_name),node('small','',j.id.slice(0,8)));wrap.append(node('span','file-tile',j.message_name.toLowerCase().endsWith('.eml')?'EML':'TXT'),name);cell.append(wrap);const status=node('td');status.append(node('span','badge '+j.status,labels[j.status]||j.status));const action=node('td'),button=node('button','open-button','Review →');button.onclick=()=>openReport(j.id);action.append(button);tr.append(cell,status,node('td','muted',date(j.created)),node('td','muted',j.parent_id?'Reanalysis':'Original'),action);body.append(tr);}}
async function refresh(){const rows=await api('/api/jobs');if(!state.user)return;state.jobs=rows;renderHistory();}
async function openReport(id){state.selected=id;state.reportSignature=null;view('report');$('report-title').textContent='Loading investigation…';$('report-content').hidden=true;$('report-actions').replaceChildren();$('job-state').replaceChildren();try{await updateReport(id);}catch(e){toast(e.message);}}
async function updateReport(id){const row=await api('/api/jobs/'+id);if(!state.user||state.selected!==id)return;state.row=row;const signature=id+'|'+row.status+'|'+row.attempts+'|'+(row.error||'')+'|'+(row.report?.report_id||'');if(signature===state.reportSignature)return;state.reportSignature=signature;renderReport(row);}
function downloadJSON(){if(!state.row?.report)return;const url=URL.createObjectURL(new Blob([JSON.stringify(state.row.report,null,2)],{type:'application/json'}));const a=node('a');a.href=url;a.download=state.row.id+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function renderReport(row){$('report-title').textContent=row.message_name;$('report-meta').textContent=date(row.created)+' · Attempt '+(row.attempts||0)+' · '+(row.parent_id?'Reanalysis':'Original investigation')+' · '+row.id.slice(0,8);const actions=$('report-actions');actions.replaceChildren();if(row.parent_id){const previous=node('button','secondary','Previous version');previous.onclick=()=>openReport(row.parent_id);actions.append(previous);}if(row.report){const rerun=node('button','secondary','↻ Reanalyze');rerun.textContent=hasExternal(row.report)&&!state.privacyPolicy?.external_enrichment_enabled?'Reanalyze locally':'↻ Reanalyze';rerun.onclick=()=>rerunInvestigation(row,rerun,false);if(hasExternal(row.report)&&state.privacyPolicy?.external_enrichment_enabled){const local=node('button','secondary','Reanalyze locally');local.onclick=()=>rerunInvestigation(row,local,true);actions.append(local);};const json=node('button','secondary','JSON');json.onclick=downloadJSON;const pdf=node('a','primary','↓ Export PDF');pdf.href='/api/jobs/'+row.id+'/pdf';actions.append(rerun,json,pdf);}$('job-state').replaceChildren();$('report-content').hidden=!row.report;if(!row.report){const box=node('div','panel empty');box.append(node('span','badge '+row.status,labels[row.status]||row.status),node('h3','',row.status==='failed'?'Investigation could not be completed':'Your investigation is in progress'),node('p','',row.error||(row.status==='processing'?'Analysis is running.':'Waiting for a worker or a scheduled retry.')+' This page updates automatically.'));$('job-state').append(box);return;}stats($('report-stats'),[['Matching events',row.report.summary.matched_events,'Observed source events','⌁'],['Match groups',row.report.summary.match_groups,'Rules linking message and log evidence','⇄'],['Rejected rows',row.report.summary.rejected_rows,'Review diagnostics for input issues','!']]);$('raw-json').textContent=JSON.stringify(row.report,null,2);renderTimeline();renderSources(row.report);renderReputation(row.report);renderAbuse(row.report);renderAbuseCH(row.report);renderPrivacy(row.report);}
function renderTimeline(){const r=state.row?.report;if(!r)return;const target=$('timeline');target.replaceChildren();const filter=$('source-filter').value;const events=r.timeline.filter(e=>filter==='all'||e.source===filter);if(!events.length){target.append(node('div','empty','No matching events in this view. This does not establish safety.'));return;}for(const item of events){const event=r.evidence[item.source].events[item.event_index];const detail=node('details','event '+item.source),summary=node('summary'),heading=node('div','event-heading');heading.append(node('strong','',event.query||event.target||'No destination'),node('small','',item.match_indices.map(i=>rules[r.matches[i].rule]||r.matches[i].rule).join(' · ')));summary.append(node('span','event-dot',item.source==='dns'?'D':'P'),heading,node('span','event-time',date(item.timestamp_utc)));const body=node('div','event-body');body.append(node('p','','Observed client: '+item.client_ip));if(item.source==='proxy')body.append(node('p','','HTTP '+event.http_status+' · '+event.squid_result+' · '+(event.observation==='proxy_denied'?'Explicit proxy denial':event.method==='CONNECT'?'Tunnel destination observed; encrypted URL not visible':'HTTP transaction recorded')));else body.append(node('p','','DNS response: '+(event.rcode_name??event.rcode??'Not supplied')));body.append(node('p','','Evidence: '+item.source+' event '+item.event_index+' · Source line '+event.evidence.line+' · Bytes ['+event.evidence.byte_start+', '+event.evidence.byte_end+')'),node('pre','',JSON.stringify(event,null,2)));detail.append(summary,body);target.append(detail);}}
function renderSources(r){const target=$('sources-tab');target.replaceChildren(node('h2','','Sources & scope'));for(const [name,source]of Object.entries(r.evidence)){const info=source.source_file||{},card=node('div','source-card');card.append(node('h3','',name.toUpperCase()+' · '+(info.name||'Not supplied')),node('p','','SHA-256: '+(info.sha256||'Not supplied')));if(source.counts)card.append(node('p','','Accepted: '+source.counts.accepted_rows+' · Rejected: '+source.counts.rejected_rows));if(source.issues?.length){const diagnostics=node('details');diagnostics.append(node('summary','','Parsing / extraction issues ('+source.issues.length+')'),node('pre','',JSON.stringify(source.issues,null,2)));card.append(diagnostics);}target.append(card);}const scope=node('div','source-card');scope.append(node('h3','','Applied scope'),node('pre','',JSON.stringify(r.scope,null,2)));target.append(scope);for(const value of r.limitations)target.append(node('p','muted',value));}
$('auth-toggle').onclick=()=>{state.mode=state.mode==='login'?'register':'login';const login=state.mode==='login';$('auth-title').textContent=login?'Welcome back.':'Create your workspace.';$('auth-subtitle').textContent=login?'Sign in to access your investigations and reports.':'Create an account to start reviewing evidence.';$('auth-submit').textContent=login?'Sign in →':'Create account →';$('auth-toggle').textContent=login?'Create an account':'Sign in';$('switch-label').textContent=login?'New to IOC Analyzer?':'Already have an account?';$('password').autocomplete=login?'current-password':'new-password';$('auth-error').textContent='';};
$('auth-form').onsubmit=async e=>{e.preventDefault();$('auth-submit').disabled=true;$('auth-error').textContent='';try{const user=await api('/api/auth/'+state.mode,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:$('username').value,password:$('password').value})});$('password').value='';await setUser(user);view('history');await refresh();}catch(error){$('auth-error').textContent=error.message;}finally{$('auth-submit').disabled=false;}};
$('logout').onclick=async()=>{try{await api('/api/logout',{method:'POST'});clearSession();}catch(e){toast(e.message);}};
for(const button of document.querySelectorAll('[data-view]'))button.onclick=()=>view(button.dataset.view);
$('new-button').onclick=$('empty-new').onclick=()=>view('new');$('search').oninput=$('status-filter').onchange=renderHistory;$('source-filter').onchange=renderTimeline;
$('refresh').onclick=async()=>{try{await refresh();toast('Investigation history updated.');}catch(e){toast(e.message);}};
for(const input of document.querySelectorAll('.upload-card input'))input.onchange=()=>{const file=input.files[0];input.closest('label').querySelector('.file-name').textContent=file?file.name+' · '+(file.size/1024).toFixed(1)+' KiB':'Choose a file';};
$('investigation-form').onsubmit=async e=>{e.preventDefault();$('upload-error').textContent='';const form=e.target;const files=['message','dns','proxy'].map(name=>form.elements[name].files[0]);if(!files[1]&&!files[2]){$('upload-error').textContent='Add at least one DNS or proxy log.';return;}if(files.some(file=>file&&file.size>10*1024*1024)){$('upload-error').textContent='Each file must be 10 MiB or smaller.';return;}$('analyze').disabled=true;try{const formData=new FormData(form);if(['reputation','abuseipdb','urlhaus','threatfox'].some(name=>form.elements[name].checked)){if(!chosenIndicators.size||previewFile!==form.elements.message.files[0])throw Error('Preview this message and select up to three indicators first.');formData.append('reputation_selection',JSON.stringify([...chosenIndicators]));}if(providerToggles.some(item=>item.checked)){if(!state.privacyPolicy?.external_enrichment_enabled)throw Error('External enrichment is disabled by deployment policy.');const reviewData=new FormData();for(const key of ['message','reputation_selection','reputation','abuseipdb','urlhaus','threatfox']){const value=formData.get(key);if(value!==null)reviewData.append(key,value);}const review=await api('/api/sharing-review',{method:'POST',body:reviewData});if(!await reviewSharing(review))return;formData.append('sharing_review',review.review_id);formData.append('sharing_acknowledged','true');}const result=await api('/api/jobs',{method:'POST',body:formData});await refresh();await openReport(result.id);toast('Investigation queued. Results will update automatically.');}catch(error){$('upload-error').textContent=error.message;}finally{$('analyze').disabled=false;}};
for(const button of document.querySelectorAll('[data-tab]'))button.onclick=()=>{document.querySelectorAll('[data-tab]').forEach(b=>{const active=b===button;b.classList.toggle('active',active);b.setAttribute('aria-selected',String(active));});for(const name of ['timeline','reputation','sources','privacy','raw'])$(name+'-tab').hidden=name!==button.dataset.tab;};
async function init(){try{const user=await api('/api/me');await setUser(user);await refresh();}catch(error){clearSession();if(error.message!=='Sign in required')$('auth-error').textContent=error.message;}finally{$('loading').hidden=true;}}
setInterval(async()=>{if(!state.user||state.loading||document.hidden)return;state.loading=true;try{await refresh();if(state.selected&&state.view==='report'&&['queued','processing'].includes(state.row?.status))await updateReport(state.selected);}catch(e){if(state.user)toast(e.message);}finally{state.loading=false;}},5000);
init();

function renderReputation(report){
const target=$('reputation-tab');target.replaceChildren(node('h2','','External reputation context'));
const data=report.reputation;
if(!data||!data.requested){target.append(node('p','muted','VirusTotal lookup was not enabled for this saved report.'));return;}
if(!data.results.length){target.append(node('p','muted','No eligible or selected indicators were available in this saved report.'));return;}
target.append(node('p','muted',data.note));
const names={found:'Existing report found',not_found:'No existing report found',not_configured:'API key not configured',authentication_failed:'Authentication failed',forbidden:'Account access denied',rate_limited:'Provider rate limit reached',local_quota_deferred:'Deferred by local quota',timeout:'Request timed out',network_error:'Network request failed',invalid_response:'Unexpected provider response',server_error:'Provider unavailable',http_error:'HTTP request failed',skipped_limit:'Skipped: three-hash investigation limit'};
for(const item of data.results){const card=node('div','source-card');card.append(node('h3','',names[item.status]||item.status),node('p','',(item.indicator_type||'sha256').toUpperCase()+' | '+item.indicator),node('p','muted','Source: '+item.source+' | Retrieved: '+(item.lookup_time_utc?date(item.lookup_time_utc):'No request sent')+' | '+(item.cached?'Cached snapshot':'Not from cache')));
if(item.last_analysis_time_utc)card.append(node('p','muted','Provider analysis date: '+date(item.last_analysis_time_utc)));
if(item.analysis_stats){const stats=item.analysis_stats;card.append(node('p','','Provider engine counts: malicious '+(stats.malicious??'N/A')+' | suspicious '+(stats.suspicious??'N/A')+' | undetected '+(stats.undetected??'N/A')+' | harmless '+(stats.harmless??'N/A')));}
card.append(node('p','muted','Message occurrence references: '+item.occurrence_indices.join(', ')));target.append(card);}}

const chosenIndicators=new Set();let previewFile=null;
const reputationToggle=document.querySelector('[name="reputation"]');
const abuseToggle=document.querySelector('[name="abuseipdb"]');
const providerToggles=['reputation','abuseipdb','urlhaus','threatfox'].map(name=>document.querySelector('[name="'+name+'"]'));
for(const toggle of providerToggles)toggle.onchange=()=>{$('selection-panel').hidden=!providerToggles.some(item=>item.checked);};
document.querySelector('[name="message"]').addEventListener('change',()=>{chosenIndicators.clear();previewFile=null;$('indicator-selection').replaceChildren();$('selection-status').textContent='Message changed. Preview it again before selecting.';});
$('preview-indicators').onclick=async()=>{
const file=document.querySelector('[name="message"]').files[0];if(!file){toast('Choose a message file first.');return;}
$('preview-indicators').disabled=true;
try{const data=new FormData();data.append('message',file);const result=await api('/api/preview',{method:'POST',body:data});chosenIndicators.clear();previewFile=file;$('indicator-selection').replaceChildren();$('selection-status').textContent=result.candidates.length+' eligible indicators shown (maximum 100). Select at most three. Headers, non-global IPs and URLs over 2048 bytes are excluded.';
for(const item of result.candidates){const label=node('label','indicator-option'),input=document.createElement('input');input.type='checkbox';input.onchange=()=>{if(input.checked&&chosenIndicators.size>=3){input.checked=false;toast('Select at most three indicators.');return;}if(input.checked)chosenIndicators.add(item.id);else chosenIndicators.delete(item.id);};const info=node('div');info.append(node('strong','',item.kind.toUpperCase()),node('p','',item.indicator));if(item.sensitive)info.append(node('small','error','Full URL will be shared, including any query values.'));label.append(input,info);$('indicator-selection').append(label);}}
catch(e){previewFile=null;chosenIndicators.clear();toast(e.message);}finally{$('preview-indicators').disabled=false;}};

function renderAbuse(report){
const data=report.abuseipdb;if(!data?.requested)return;const target=$('reputation-tab');
target.append(node('h2','','AbuseIPDB · Community abuse reports'),node('p','muted',data.note));
if(!data.results.length){target.append(node('p','muted','No selected global IPs were eligible for this provider.'));return;}
for(const item of data.results){const card=node('div','source-card');card.append(node('h3','',item.indicator+' · '+item.status.replaceAll('_',' ')),node('p','muted','Source: AbuseIPDB | Request: '+(item.lookup_time_utc?date(item.lookup_time_utc):'No request sent')+' | '+(item.cached?'Cached snapshot':'Not from cache')));
if(item.status==='found'){card.append(node('p','','Provider abuse confidence: '+item.abuse_confidence_score+'/100 (provider rating, not an IOC Analyzer risk score)'),node('p','','Reports in '+item.lookback_days+' days: '+(item.total_reports??'Unknown')+' | Distinct reporters: '+(item.distinct_reporters??'Unknown')),node('p','muted','Last reported: '+(item.last_reported_at_utc?date(item.last_reported_at_utc):'Not supplied')));}
card.append(node('p','muted','Message occurrence references: '+item.occurrence_indices.join(', ')));target.append(card);}}

const relationshipLabels={direct_url_match:'Direct URL match',direct_payload_hash_match:'Direct payload hash match',direct_indicator_match:'Direct indicator match',url_on_selected_host:'URL on selected host (host relationship)',payload_download_location:'Provider-reported payload download location',payload_observed_at_selected_url:'Provider-reported payload at selected URL',selected_ip_with_observed_port:'Selected IP with provider-observed port',provider_hash_search_relation:'Provider-reported IOC associated with selected hash'};
function renderAbuseCH(report){
const target=$('reputation-tab');
for(const [service,data] of Object.entries(report.abusech||{})){
if(!data.requested)continue;
target.append(node('h2','','abuse.ch · '+service),node('p','muted',data.note));
for(const item of data.results||[]){
const card=node('div','source-card');
card.append(node('h3','',item.indicator_type.toUpperCase()+' | '+item.indicator),node('p','','Lookup: '+item.status.replaceAll('_',' ')),node('p','muted','Source: '+service+' | Retrieved: '+(item.lookup_time_utc?date(item.lookup_time_utc):'No request sent')+' | '+(item.cached?'Cached snapshot':'Not from cache')),node('p','muted','Message occurrence references: '+item.occurrence_indices.join(', ')));
if(item.reason)card.append(node('p','muted',item.reason));
if(item.cache_used_at_utc)card.append(node('p','muted','Snapshot reused: '+date(item.cache_used_at_utc)));
if(item.truncated)card.append(node('p','muted','Showing '+item.records.length+' of '+item.returned_relationships+' returned relationships. Provider results may also be limited.'));
for(const record of item.records||[]){
const detail=node('details','event'),summary=node('summary');summary.append(node('strong','',relationshipLabels[record.relation]||record.relation));
const body=node('div','event-body');body.append(node('p','',record.observed_indicator),node('p','muted',record.identity_verified?'Selected identity or stated relationship checked against returned fields; this is provider context.':'Provider-reported association; the selected identity is not independently echoed in this record.'));
const family=record.malware_printable||record.malware||record.signature;
if(family)body.append(node('p','','Provider malware label: '+family));
if(record.provider_confidence!==undefined)body.append(node('p','','Provider confidence: '+record.provider_confidence+'/100 (not an IOC Analyzer risk score)'));
body.append(node('p','muted','Provider dates below are UTC when supplied. Returned URLs are displayed as text.'),node('pre','',JSON.stringify(record,null,2)));detail.append(summary,body);card.append(detail);
}
target.append(card);
}
}
}

function hasExternal(report){return report?.reputation?.requested||report?.abuseipdb?.requested||Object.values(report?.abusech||{}).some(item=>item.requested);}
function setLocalMode(){
$('analysis-mode').value='local';$('external-services').hidden=true;$('external-services').disabled=true;
for(const toggle of providerToggles)toggle.checked=false;
$('selection-panel').hidden=true;
}
async function loadPrivacy(){
setLocalMode();state.privacyPolicy=null;$('analysis-mode').options[1].disabled=true;
try{const policy=await api('/api/privacy');state.privacyPolicy=policy;$('analysis-mode').options[1].disabled=!policy.external_enrichment_enabled;$('privacy-policy').textContent=(policy.external_enrichment_enabled?'External enrichment is permitted by this deployment. Local analysis remains the default. ':'External enrichment is blocked by this deployment. ')+policy.processing_location;}
catch(error){$('privacy-policy').textContent='Could not verify sharing policy. External enrichment remains unavailable.';toast(error.message);}
}
$('analysis-mode').onchange=()=>{
if($('analysis-mode').value!=='external'||!state.privacyPolicy?.external_enrichment_enabled){setLocalMode();return;}
$('external-services').hidden=false;$('external-services').disabled=false;
};
function renderManifest(target,manifest){
target.replaceChildren();
for(const entry of manifest){const card=node('div','source-card');card.append(node('h3','',entry.provider+' · '+entry.destination),node('p','',entry.indicator_type.toUpperCase()+' | '+entry.indicator),node('strong','',entry.action==='eligible_for_lookup'?'Eligible for external lookup (cache may avoid sending)':'Unsupported: will not be sent'));
for(const warning of entry.warnings||[])card.append(node('p',entry.indicator_type==='url'?'error':'muted',warning));target.append(card);}
}
async function reviewSharing(review){
renderManifest($('sharing-manifest'),review.manifest);$('sharing-location').textContent=review.processing_location;
$('sharing-expiry').textContent='This review expires at '+date(review.expires_at_utc)+'. Changed values or recipients require a new review.';
$('sharing-ack').checked=false;$('sharing-confirm').disabled=true;
const dialog=$('sharing-dialog');dialog.returnValue='cancel';dialog.showModal();
return await new Promise(resolve=>{dialog.onclose=()=>{const accepted=dialog.returnValue==='confirm'&&$('sharing-ack').checked&&!!state.user;dialog.onclose=null;$('sharing-manifest').replaceChildren();resolve(accepted);};});
}
$('sharing-ack').onchange=()=>{$('sharing-confirm').disabled=!$('sharing-ack').checked;};
$('sharing-confirm').onclick=()=>{if($('sharing-ack').checked)$('sharing-dialog').close('confirm');};
$('sharing-cancel').onclick=()=>{$('sharing-dialog').close('cancel');};
async function rerunInvestigation(row,button,localOnly){
button.disabled=true;
try{const options={local_only:localOnly||!state.privacyPolicy?.external_enrichment_enabled};
if(hasExternal(row.report)&&!options.local_only){const review=await api('/api/jobs/'+row.id+'/sharing-review',{method:'POST'});if(!await reviewSharing(review))return;options.sharing_review=review.review_id;options.sharing_acknowledged=true;}
const result=await api('/api/jobs/'+row.id+'/rerun',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(options)});await refresh();await openReport(result.id);toast('A new investigation version was queued.');}
catch(error){toast(error.message);}finally{button.disabled=false;}
}
function renderPrivacy(report){
const target=$('privacy-tab');target.replaceChildren(node('h2','','Privacy & sharing'));
const privacy=report.privacy;
if(!privacy){target.append(node('p','muted','This report predates the sharing audit. No sharing history can be inferred for it.'));return;}
target.append(node('p','',privacy.processing_location),node('p','muted','Requested services: '+(privacy.requested_services.join(', ')||'None (local analysis only)')),node('p','muted','Reviewed disclosure recorded: '+privacy.consent_valid));
if(privacy.consent)target.append(node('p','muted','Sharing acknowledged: '+privacy.consent.acknowledged_at_utc));
const plan=node('details');plan.append(node('summary','','Reviewed values and recipients'));const body=node('div');renderManifest(body,privacy.disclosure);plan.append(body);target.append(plan);
target.append(node('h3','','Outbound attempts'),node('p','muted','Attempts do not prove provider receipt. Cache reuse, unsupported indicators and blocked requests do not create outbound attempts. An unfinished attempt has an unknown outcome.'));
if(!privacy.audit_events.length)target.append(node('p','','No outbound attempts recorded for this investigation.'));
for(const event of privacy.audit_events){const card=node('div','source-card');card.append(node('h3','',event.provider+' · '+event.outcome.replaceAll('_',' ')),node('p','',event.indicator_type.toUpperCase()+' | '+event.indicator),node('p','muted','Recipient: '+event.destination+' | Attempt started: '+date(event.started_at)),node('p','muted','Finished: '+(event.finished_at?date(event.finished_at):'Unknown / interrupted')));target.append(card);}
}
