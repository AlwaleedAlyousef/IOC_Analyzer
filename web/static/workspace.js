'use strict';
const $=id=>document.getElementById(id);
const state={user:null,jobs:[],selected:null,row:null,mode:'login',view:'history',loading:false,reportSignature:null,privacyPolicy:null};
const labels={completed:'Completed',completed_with_issues:'Completed with issues',queued:'Queued',processing:'Processing',failed:'Failed'};
const rules={dns_query_exact_v1:'Domain lookup match',proxy_url_exact_v1:'Full URL match',proxy_host_exact_v1:'Host match only',proxy_connect_host_v1:'Tunnel host match only'};
function node(tag,className,text){const el=document.createElement(tag);if(className)el.className=className;if(text!==undefined){if(tag==='pre'||className?.includes('technical-value')){el.textContent=text;el.dir='ltr';el.dataset.original='true';}else IOCUI.write(el,text);}return el;}
function date(value){return new Date(value).toLocaleString('en-GB',{timeZone:'UTC',day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false})+' UTC';}
function toast(message){IOCUI.write($('notification'),message);$('notification').hidden=false;clearTimeout(toast.timer);toast.timer=setTimeout(()=>$('notification').hidden=true,6500);}
function loadRegistration(){api('/api/registration').then(result=>{const closed=result?.registration_open===false;document.querySelector('.auth-switch').hidden=closed;if(closed&&state.mode==='register')$('auth-toggle').onclick();}).catch(()=>{});}
function clearSession(){loadRegistration();window.VersionComparison?.reset();resetHistorySession();window.AnalystCase?.reset();$('saved-json-open').hidden=true;$('header-report-nav').hidden=true;$('case-stages').replaceChildren();if($('saved-json-dialog').open)$('saved-json-dialog').close();resetReportNavigation();if($('evidence-dialog').open)$('evidence-dialog').close();$('evidence-value').textContent='';$('evidence-readable').replaceChildren();$('evidence-indicator').textContent='';IOCUI.write($('evidence-title'),'');$('evidence-location').textContent='';$('interpretation-content').replaceChildren();$('indicator-overview').replaceChildren();if($('sharing-dialog').open)$('sharing-dialog').close('cancel');$('sharing-manifest').replaceChildren();$('privacy-tab').replaceChildren();state.privacyPolicy=null;setLocalMode();state.user=null;state.jobs=[];state.selected=null;state.row=null;state.reportSignature=null;$('workspace').hidden=true;$('auth-view').hidden=false;$('history-body').replaceChildren();$('timeline').replaceChildren();$('raw-json').textContent='';$('sources-tab').replaceChildren();$('reputation-tab').replaceChildren();$('report-actions').replaceChildren();$('report-content').hidden=true;}
async function api(path,options={}){const response=await fetch(path,{...options,headers:{'X-IOC-Client':'web',...options.headers}});let data;try{data=await response.json();}catch{throw Error('The server returned an unexpected response. Please try again.');}if(!response.ok){if(response.status===401&&state.user)clearSession();throw Error(typeof data.detail==='string'?data.detail:JSON.stringify(data.detail||'Request failed'));}return data;}
async function setUser(user){state.user=user;$('loading').hidden=true;$('auth-view').hidden=true;$('workspace').hidden=false;$('account-name').textContent=user.username;$('avatar').textContent=user.username.slice(0,1).toUpperCase();await loadPrivacy();}
function view(name){state.view=name;$('header-report-nav').hidden=name!=='report';$('saved-json-open').hidden=name!=='report'||!state.row?.report;for(const item of ['history','new','report'])$(item+'-view').hidden=item!==name;IOCUI.write($('breadcrumb'),name==='new'?'New investigation':name==='report'?'Investigation report':'Investigations');document.querySelectorAll('.nav-item').forEach(b=>b.classList.toggle('active',b.dataset.view===name||(name==='report'&&b.dataset.view==='history')));}
function stats(target,values){target.replaceChildren();for(const [label,value,note,icon]of values){const card=node('div','stat');card.append(node('span','stat-label',label),node('span','stat-icon',icon),node('strong','',value),node('small','',note));target.append(card);}}
const historyState={ticket:0,busy:false,cursors:[null],page:0,next:null,caseId:null,counts:null};
function resetHistorySession(){clearTimeout(resetHistoryPage.timer);historyState.ticket++;historyState.busy=false;historyState.cursors=[null];historyState.page=0;historyState.next=null;historyState.caseId=null;historyState.counts=null;historyState.signature=null;$('history-stats').replaceChildren();IOCUI.write($('nav-count'),0);$('search').value='';for(const id of ['status-filter','review-filter','note-filter'])$(id).value='all';$('history-group').checked=true;$('history-group').disabled=false;$('history-error').hidden=true;$('history-scope').hidden=true;$('history-clear-case').hidden=true;}
function historyParams(cursor){const params=new URLSearchParams({q:$('search').value,status:$('status-filter').value,review:$('review-filter').value,notes:$('note-filter').value,grouped:String($('history-group').checked),limit:'25'});if(cursor)params.set('cursor',cursor);if(historyState.caseId)params.set('case_id',historyState.caseId);return params;}
function renderHistory(){
 const h=historyState,body=$('history-body'),focused=body.contains(document.activeElement)?document.activeElement.dataset.historyFocus:null;body.replaceChildren();
 if(!h.counts)$('history-stats').replaceChildren();
 if(h.counts){stats($('history-stats'),[['Matching cases',h.counts.matching_cases,'Across all matching results','▦'],['Matching versions',h.counts.matching_versions,'Across all matching results','⌁'],['Annotated versions',h.counts.annotated_versions,'Saved notes or assessments','✎']]);IOCUI.write($('nav-count'),h.counts.total_versions);}
 $('history-empty').hidden=h.busy||state.jobs.length>0;IOCUI.write($('history-empty').querySelector('h3'),h.counts?.total_versions?'No matching investigations':'No investigations yet');IOCUI.write($('history-empty').querySelector('p'),h.counts?.total_versions?'Try different history filters.':'Start with a message and at least one network log.');
 $('history-body').closest('.table-wrap').setAttribute('aria-busy',String(h.busy));
 $('history-prev').disabled=h.busy||h.page===0;$('history-next').disabled=h.busy||!h.next;IOCUI.write($('history-page'),IOCUI.t('Page')+' '+(h.page+1));
 IOCUI.write($('history-result'),h.busy?'Loading history…':IOCUI.t('Displayed rows')+': '+state.jobs.length);
 IOCUI.write($('history-help'),$('history-group').checked?'Each case shows its latest matching version. Filters apply to individual versions; review state is shared across the case.':'Showing individual investigation versions. Review state is shared across linked versions.');
 $('history-scope').hidden=!h.caseId;$('history-clear-case').hidden=!h.caseId;if(h.caseId){$('history-scope').textContent=h.caseId;$('history-scope').dir='ltr';}
 if(h.busy)return;
 const reviews={unreviewed:'Unreviewed',in_review:'In review',closed:'Closed'};
 for(const j of state.jobs){
  const tr=node('tr'),cell=node('td'),wrap=node('div','message-cell'),name=node('div');
  if(j.case_title&&j.case_title!==j.message_name){const title=node('strong','case-history-title');title.textContent=j.case_title;title.dir='auto';title.dataset.original='true';name.append(title);}
  name.append(node('strong','technical-value',j.message_name),node('small','technical-value',j.id.slice(0,8)));
  if(j.has_analyst_note===true){const tag=node('span','analyst-note-tag','✎ Analyst note');IOCUI.attribute(tag,'title','Contains an analyst note or assessment for this investigation version.');name.append(tag);}
  else if($('history-group').checked&&j.case_has_analyst_note)name.append(node('span','analyst-note-tag','✎ Notes on other versions'));
  if(j.ancestry_available===false)name.append(node('span','muted','Linked case unavailable'));
  wrap.append(node('span','file-tile',j.message_name.toLowerCase().endsWith('.eml')?'EML':'TXT'),name);cell.append(wrap);
  const status=node('td');status.append(node('span','badge '+j.status,labels[j.status]||j.status));
  const review=node('td','history-review',reviews[j.review_status]||'Unavailable');
  const created=node('td','muted');created.append(node('time','technical-value',date(j.created)));created.firstChild.dateTime=j.created;
  const versions=node('td');versions.append(node('span','',j.parent_id?'Reanalysis':'Original'));
  if($('history-group').checked&&j.ancestry_available!==false&&Number(j.version_count)>1){
   const show=node('button','open-button',IOCUI.t('View versions')+' ('+j.version_count+')');show.dataset.historyFocus='versions-'+j.id;show.onclick=()=>{h.caseId=j.case_id;$('history-group').checked=false;$('history-group').disabled=true;resetHistoryPage();};versions.append(show);
  }
  const action=node('td'),button=node('button','open-button','Review →');button.dataset.historyFocus='review-'+j.id;button.onclick=()=>openReport(j.id);action.append(button);tr.append(cell,status,review,created,versions,action);body.append(tr);
 }
 if(focused)for(const button of body.querySelectorAll('[data-history-focus]'))if(button.dataset.historyFocus===focused)button.focus({preventScroll:true});
}
async function refresh(options={}){
 const h=historyState,session=state.user;if(!session)return false;
 const page=options.page??h.page,cursor=options.cursor===undefined?h.cursors[page]:options.cursor;
 const ticket=++h.ticket;h.busy=true;$('history-error').hidden=true;if(!options.silent)renderHistory();
 try{
  const data=await api('/api/history?'+historyParams(cursor));if(ticket!==h.ticket||state.user!==session)return false;
  const signature=JSON.stringify(data),changed=signature!==h.signature;h.signature=signature;h.page=page;h.cursors[page]=cursor;h.cursors.length=page+1;h.next=data.next_cursor;h.counts=data.counts;state.jobs=data.items;h.busy=false;if(!options.silent||changed)renderHistory();return true;
 }catch(error){if(ticket!==h.ticket||state.user!==session)return false;h.busy=false;state.jobs=[];h.next=null;renderHistory();$('history-empty').hidden=true;IOCUI.write($('history-error'),error.message);$('history-error').hidden=false;IOCUI.write($('history-result'),'History could not be loaded. Use Refresh to retry.');return false;}
}
function resetHistoryPage(){historyState.cursors=[null];historyState.page=0;historyState.next=null;historyState.counts=null;state.jobs=[];return refresh();}
$('history-next').onclick=()=>{if(!historyState.busy&&historyState.next)refresh({page:historyState.page+1,cursor:historyState.next});};
$('history-prev').onclick=()=>{if(!historyState.busy&&historyState.page)refresh({page:historyState.page-1,cursor:historyState.cursors[historyState.page-1]});};
$('history-clear-case').onclick=()=>{historyState.caseId=null;$('history-group').disabled=false;$('history-group').checked=true;resetHistoryPage();};
async function openReport(id){window.VersionComparison?.reset();window.AnalystCase?.reset();renderIndicators.page=0;renderTimeline.page=0;$('saved-json-open').hidden=true;state.row=null;resetReportNavigation();if($('saved-json-dialog').open)$('saved-json-dialog').close();state.selected=id;state.reportSignature=null;view('report');$('saved-json-open').hidden=true;$('report-title').textContent=IOCUI.t('Loading investigation…');$('report-content').hidden=true;$('report-actions').replaceChildren();$('job-state').replaceChildren();try{await updateReport(id);}catch(e){toast(e.message);}}
async function updateReport(id){const row=await api('/api/jobs/'+id);if(!state.user||state.selected!==id)return;state.row=row;const signature=id+'|'+row.status+'|'+row.attempts+'|'+(row.error||'')+'|'+(row.report?.report_id||'');if(signature===state.reportSignature)return;state.reportSignature=signature;renderReport(row);}
function downloadJSON(){if(!state.row?.report)return;const url=URL.createObjectURL(new Blob([JSON.stringify(state.row.report,null,2)],{type:'application/json'}));const a=node('a');a.href=url;a.download=state.row.id+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function renderReport(row){$('report-title').textContent=row.message_name;IOCUI.write($('report-meta'),date(row.created)+' · Attempt '+(row.attempts||0)+' · '+(row.parent_id?'Reanalysis':'Original investigation')+' · '+row.id.slice(0,8));const actions=$('report-actions');actions.replaceChildren();if(row.parent_id){const previous=node('button','secondary','Previous version');previous.onclick=()=>openReport(row.parent_id);actions.append(previous);}if(row.report){if(row.parent_id){const compare=node('button','secondary','Compare versions');compare.onclick=()=>window.VersionComparison?.open(row.id);actions.append(compare);}const rerun=node('button','secondary','↻ Reanalyze');IOCUI.write(rerun,hasExternal(row.report)&&!state.privacyPolicy?.external_enrichment_enabled?'Reanalyze locally':'↻ Reanalyze');rerun.onclick=()=>rerunInvestigation(row,rerun,false);if(hasExternal(row.report)&&state.privacyPolicy?.external_enrichment_enabled){const local=node('button','secondary','Reanalyze locally');local.onclick=()=>rerunInvestigation(row,local,true);actions.append(local);};const pdf=node('a','secondary','Export PDF ↓');pdf.href='/api/jobs/'+row.id+'/pdf';actions.append(rerun,pdf);}$('saved-json-open').hidden=!row.report;$('job-state').replaceChildren();$('report-content').hidden=!row.report;if(!row.report){const box=node('div','panel empty');if(row.status!=='failed')box.append(node('div','evidence-skeleton'));box.append(node('span','badge '+row.status,labels[row.status]||row.status),node('h3','',row.status==='failed'?'Investigation could not be completed':'Your investigation is in progress'),node('p','',row.error||(row.status==='processing'?'Analysis is running.':'Waiting for a worker or a scheduled retry.')+' This page updates automatically.'));$('job-state').append(box);return;}renderCaseStages(row);stats($('report-stats'),[['Matching events',row.report.summary.matched_events,'Observed source events','⌁'],['Match groups',row.report.summary.match_groups,'Rules linking message and log evidence','⇄'],['Rejected rows',row.report.summary.rejected_rows,'Review diagnostics for input issues','!']]);$('raw-json').textContent=JSON.stringify(row.report,null,2);renderTimeline();renderSources(row.report);renderReputation(row.report);renderAbuse(row.report);renderAbuseCH(row.report);renderPrivacy(row.report);renderInterpretation(row);renderIndicators();}
function renderTimeline(){
 const r=state.row?.report;if(!r)return;const target=$('timeline');target.replaceChildren();const filter=$('source-filter').value;
 const entries=r.timeline.filter(e=>filter==='all'||e.source===filter).map(e=>({kind:'event',time:e.timestamp_utc,item:e}));
 for(const gap of r.documented_coverage_intervals||[]){if(gap.covered===false&&Date.parse(gap.end_utc)>Date.parse(gap.start_utc)&&(filter==='all'||gap.source===filter))entries.push({kind:'gap',time:gap.start_utc,gap});}
 entries.sort((a,b)=>Date.parse(a.time)-Date.parse(b.time));
 const intro=node('p','timeline-explainer','Nodes follow source timestamps. The connecting line does not establish causation, and spacing does not represent elapsed time.');target.append(intro);
 if(!entries.length){target.append(node('p','empty','No matching events in this view. This does not establish safety.'));return;}
 const page=Math.min(renderTimeline.page||0,Math.max(0,Math.ceil(entries.length/50)-1));renderTimeline.page=page;const list=node('ol','event-thread');
 for(const entry of entries.slice(page*50,page*50+50)){
  const row=node('li',entry.kind==='gap'?'thread-item coverage-interval':'thread-item');
  if(entry.kind==='gap'){row.append(node('h3','','○ Not covered · Documented interval'),node('p','technical-value',entry.gap.start_utc+' — '+entry.gap.end_utc),node('p','',entry.gap.reason));list.append(row);continue;}
  const item=entry.item,event=r.evidence[item.source].events[item.event_index],top=node('div','event-top');top.append(node('time','technical-value',date(item.timestamp_utc)),node('strong','',item.source==='dns'?'DNS query observed':'HTTP transaction recorded'));
  row.append(top,node('p','technical-value',event.query||event.target),node('p','muted',(r.evidence[item.source].source_file?.name||item.source)+' · line '+event.evidence.line));
  const detail=node('details');detail.append(node('summary','','Read event details'),readableEvidence(event,{type:'event',source:item.source}));const raw=node('details','technical-record');raw.append(node('summary','','Technical record · optional'),node('pre','',JSON.stringify(event,null,2)));detail.append(raw);row.append(detail);list.append(row);
 }target.append(list);pager(target,page,entries.length,p=>{renderTimeline.page=p;renderTimeline();});
}

function renderSources(r){
 const target=$('sources-tab');target.replaceChildren(node('h2','','Sources & scope'));
 for(const [name,source] of Object.entries(r.evidence)){
  const info=source.source_file||{},card=node('section','source-card');card.append(node('h3','technical-value',name.toUpperCase()+' · '+(info.name||'Not supplied')));
  if(source.counts)card.append(node('p','','Accepted: '+source.counts.accepted_rows+' · Rejected: '+source.counts.rejected_rows));
  const metadata=node('details','technical-record');metadata.append(node('summary','','Source metadata'),node('pre','',JSON.stringify(info,null,2)));card.append(metadata);
  if(source.issues?.length){const issues=node('details');issues.append(node('summary','','Parsing / extraction issues ('+source.issues.length+')'),node('pre','',JSON.stringify(source.issues,null,2)));card.append(issues);}target.append(card);
 }
 target.append(node('h3','','Saved scope'),readableEvidence(r.scope,{type:'scope'}));const scope=node('details','technical-record');scope.append(node('summary','','Technical scope record · optional'),node('pre','',JSON.stringify(r.scope,null,2)));target.append(scope);
 const processing=node('details','processing-record');processing.append(node('summary','','Processing record · four saved stages'),node('p','muted','These stages describe saved results, not live progress or incident resolution.'));const stages=node('ol','case-stages');
 const data=interpretation();if(data){const m=caseModel(data);for(const [name,status] of [['01 EXTRACT',data.totals.message_notes?'Extraction notes: '+data.totals.message_notes:'✓ Extraction recorded'],['02 MATCH','✓ Correlation recorded'],['03 ENRICH · optional',m.requested.length?m.resolved+' of '+m.requested.length+' services complete':'– Not requested'],['04 REPORT','✓ Saved report ready']]){const li=node('li');li.append(node('span','stage-name',name),node('span','stage-state',status));stages.append(li);}}processing.append(stages);target.append(processing);
 const limits=node('details');limits.append(node('summary','','Interpretation policy & limits'));for(const value of r.limitations)limits.append(node('p','muted',value));target.append(limits);
}

$('auth-toggle').onclick=()=>{state.mode=state.mode==='login'?'register':'login';const login=state.mode==='login';IOCUI.write($('auth-title'),login?'Welcome back.':'Create your workspace.');IOCUI.write($('auth-subtitle'),login?'Sign in to access your investigations and reports.':'Create an account to start reviewing evidence.');IOCUI.write($('auth-submit'),login?'Sign in →':'Create account →');IOCUI.write($('auth-toggle'),login?'Create an account':'Sign in');IOCUI.write($('switch-label'),login?'New to IOC Analyzer?':'Already have an account?');$('password').autocomplete=login?'current-password':'new-password';IOCUI.write($('auth-error'),'');};
$('auth-form').onsubmit=async e=>{e.preventDefault();$('auth-submit').disabled=true;IOCUI.write($('auth-error'),'');try{const user=await api('/api/auth/'+state.mode,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:$('username').value,password:$('password').value})});$('password').value='';await setUser(user);view('history');await refresh();}catch(error){IOCUI.write($('auth-error'),error.message);}finally{$('auth-submit').disabled=false;}};
$('logout').onclick=async()=>{try{await api('/api/logout',{method:'POST'});clearSession();}catch(e){toast(e.message);}};
for(const button of document.querySelectorAll('[data-view]'))button.onclick=()=>{view(button.dataset.view);if(button.dataset.view==='history')refresh();};
$('new-button').onclick=$('empty-new').onclick=()=>view('new');$('search').oninput=()=>{clearTimeout(resetHistoryPage.timer);historyState.ticket++;historyState.busy=true;state.jobs=[];renderHistory();resetHistoryPage.timer=setTimeout(resetHistoryPage,300);};for(const id of ['status-filter','review-filter','note-filter','history-group'])$(id).onchange=()=>{clearTimeout(resetHistoryPage.timer);resetHistoryPage();};$('source-filter').onchange=()=>{renderTimeline.page=0;renderTimeline();};
$('refresh').onclick=async()=>{try{if(await refresh())toast('Investigation history updated.');}catch(e){toast(e.message);}};
for(const input of document.querySelectorAll('.upload-card input'))input.onchange=()=>{const file=input.files[0];input.closest('label').querySelector('.file-name').textContent=file?file.name+' · '+(file.size/1024).toFixed(1)+' KiB':'Choose a file';};
$('investigation-form').onsubmit=async e=>{e.preventDefault();IOCUI.write($('upload-error'),'');const form=e.target;const files=['message','dns','proxy'].map(name=>form.elements[name].files[0]);if(!files[1]&&!files[2]){IOCUI.write($('upload-error'),'Add at least one DNS or proxy log.');return;}if(files.some(file=>file&&file.size>10*1024*1024)){IOCUI.write($('upload-error'),'Each file must be 10 MiB or smaller.');return;}$('analyze').disabled=true;try{const formData=new FormData(form);if(['reputation','abuseipdb','urlhaus','threatfox'].some(name=>form.elements[name].checked)){if(!chosenIndicators.size||previewFile!==form.elements.message.files[0])throw Error('Preview this message and select up to three indicators first.');formData.append('reputation_selection',JSON.stringify([...chosenIndicators]));}if(providerToggles.some(item=>item.checked)){if(!state.privacyPolicy?.external_enrichment_enabled)throw Error('External enrichment is disabled by deployment policy.');const reviewData=new FormData();for(const key of ['message','reputation_selection','reputation','abuseipdb','urlhaus','threatfox']){const value=formData.get(key);if(value!==null)reviewData.append(key,value);}const review=await api('/api/sharing-review',{method:'POST',body:reviewData});if(!await reviewSharing(review))return;formData.append('sharing_review',review.review_id);formData.append('sharing_acknowledged','true');}const result=await api('/api/jobs',{method:'POST',body:formData});await refresh();await openReport(result.id);toast('Investigation queued. Results will update automatically.');}catch(error){IOCUI.write($('upload-error'),error.message);}finally{$('analyze').disabled=false;}};
const reportGroups={overview:{label:'Overview',panels:['interpretation']},evidence:{label:'Evidence',panels:['indicators','timeline']},sources:{label:'Sources & privacy',panels:['reputation','sources','privacy']}};
let lastReportPanels={overview:'interpretation',evidence:'indicators',sources:'sources'};
function selectReportPanel(name,{focus=false,scroll=false}={}){
const group=Object.keys(reportGroups).find(key=>reportGroups[key].panels.includes(name));if(!group)return;
lastReportPanels[group]=name;document.querySelector('.report-subnav').hidden=group==='overview';
for(const button of document.querySelectorAll('[data-report-group]')){const active=button.dataset.reportGroup===group;button.classList.toggle('active',active);button.setAttribute('aria-pressed',String(active));}
IOCUI.attribute($('report-detail-tabs'),'aria-label',reportGroups[group].label+' details');
for(const button of document.querySelectorAll('[data-tab]')){const active=button.dataset.tab===name;button.hidden=button.dataset.tabGroup!==group;button.classList.toggle('active',active);button.setAttribute('aria-selected',String(active));button.tabIndex=active?0:-1;$(button.dataset.tab+'-tab').hidden=!active;}
if(scroll)$('report-navigation').scrollIntoView({block:'start',behavior:'auto'});
if(focus)$('report-tab-'+name).focus({preventScroll:true});
}
function resetReportNavigation(){lastReportPanels={overview:'interpretation',evidence:'indicators',sources:'sources'};selectReportPanel('interpretation');}
for(const button of document.querySelectorAll('[data-report-group]'))button.onclick=()=>selectReportPanel(lastReportPanels[button.dataset.reportGroup]);
for(const button of document.querySelectorAll('[data-tab]')){
button.onclick=()=>selectReportPanel(button.dataset.tab);
button.onkeydown=event=>{const panels=reportGroups[button.dataset.tabGroup].panels;let index=panels.indexOf(button.dataset.tab);if(event.key==='ArrowRight'||event.key==='ArrowLeft'){const step=(event.key==='ArrowRight'?1:-1)*(document.documentElement.dir==='rtl'?-1:1);index=(index+panels.length+step)%panels.length;}else if(event.key==='Home')index=0;else if(event.key==='End')index=panels.length-1;else return;event.preventDefault();selectReportPanel(panels[index],{focus:true});};
}
$('saved-json-close').onclick=()=>{$('saved-json-dialog').close();};
$('saved-json-download').onclick=downloadJSON;
async function init(){try{const user=await api('/api/me');await setUser(user);await refresh();}catch(error){clearSession();if(error.message!=='Sign in required')IOCUI.write($('auth-error'),error.message);}finally{$('loading').hidden=true;}}
setInterval(async()=>{if(!state.user||state.loading||document.hidden)return;state.loading=true;try{if(state.view==='history'&&!historyState.busy)await refresh({silent:true});if(state.selected&&state.view==='report'&&['queued','processing'].includes(state.row?.status))await updateReport(state.selected);}catch(e){if(state.user)toast(e.message);}finally{state.loading=false;}},5000);
init();

function renderReputation(report){
const target=$('reputation-tab');target.replaceChildren(node('h2','','External reputation context'));
const data=report.reputation;
if(!data||!data.requested){target.append(node('p','muted','VirusTotal lookup was not enabled for this saved report.'));return;}
if(!data.results.length){target.append(node('p','muted','No eligible or selected indicators were available in this saved report.'));return;}
target.append(node('p','muted',data.note));
const names={found:'Existing report found',not_found:'No existing report found',not_configured:'API key not configured',authentication_failed:'Authentication failed',forbidden:'Account access denied',rate_limited:'Provider rate limit reached',local_quota_deferred:'Deferred by local quota',timeout:'Request timed out',network_error:'Network request failed',invalid_response:'Unexpected provider response',server_error:'Provider unavailable',http_error:'HTTP request failed',skipped_limit:'Skipped: three-hash investigation limit'};
for(const item of data.results){const card=node('div','source-card');card.append(node('h3','',names[item.status]||item.status),node('p','technical-value',(item.indicator_type||'sha256').toUpperCase()+' | '+item.indicator),node('p','muted','Source: '+item.source+' | Retrieved: '+(item.lookup_time_utc?date(item.lookup_time_utc):'No request sent')+' | '+(item.cached?'Cached snapshot':'Not from cache')));
if(item.last_analysis_time_utc)card.append(node('p','muted','Provider analysis date: '+date(item.last_analysis_time_utc)));
if(item.analysis_stats){const stats=item.analysis_stats;card.append(node('p','','Provider engine counts: malicious '+(stats.malicious??'N/A')+' | suspicious '+(stats.suspicious??'N/A')+' | undetected '+(stats.undetected??'N/A')+' | harmless '+(stats.harmless??'N/A')));}
card.append(node('p','muted','Message occurrence references: '+item.occurrence_indices.join(', ')));target.append(card);}}

const chosenIndicators=new Set();let previewFile=null;
const reputationToggle=document.querySelector('[name="reputation"]');
const abuseToggle=document.querySelector('[name="abuseipdb"]');
const providerToggles=['reputation','abuseipdb','urlhaus','threatfox'].map(name=>document.querySelector('[name="'+name+'"]'));
for(const toggle of providerToggles)toggle.onchange=()=>{$('selection-panel').hidden=!providerToggles.some(item=>item.checked);};
document.querySelector('[name="message"]').addEventListener('change',()=>{chosenIndicators.clear();previewFile=null;$('indicator-selection').replaceChildren();IOCUI.write($('selection-status'),'Message changed. Preview it again before selecting.');});
$('preview-indicators').onclick=async()=>{
const file=document.querySelector('[name="message"]').files[0];if(!file){toast('Choose a message file first.');return;}
$('preview-indicators').disabled=true;
try{const data=new FormData();data.append('message',file);const result=await api('/api/preview',{method:'POST',body:data});chosenIndicators.clear();previewFile=file;$('indicator-selection').replaceChildren();IOCUI.write($('selection-status'),result.candidates.length+' eligible indicators shown (maximum 100). Select at most three. Headers, non-global IPs and URLs over 2048 bytes are excluded.');
for(const item of result.candidates){const label=node('label','indicator-option'),input=document.createElement('input');input.type='checkbox';input.onchange=()=>{if(input.checked&&chosenIndicators.size>=3){input.checked=false;toast('Select at most three indicators.');return;}if(input.checked)chosenIndicators.add(item.id);else chosenIndicators.delete(item.id);};const info=node('div');info.append(node('strong','',item.kind.toUpperCase()),node('p','technical-value',item.indicator));if(item.sensitive)info.append(node('small','error','Full URL will be shared, including any query values.'));label.append(input,info);$('indicator-selection').append(label);}}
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
card.append(node('h3','technical-value',item.indicator_type.toUpperCase()+' | '+item.indicator),node('p','','Lookup: '+item.status.replaceAll('_',' ')),node('p','muted','Source: '+service+' | Retrieved: '+(item.lookup_time_utc?date(item.lookup_time_utc):'No request sent')+' | '+(item.cached?'Cached snapshot':'Not from cache')),node('p','muted','Message occurrence references: '+item.occurrence_indices.join(', ')));
if(item.reason)card.append(node('p','muted',item.reason));
if(item.cache_used_at_utc)card.append(node('p','muted','Snapshot reused: '+date(item.cache_used_at_utc)));
if(item.truncated)card.append(node('p','muted','Showing '+item.records.length+' of '+item.returned_relationships+' returned relationships. Provider results may also be limited.'));
for(const record of item.records||[]){
const detail=node('details','event'),summary=node('summary');summary.append(node('strong','',relationshipLabels[record.relation]||record.relation));
const body=node('div','event-body');body.append(node('p','technical-value',record.observed_indicator),node('p','muted',record.identity_verified?'Selected identity or stated relationship checked against returned fields; this is provider context.':'Provider-reported association; the selected identity is not independently echoed in this record.'));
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
try{const policy=await api('/api/privacy');state.privacyPolicy=policy;$('analysis-mode').options[1].disabled=!policy.external_enrichment_enabled;IOCUI.write($('privacy-policy'),(policy.external_enrichment_enabled?'External enrichment is permitted by this deployment. Local analysis remains the default. ':'External enrichment is blocked by this deployment. ')+policy.processing_location);}
catch(error){IOCUI.write($('privacy-policy'),'Could not verify sharing policy. External enrichment remains unavailable.');toast(error.message);}
}
$('analysis-mode').onchange=()=>{
if($('analysis-mode').value!=='external'||!state.privacyPolicy?.external_enrichment_enabled){setLocalMode();return;}
$('external-services').hidden=false;$('external-services').disabled=false;
};
function renderManifest(target,manifest){
target.replaceChildren();
for(const entry of manifest){const card=node('div','source-card');card.append(node('h3','',entry.provider+' · '+entry.destination),node('p','technical-value',entry.indicator_type.toUpperCase()+' | '+entry.indicator),node('strong','',entry.action==='eligible_for_lookup'?'Eligible for external lookup (cache may avoid sending)':'Unsupported: will not be sent'));
for(const warning of entry.warnings||[])card.append(node('p',entry.indicator_type==='url'?'error':'muted',warning));target.append(card);}
}
async function reviewSharing(review){
renderManifest($('sharing-manifest'),review.manifest);IOCUI.write($('sharing-location'),review.processing_location);
IOCUI.write($('sharing-expiry'),'This review expires at '+date(review.expires_at_utc)+'. Changed values or recipients require a new review.');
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
for(const event of privacy.audit_events){const card=node('div','source-card');card.append(node('h3','',event.provider+' · '+event.outcome.replaceAll('_',' ')),node('p','technical-value',event.indicator_type.toUpperCase()+' | '+event.indicator),node('p','muted','Recipient: '+event.destination+' | Attempt started: '+date(event.started_at)),node('p','muted','Finished: '+(event.finished_at?date(event.finished_at):'Unknown / interrupted')));target.append(card);}
}

function interpretation(){return state.row?.interpretation||state.row?.report?.interpretation;}
function compact(value,limit=500){const text=String(value);return text.length>limit?text.slice(0,limit)+' [display shortened; see saved JSON]':text;}
function evidenceLabel(reference){
if(reference.type==='event')return reference.source.toUpperCase()+' event '+reference.event_index+' · line '+reference.line;
if(reference.type==='occurrence')return 'Message occurrence '+reference.occurrence_index;
if(reference.type==='issue')return reference.source.toUpperCase()+' diagnostic '+reference.issue_index;
if(reference.type==='provider')return reference.provider+' context'+(reference.result_index===undefined?'':' '+reference.result_index);
if(reference.type==='scope')return 'Saved scope';return 'Saved '+(reference.source||'report')+' evidence';
}
function resolveEvidence(path){if(!path)return undefined;let value=state.row?.report;try{for(const key of path.split('/').filter(Boolean))value=value[key];return value;}catch{return undefined;}}
function readableEvidence(value,reference){
 const dl=node('dl','readable-record');const add=(label,text,raw=false)=>{if(text===undefined||text===null||text==='')return;const row=node('div');row.append(node('dt','',label),node('dd',raw?'technical-value':'',String(text)));dl.append(row);};
 if(value===undefined){add('Record','This source was not supplied in the saved report.');return dl;}
 if(reference.type==='event'){
 add('Time · UTC',value.timestamp_utc,true);add('Recorded client',value.client_ip,true);
 if(reference.source==='dns'){add('Activity','DNS name lookup');add('Queried name',value.query,true);add('DNS result',value.rcode_name??value.rcode??'Not supplied');add('How to read it','The name was queried. A later connection or web request is not established by this DNS record alone.');}
 else{add('Request',value.method==='CONNECT'?'Proxy tunnel request':'HTTP '+value.method+' request');add('Destination',value.target,true);add('Recorded result',value.observation==='proxy_denied'?'The proxy classified this request as denied':'HTTP '+value.http_status+' status recorded');add('How to read it',value.observation==='proxy_denied'?'This is a denial classification for this recorded request. Other attempts or routes need their own evidence.':value.method==='CONNECT'?'A tunnel destination is visible. The encrypted URL path and content are not visible.':'A request/status record does not establish a human click, a downloaded file or execution.');}
 const file=state.row.report.evidence[reference.source]?.source_file?.name||reference.source;add('Source',file,true);add('Source line',value.evidence?.line,true);add('Byte range',value.evidence?'['+value.evidence.byte_start+', '+value.evidence.byte_end+')':undefined,true);
 }else if(reference.type==='occurrence'){add('Message value',value.raw||value.normalized,true);add('Indicator type',value.kind,true);add('Source',value.source,true);add('Source line',value.line,true);add('What it shows','This value was extracted from a message. It is not a network activity record.');}
 else if(reference.type==='scope'){for(const [label,v,raw] of [['Start time',value.start||'All supplied timestamps',!!value.start],['End time',value.end||'All supplied timestamps',!!value.end],['Client filter',value.client_ip||'All supplied client addresses',!!value.client_ip]])add(label,v,raw);}
 else if(reference.type==='issue'){add('Source line',value.line,true);add('Source diagnostic',value.message||value.reason||value.code||'Review original diagnostic');}
 else{add('Source',reference.provider||reference.source,true);add('Saved context','This is a saved source record. Review the technical record for its original fields.');}return dl;
}
function showEvidence(reference){
 if(!state.row?.report)return;const value=resolveEvidence(reference.path);IOCUI.write($('evidence-title'),evidenceLabel(reference));$('evidence-indicator').textContent='';$('evidence-location').textContent='Saved JSON reference: '+(reference.path||'');$('evidence-value').textContent=value===undefined?'':JSON.stringify(value,null,2);$('evidence-technical').open=false;
 const facts=node('div');facts.id='evidence-facts';facts.append(readableEvidence(value,reference));$('evidence-readable').replaceChildren(facts);if(!$('evidence-dialog').open)$('evidence-dialog').showModal();
}

$('evidence-close').onclick=()=>{$('evidence-dialog').close();};
function evidenceButtons(target,references,total){
for(const reference of references.slice(0,20)){const button=node('button','evidence-link',evidenceLabel(reference));button.type='button';button.onclick=()=>showEvidence(reference);target.append(button);}
if((total||references.length)>20)target.append(node('small','muted','Reference sample shown. Complete source events and occurrences remain in the saved JSON.'));
}
function jumpToCaseSection(name){
selectReportPanel(name==='gaps'?'interpretation':name,{focus:name!=='gaps',scroll:name!=='gaps'});
if(name==='gaps'){$('coverage-details').open=true;$('coverage-gaps-heading').scrollIntoView({block:'start',behavior:'auto'});$('coverage-gaps-heading').focus({preventScroll:true});}
}
function serviceState(provider){
if(!provider.requested)return 'not requested';
if(!provider.found&&!provider.not_found&&!provider.unresolved)return 'no result entries';
return provider.unresolved?provider.unresolved+' unresolved':'lookup complete';
}
function caseModel(data){
const totals=data.totals,localGaps=data.gaps.filter(item=>!item.code.startsWith('unresolved_')&&!item.code.startsWith('no_results_'));
const requested=data.provider_summary.filter(item=>item.requested),resolved=requested.filter(item=>serviceState(item)==='lookup complete').length;
const urlhaus=serviceState(data.provider_summary[2]),threatfox=serviceState(data.provider_summary[3]);
const abusech=urlhaus===threatfox?(urlhaus==='not requested'?'not requested':'URLhaus + ThreatFox: '+urlhaus):'URLhaus: '+urlhaus+'; ThreatFox: '+threatfox;
return {localGaps,requested,resolved,summary:{local:{indicators:totals.distinct_indicators,matched_in_logs:totals.matched_indicators,events:totals.matched_events,coverage_gaps:localGaps.length},external:{virustotal:serviceState(data.provider_summary[0]),abuseipdb:serviceState(data.provider_summary[1]),abusech:abusech}}};
}
function renderCaseStages(row){
const target=$('case-stages');target.replaceChildren();const data=row.interpretation||row.report?.interpretation;if(!data)return;
const model=caseModel(data),notes=data.totals.message_notes;
for(const [name,status,optional] of [
['01 EXTRACT',notes?'◐ '+notes+' extraction notes':'✓ Extraction recorded',false],
['02 MATCH','✓ Correlation recorded',false],
['03 ENRICH',model.requested.length?(model.resolved===model.requested.length?'✓ ':'◐ ')+model.resolved+' of '+model.requested.length+' services complete':'– Not requested',true],
['04 REPORT','✓ Saved report ready',false]]){
const item=node('li',optional?'optional-stage':'');item.append(node('span','stage-name',name+(optional?' · optional':'')),node('span','stage-state',status));target.append(item);
}
}

function findingCard(item){
const card=node('article','interpretation-card');card.append(node('h3','',item.title+' · '+item.event_count),node('p','',item.statement));
if(item.event_refs.length){const detail=node('details','finding-evidence');detail.append(node('summary','','View evidence · '+item.event_count+' source events'));const links=node('div','evidence-links');evidenceButtons(links,item.event_refs,item.event_count);detail.append(links);card.append(detail);}
if(item.references_truncated)card.append(node('small','muted','Reference sample shown; complete original events remain in saved JSON.'));return card;
}
function renderInterpretation(row){
 const data=interpretation(),target=$('interpretation-content');target.replaceChildren();if(!data){target.append(node('p','muted','No interpretation is available for this report.'));return;}
 const r={...row.report,interpretation:data},m=caseModel(data),readout=explainReport(r),totals=data.totals;
 const shortcuts=node('nav','report-shortcuts');shortcuts.setAttribute('aria-label',IOCUI.t('Investigation shortcuts'));
 for(const [label,count,note,destination] of [['Indicators',totals.distinct_indicators,totals.matched_indicators+' with local matches','indicators'],['Events',totals.matched_events,'Matching source events','timeline'],['Coverage gap',m.localGaps.length,'Local coverage notes','gaps'],['External sources',m.requested.length||'–',m.requested.length?'Services requested':'Not requested','reputation']]){
  const b=node('button','report-shortcut');b.type='button';const text=node('span');text.append(node('strong','',label+' ↗'),node('small','',note));b.append(text,node('span','shortcut-count',count));b.onclick=()=>jumpToCaseSection(destination);shortcuts.append(b);
 }target.append(shortcuts);
 const hero=node('div','case-hero'),summary=node('article','summary-card');summary.append(node('h3','','What we found'),node('h1','case-headline',readout.headline),node('p','',readout.observation));
 const meaning=node('div','readout-answer');meaning.append(node('h3','','What this supports'),node('p','',readout.meaning));if(readout.relationship)meaning.append(node('p','muted relationship-note',readout.relationship));summary.append(meaning);
 if(readout.proof.length){const b=node('button','secondary summary-proof','See evidence behind this conclusion ↗');b.type='button';b.onclick=()=>{const item=data.indicators.find(i=>i.id===readout.primaryIndicatorId);if(item)openIndicator(item,readout.preferredPath);else showEvidence({type:'event',source:readout.preferredPath?.split('/')[2],path:readout.preferredPath});};summary.append(b);}
 const record=node('section','case-record'),bar=node('div','record-card-header');bar.append(node('strong','','CASE RECORD'),node('span','','SAVED EVIDENCE'));record.append(bar);const body=node('div','record-card-body');body.append(node('p','technical-value',row.id),node('h2','','Evidence with a source.'),node('p','','A saved message, its source logs and the scope used for this investigation.'));
 const metadata=node('dl','readable-record');for(const [label,value,raw] of [['Message',row.message_name,true],['Log sources',data.coverage.filter(c=>c.supplied).map(c=>c.source==='proxy'?'Proxy':'DNS').join(' + ')||'Not supplied',true],['Scope',row.report.scope.start||row.report.scope.end||row.report.scope.client_ip?'Filtered time/client scope':'All supplied timestamps',false],['External sharing',m.requested.length?'Services requested':'– Not requested',false]]){const d=node('div');d.append(node('dt','',label),node('dd',raw?'technical-value':'',value));metadata.append(d);}body.append(metadata);const source=node('button','text-button','Review source files ↗');source.type='button';source.onclick=()=>selectReportPanel('sources',{focus:true,scroll:true});body.append(source);const analyst=node('button','secondary analyst-open','Analyst notes & review');analyst.type='button';analyst.onclick=()=>window.AnalystCase.open(row.id);body.append(analyst);const analystStatus=node('p','muted');analystStatus.id='analyst-case-status';analystStatus.hidden=true;body.append(analystStatus);record.append(body);hero.append(summary,record);target.append(hero);
 const follow=node('section','readout-followup');for(const [label,text] of [['What remains unknown',readout.unknown],['Next useful check',readout.next]]){const d=node('div');d.append(node('h3','',label),node('p','',text));follow.append(d);}target.append(follow);
 const local=node('section','local-findings');local.append(node('h2','','Observed locally'),node('p','muted','Events may support more than one indicator. Shared events are counted once in the total.'));
 // Compact preview avoids duplicating the full indicator workspace.
 local.append(indicatorTable(data.indicators.slice(0,5)));
 if(data.indicators.length>5){const b=node('button','secondary','Review all indicators ↗');b.type='button';b.onclick=()=>selectReportPanel('indicators',{focus:true,scroll:true});local.append(b);}target.append(local);
 const coverage=node('details','coverage-details');coverage.id='coverage-details';coverage.append(node('summary','','Source coverage & review notes · '+data.gaps.length));const heading=node('h2','','Coverage gaps and review notes');heading.id='coverage-gaps-heading';heading.tabIndex=-1;coverage.append(heading);
 if(!data.gaps.length)coverage.append(node('p','muted','No additional input diagnostics were recorded. This does not establish complete telemetry coverage.'));
 for(const item of data.gaps){const card=node('article','coverage-note');card.append(node('h3','','○ '+item.title+' · '+item.count),node('p','',item.statement));if(item.refs.length){const refs=node('details');refs.append(node('summary','','Review supporting records'));const links=node('div','evidence-links');evidenceButtons(links,item.refs,item.count);refs.append(links);card.append(refs);}coverage.append(card);}target.append(coverage);
 const external=node('section','case-external');external.append(node('h2','','External · optional'),node('p','','Not part of the local analysis. Provider results are separate context.'));
 for(const provider of data.provider_summary){const line=node('div','provider-state');line.append(node('strong','',provider.provider),node('span','',serviceState(provider)));external.append(line);}const b=node('button','secondary','Review provider results ↗');b.type='button';b.onclick=()=>selectReportPanel('reputation',{focus:true,scroll:true});external.append(b);target.append(external);
 const technical=node('details','case-technical');technical.append(node('summary','','Interpretation policy & limits'),node('p','technical-value',data.policy+' · '+data.basis_report_id),node('p','muted',row.interpretation_origin==='derived_from_saved_report'?'This view is derived from the saved evidence. The original JSON is unchanged; no provider requests were made.':'This interpretation is included in the saved JSON report.'));for(const note of data.notes)technical.append(node('p','muted',note));target.append(technical);
}

function indicatorTable(rows){
 const wrap=node('div','table-wrap');wrap.tabIndex=0;IOCUI.attribute(wrap,'aria-label','Indicator evidence table');const table=node('table'),thead=node('thead'),head=node('tr');for(const label of ['Indicator','Type','Found in','What logs establish','Review'])head.append(node('th','',label));thead.append(head);table.append(thead);const body=node('tbody');
 const r={...state.row.report,interpretation:interpretation()};for(const item of rows){const row=node('tr','indicator-row'),cell=node('td');cell.append(node('bdi','technical-value',compact(item.value,180)));const action=node('td'),button=node('button','secondary indicator-review','Review evidence');button.type='button';IOCUI.attribute(button,'aria-label','Review evidence for '+item.kind+' '+item.value);button.onclick=()=>openIndicator(item);action.append(button);row.append(cell,node('td','technical-value',item.kind.toUpperCase()),node('td','',item.dns_events&&item.proxy_events?'DNS + Proxy':item.dns_events?'DNS':item.proxy_events?'Proxy':'–'),node('td','state',explainIndicator(r,item).label),action);body.append(row);}
 if(!rows.length){const row=node('tr'),cell=node('td','empty','No summarized indicators match this filter.');cell.colSpan=5;row.append(cell);body.append(row);}table.append(body);wrap.append(table);return wrap;
}
function pager(target,page,total,onPage){
 const pages=Math.max(1,Math.ceil(total/50));if(pages<=1)return;const nav=node('nav','pagination');IOCUI.attribute(nav,'aria-label','Result pages');for(const [label,p] of [['Previous page',page-1],['Next page',page+1]]){const b=node('button','secondary',label);b.type='button';b.disabled=p<0||p>=pages;b.onclick=()=>{onPage(p);const next=target.querySelector('.pagination button:not(:disabled)');next?.focus({preventScroll:true});};nav.append(b);}nav.append(node('span','', 'Page '+(page+1)+' of '+pages));target.append(nav);
}
function renderIndicators(){
 const data=interpretation(),target=$('indicator-overview');target.replaceChildren();if(!data)return;const query=$('indicator-search').value.toLowerCase(),filter=$('indicator-filter').value;
 const rows=data.indicators.filter(item=>item.value.toLowerCase().includes(query)&&(filter==='all'||filter==='dns_only'&&item.dns_events>0&&!item.proxy_events||item.local_state===filter));
 const page=Math.min(renderIndicators.page||0,Math.max(0,Math.ceil(rows.length/50)-1));renderIndicators.page=page;
 IOCUI.write($('indicator-count'),rows.length+' displayed of '+data.indicators.length+' summarized rows; '+data.totals.distinct_indicators+' distinct normalized values extracted.'+(data.limits.indicators_truncated?' The table is limited; all original occurrences remain in JSON.':''));
 target.append(indicatorTable(rows.slice(page*50,page*50+50)));pager(target,page,rows.length,p=>{renderIndicators.page=p;renderIndicators();});
}
function openIndicator(item,path){
 const r={...state.row.report,interpretation:interpretation()},explanation=explainIndicator(r,item);const refs=[...item.event_refs,...item.occurrence_refs];
 const selected=refs.find(ref=>ref.path===path)||refs[0];
 showEvidence(selected||{path:'',type:'occurrence'});IOCUI.write($('evidence-title'),'Indicator evidence');$('evidence-indicator').textContent=item.value;
 const target=$('evidence-readable'),intro=node('section','indicator-evidence-summary');intro.append(node('h3','','What this indicator supports'),node('p','',explanation.meaning),node('p','muted',explanation.limit),node('p','muted',item.event_count+' matching events · DNS '+item.dns_events+' · Proxy '+item.proxy_events+' · '+item.occurrence_count+' message occurrences.'));target.prepend(intro);
 const label=node('label','reference-label','Original evidence record'),picker=node('select');picker.id='evidence-picker';label.htmlFor=picker.id;
 for(const ref of refs){const o=node('option','',evidenceLabel(ref));o.value=ref.path;picker.append(o);}picker.value=selected?.path||'';picker.disabled=!refs.length;
 picker.onchange=()=>{const ref=refs.find(ref=>ref.path===picker.value);if(!ref)return;const value=resolveEvidence(ref.path);$('evidence-facts').replaceChildren(readableEvidence(value,ref));$('evidence-location').textContent='Saved JSON reference: '+ref.path;$('evidence-value').textContent=value===undefined?'':JSON.stringify(value,null,2);$('evidence-technical').open=false;};
 intro.after(label,picker);const references=node('p','muted',item.event_count>item.event_refs.length||item.occurrence_refs_truncated?'References are sampled. Complete source records remain in Saved JSON.':'Choose a saved message occurrence or log record. No provider requests are made.');picker.after(references);
 const context=node('details','provider-notes');context.append(node('summary','','Linked external context · optional'));for(const provider of interpretation().provider_summary){const results=item.provider_refs.filter(ref=>ref.provider===provider.provider);const line=node('p','',provider.provider+': '+(results.length?results.map(ref=>ref.status.replaceAll('_',' ')).join(' · '):provider.requested?'No linked result (not selected or not eligible)':'Not requested'));context.append(line);if(results.length){const b=node('button','secondary','Review provider results ↗');b.onclick=()=>{$('evidence-dialog').close();selectReportPanel('reputation',{focus:true,scroll:true});};context.append(b);}}
 target.append(context);if(item.excluded_header_count)target.append(node('p','muted','Excluded header occurrences: '+item.excluded_header_count));
}

$('indicator-search').oninput=$('indicator-filter').onchange=()=>{renderIndicators.page=0;renderIndicators();};

// Theme and time are local presentation preferences, never evidence timestamps.
$('header-report-nav').append(document.querySelector('.report-groups'));
for(const element of document.querySelectorAll('pre'))element.dir='ltr';
$('saved-json-open').onclick=()=>{$('saved-json-dialog').showModal();};
function syncTheme(){const dark=document.documentElement.dataset.theme==='dark';for(const button of document.querySelectorAll('[data-theme-toggle]')){button.setAttribute('aria-pressed',String(dark));IOCUI.write(button,dark?'Light mode':'Dark mode');IOCUI.attribute(button,'aria-label',dark?'Light mode':'Dark mode');}}
for(const button of document.querySelectorAll('[data-theme-toggle]'))button.onclick=()=>{const theme=document.documentElement.dataset.theme==='dark'?'light':'dark';document.documentElement.dataset.theme=theme;try{localStorage.setItem('ioc-theme',theme);}catch{}syncTheme();};
const themeQuery=window.matchMedia?.('(prefers-color-scheme: dark)');themeQuery?.addEventListener?.('change',event=>{let saved=null;try{saved=localStorage.getItem('ioc-theme');}catch{}if(saved!=='light'&&saved!=='dark'){document.documentElement.dataset.theme=event.matches?'dark':'light';syncTheme();}});
function updateClock(){if(document.hidden)return;const now=new Date();IOCUI.write($('utc-clock'),'UTC '+now.toISOString().slice(11,19));$('utc-clock').dateTime=now.toISOString();}
syncTheme();updateClock();setInterval(updateClock,1000);

IOCUI.mount(document.body);

// Explicit request bridge for the analyst-record module.
window.IOCAppAPI=api;

// Reflect only a confirmed, current-session save; match by ID, never filename.
window.addEventListener('ioc-analyst-note-saved',event=>{
    if(!state.user)return;
    const row=state.jobs.find(item=>item.id===event.detail?.job_id);
    if(row){row.has_analyst_note=true;renderHistory();}refresh();
});

window.addEventListener('ioc-case-profile-saved',()=>{if(state.user)refresh();});

// Explicit bridge: comparison references always open their own saved version first.
window.IOCCompareBridge={async openRecord(id,reference){await openReport(id);if(state.user&&state.selected===id&&state.row?.id===id&&state.row.report){if(reference)showEvidence(reference);}},current:()=>state.selected};
// Log format selection: the mapping box is sent only for the custom format.
for(const select of document.querySelectorAll('[data-mapping-target]')){const sync=()=>{const field=document.getElementById(select.dataset.mappingTarget);const custom=select.value==='mapped';field.hidden=!custom;field.querySelector('textarea').disabled=!custom;};select.addEventListener('change',sync);sync();}
