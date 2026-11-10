const {JSDOM}=require('jsdom'),fs=require('fs'),path=require('path'),assert=require('assert/strict');
const root=path.resolve(__dirname,'..'),tick=async()=>{for(let i=0;i<50;i++)await Promise.resolve();};
(async()=>{for(const language of ['en','ar']){
 const dom=new JSDOM(fs.readFileSync(path.join(root,'web/index.html'),'utf8'),{url:'http://localhost/',runScripts:'outside-only'}),w=dom.window,d=w.document,$=id=>d.getElementById(id);w.setInterval=()=>0;w.localStorage.setItem('ioc-language',language);
 const rootId='11111111-0000-4000-8000-000000000000',childId='22222222-0000-4000-8000-000000000000';
 const first={id:childId,case_id:rootId,case_title:'<img src=x> قضية',message_name:'same.txt',status:'completed_with_issues',review_status:'in_review',created:'2026-11-09T12:00:00Z',parent_id:rootId,version_count:3,ancestry_available:true,has_analyst_note:false,case_has_analyst_note:true};
 const second={...first,id:rootId,parent_id:null,has_analyst_note:true};let delayed=null,fail=false;const requests=[];
 const envelope=items=>({items,counts:{total_versions:130,matching_cases:110,matching_versions:125,annotated_versions:7},next_cursor:'older-page'});
 w.fetch=async(url,options={})=>{requests.push(url);if(url==='/api/me')return {ok:true,json:async()=>({username:'analyst'})};if(url==='/api/privacy')return {ok:true,json:async()=>({external_enrichment_enabled:false})};if(url.startsWith('/api/history?')){
  const p=new URL(url,'http://localhost').searchParams;if(p.get('q')==='slow')return new Promise(resolve=>delayed=()=>resolve({ok:true,json:async()=>envelope([first])}));
  if(fail)return {ok:false,status:503,json:async()=>({detail:'Temporary history error'})};
  const data=p.get('q')==='missing'?envelope([]):p.has('cursor')?{...envelope([second]),next_cursor:null}:p.has('case_id')?{...envelope([first,second]),next_cursor:null}:envelope([first]);
  return {ok:true,json:async()=>data};
 }throw Error('Unexpected '+url);};
 for(const file of ['locale-resources.js','locale.js','readout.js'])w.eval(fs.readFileSync(path.join(root,'web/static',file),'utf8'));
 // Explicit test bridge only; production code keeps its lexical session private.
 w.eval(fs.readFileSync(path.join(root,'web/static/workspace.js'),'utf8')+';window.historyQA={clear:clearSession,refresh,reset:resetHistoryPage};');await tick();
 assert.equal(d.querySelectorAll('#history-body tr').length,1);assert.ok($('history-stats').textContent.includes('125'));assert.ok($('history-body').textContent.includes(first.case_title));assert.equal($('history-body').querySelector('img'),null);assert.equal(d.querySelector('#history-body time').dir,'ltr');
 assert.equal(d.querySelector('#history-body .badge').textContent,language==='ar'?'مكتمل مع ملاحظات':'Completed with issues');assert.ok($('history-body').textContent.includes(language==='ar'?'ملاحظات على إصدارات أخرى':'Notes on other versions'));
 $('history-next').click();await tick();assert.ok($('history-body').textContent.includes('11111111'));assert.equal($('history-next').disabled,true);assert.equal($('history-prev').disabled,false);
 $('history-prev').click();await tick();assert.ok($('history-body').textContent.includes('22222222'));assert.equal($('history-prev').disabled,true);
 d.querySelector('[data-history-focus^="versions-"]').click();await tick();assert.ok(requests.at(-1).includes('case_id='+rootId));assert.equal($('history-group').checked,false);assert.equal($('history-group').disabled,true);assert.equal(d.querySelectorAll('#history-body tr').length,2);assert.equal(d.querySelectorAll('#history-body .analyst-note-tag').length,1);
 $('history-clear-case').click();await tick();assert.equal($('history-group').disabled,false);assert.equal($('history-group').checked,true);
 $('review-filter').value='closed';$('review-filter').onchange();await tick();assert.ok(requests.at(-1).includes('review=closed'));assert.ok(!requests.at(-1).includes('cursor='));
 $('note-filter').value='yes';$('note-filter').onchange();await tick();assert.ok(requests.at(-1).includes('notes=yes'));
 const before=requests.length;w.IOCUI.setLanguage(language==='en'?'ar':'en');assert.equal(requests.length,before);assert.equal($('review-filter').value,'closed');assert.equal(d.querySelector('.case-history-title').textContent,first.case_title);
 // Ordinary auto-refresh preserves focused row actions and does not touch evidence.
 const button=d.querySelector('[data-history-focus^="review-"]');button.focus();await w.historyQA.refresh({silent:true});assert.equal(d.activeElement,button);
 $('search').value='slow';const pending=w.historyQA.reset();await tick();assert.ok(delayed);$('search').value='missing';await w.historyQA.reset();delayed();await pending;assert.equal(d.querySelectorAll('#history-body tr').length,0);assert.equal($('history-empty').hidden,false);
 fail=true;await w.historyQA.refresh();assert.equal($('history-error').hidden,false);assert.equal($('history-next').disabled,true);fail=false;
 $('search').value='slow';const late=w.historyQA.reset();await tick();w.historyQA.clear();delayed();await late;assert.equal($('workspace').hidden,true);assert.equal($('history-body').textContent,'');assert.equal($('history-stats').textContent,'');
 dom.window.close();
}console.log('PASS: bilingual history, full-result counts, grouping, direct-version badges, safe titles, cursor navigation, filter resets, stale response/logout isolation, error recovery and focus.');})().catch(e=>{console.error(e);process.exit(1)});
