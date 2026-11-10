const {JSDOM}=require('jsdom'),fs=require('fs'),path=require('path'),assert=require('assert/strict');
const root=path.resolve(__dirname,'..');
(async()=>{
for(const language of ['ar','en']){
 const dom=new JSDOM(fs.readFileSync(path.join(root,'web/index.html'),'utf8'),{url:'http://localhost/',runScripts:'outside-only'}),w=dom.window,d=w.document;w.setInterval=()=>0;w.setTimeout=()=>0;w.localStorage.setItem('ioc-language',language);
 const rows=[{id:'11111111-0000-4000-8000-000000000000',message_name:'same-message.txt',status:'completed',created:'2026-11-08T17:32:53Z',has_analyst_note:true},{id:'22222222-0000-4000-8000-000000000000',message_name:'same-message.txt',status:'completed_with_issues',created:'2026-11-08T16:54:25Z',has_analyst_note:false}];
 w.fetch=async url=>({ok:true,status:200,json:async()=>url==='/api/me'?{username:'analyst'}:url==='/api/privacy'?{external_enrichment_enabled:false}:url.startsWith('/api/history?')?{items:rows,counts:{total_versions:2,matching_cases:2,matching_versions:2,annotated_versions:rows.filter(r=>r.has_analyst_note).length},next_cursor:null}:[]});
 for(const file of ['locale-resources.js','locale.js','readout.js'])w.eval(fs.readFileSync(path.join(root,'web/static',file),'utf8'));
 w.eval(fs.readFileSync(path.join(root,'web/static/workspace.js'),'utf8')+`;window.testHistory=values=>{state.jobs=values;renderHistory();};`);
 for(let i=0;i<30;i++)await Promise.resolve();
 const trs=d.querySelectorAll('#history-body tr');assert.equal(trs.length,2);assert.equal(trs[0].querySelectorAll('.analyst-note-tag').length,1);assert.equal(trs[1].querySelectorAll('.analyst-note-tag').length,0);assert.ok(trs[0].textContent.includes('11111111'));assert.ok(trs[1].textContent.includes('22222222'));
 assert.equal(trs[0].querySelector('.badge').textContent,language==='ar'?'مكتمل':'Completed');assert.equal(trs[1].querySelector('.badge').textContent,language==='ar'?'مكتمل مع ملاحظات':'Completed with issues');
 assert.equal(trs[0].querySelector('.analyst-note-tag').textContent,language==='ar'?'✎ ملاحظة محلل':'✎ Analyst note');
 w.IOCUI.setLanguage(language==='ar'?'en':'ar');assert.equal(d.querySelectorAll('.analyst-note-tag').length,1);assert.equal(d.querySelector('.message-cell strong').textContent,'same-message.txt');
 rows.forEach(row=>row.has_analyst_note=false);w.testHistory(rows);assert.equal(d.querySelectorAll('.analyst-note-tag').length,0);rows[1].has_analyst_note=true;w.dispatchEvent(new w.CustomEvent('ioc-analyst-note-saved',{detail:{job_id:rows[1].id}}));for(let i=0;i<30;i++)await Promise.resolve();const updated=d.querySelectorAll('#history-body tr');assert.equal(updated[0].querySelector('.analyst-note-tag'),null);assert.ok(updated[1].querySelector('.analyst-note-tag'));w.dispatchEvent(new w.CustomEvent('ioc-analyst-note-saved',{detail:{job_id:'not-owned-or-listed'}}));for(let i=0;i<30;i++)await Promise.resolve();assert.equal(d.querySelectorAll('.analyst-note-tag').length,1);dom.window.close();
}
console.log('PASS: direct-version analyst-note tags, identical filenames, unchanged processing labels, no false tag for technical issues and bilingual switching.');
})().catch(e=>{console.error(e);process.exit(1)});
