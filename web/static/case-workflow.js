/* Analyst drafts stay in memory only; server records are append-only and owner-scoped. */
(() => {
'use strict';
const el=id=>document.getElementById(id),ui=window.IOCUI;
const statusNames={unreviewed:'Unreviewed',in_review:'In review',closed:'Closed'};
let epoch=0,job=null,profile=null,cursor=null,busy=false,draft=null;
const seen=new Set();
function entryID(){if(crypto.randomUUID)return crypto.randomUUID();const bytes=crypto.getRandomValues(new Uint8Array(16));bytes[6]=(bytes[6]&15)|64;bytes[8]=(bytes[8]&63)|128;return [...bytes].map(value=>value.toString(16).padStart(2,'0')).join('').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/,'$1-$2-$3-$4-$5');}
const text=(tag,value,raw=false)=>{const n=document.createElement(tag);if(raw){n.textContent=value;n.dataset.original='true';n.dir='auto';}else ui.write(n,value);return n;};
function error(message){ui.write(el('analyst-error'),message||'');}
function setBusy(value){busy=value;el('analyst-profile-fields').disabled=value||!profile;el('analyst-entry-fields').disabled=value||!profile;el('analyst-reload').disabled=value;el('analyst-more').disabled=value;}
function active(token,id){return token===epoch&&job===id;}
function showStatus(){const target=el('analyst-case-status');if(!target||!profile)return;target.replaceChildren(text('strong',profile.title,true),document.createElement('br'),text('span','Review status'),document.createTextNode(': '),text('span',statusNames[profile.review_status]));target.hidden=false;}
function acceptProfile(value){profile=value;el('analyst-root').textContent=value.root_job_id;el('analyst-case-title').value=value.title;el('analyst-review-status').value=value.review_status;showStatus();}
function appendRows(rows){
 for(const item of rows){if(seen.has(item.id))continue;seen.add(item.id);const card=document.createElement('article');card.className='analyst-entry';
  card.append(text('h4',item.kind==='note'?'Case note':item.kind==='assessment'?'Assessment of this version':'Case review updated'));
  const meta=document.createElement('p');meta.className='analyst-entry-meta';meta.append(text('span','Author'),document.createTextNode(': '),text('bdi',item.author_name,true),document.createTextNode(' · '));const when=text('time',item.created,true);when.dir='ltr';when.dateTime=item.created;when.className='technical-value';meta.append(when);card.append(meta);
  const version=text('p',item.job_id,true);version.className='technical-value';card.append(text('small','Investigation version'),version);
  if(item.body){const body=text('p',item.body,true);body.className='analyst-body';card.append(body);}
  for(const [key,change] of Object.entries(item.changes||{})){
   const row=document.createElement('p');row.append(text('strong',key==='title'?'Case title':'Review status'),document.createTextNode(': '),text('span','Previously'),document.createTextNode(' '),text('bdi',key==='title'?change.before:statusNames[change.before],key==='title'),document.createTextNode(' → '),text('span','Now'),document.createTextNode(' '),text('bdi',key==='title'?change.after:statusNames[change.after],key==='title'));card.append(row);
  }
  el('analyst-history').append(card);
 }
 if(!seen.size)el('analyst-history').append(text('p','No analyst records yet. Saved evidence is unchanged.'));
}
async function load(older=false,preserveForm=false){
 if(!job||busy)return;const token=epoch,id=job;error('');setBusy(true);ui.write(el('analyst-loading'),'Loading analyst workspace…');
 try{const value=await window.IOCAppAPI('/api/jobs/'+id+'/case'+(older&&cursor?'?before='+cursor:''));if(!active(token,id))return;
  if(!older){if(!preserveForm)acceptProfile(value.profile);seen.clear();el('analyst-history').replaceChildren();}appendRows(value.entries);cursor=value.next_before;el('analyst-more').hidden=!cursor;
 }catch(e){if(active(token,id))error(e.message);}
 finally{if(active(token,id)){setBusy(false);ui.write(el('analyst-loading'),'');}}
}
function reset(){epoch++;job=null;profile=null;cursor=null;draft=null;seen.clear();busy=false;el('analyst-case-title').value='';el('analyst-entry-body').value='';el('analyst-entry-kind').value='note';el('analyst-review-status').value='unreviewed';el('analyst-history').replaceChildren();el('analyst-version').textContent='';el('analyst-root').textContent='';el('analyst-more').hidden=true;error('');ui.write(el('analyst-loading'),'');if(el('analyst-dialog').open)el('analyst-dialog').close();setBusy(false);}
async function open(id){
 if(job!==id){reset();job=id;}
 el('analyst-version').textContent=id;if(!el('analyst-dialog').open)el('analyst-dialog').showModal();await load(false,!!profile);
}
el('analyst-close').onclick=()=>el('analyst-dialog').close();

el('analyst-reload').onclick=()=>load();el('analyst-more').onclick=()=>load(true);
el('analyst-profile-form').onsubmit=async event=>{
 event.preventDefault();if(!profile||busy)return;const token=epoch,id=job,change={revision:profile.revision,title:el('analyst-case-title').value.trim(),review_status:el('analyst-review-status').value};error('');setBusy(true);
 try{const result=await window.IOCAppAPI('/api/jobs/'+id+'/case',{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify(change)});if(!active(token,id))return;acceptProfile(result);window.dispatchEvent(new CustomEvent('ioc-case-profile-saved'));setBusy(false);await load();}
 catch(e){if(active(token,id))error(e.message);}finally{if(active(token,id))setBusy(false);}
};
el('analyst-entry-form').onsubmit=async event=>{
 event.preventDefault();if(!profile||busy)return;const token=epoch,id=job,body=el('analyst-entry-body').value,kind=el('analyst-entry-kind').value;if(!body.trim()){error('Write a note or assessment before saving.');return;}
 const key=id+'\n'+kind+'\n'+body;if(!draft||draft.key!==key)draft={key,id:entryID()};setBusy(true);error('');
 try{const saved=await window.IOCAppAPI('/api/jobs/'+id+'/case/entries',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({entry_id:draft.id,kind,body})});if(!active(token,id))return;window.dispatchEvent(new CustomEvent('ioc-analyst-note-saved',{detail:{job_id:saved.job_id}}));el('analyst-entry-body').value='';draft=null;setBusy(false);await load(false,true);}
 catch(e){if(active(token,id))error(e.message);}finally{if(active(token,id))setBusy(false);}
};
window.AnalystCase={open,reset};ui.mount(el('analyst-dialog'));
})();
