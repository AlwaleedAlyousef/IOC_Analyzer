const {JSDOM}=require('jsdom');
const fs=require('fs');const assert=require('assert/strict');
const root=require('path').resolve(__dirname,'..')+'/';
(async()=>{
 const dom=new JSDOM(fs.readFileSync(root+'web/index.html','utf8'),{url:'http://localhost/',runScripts:'outside-only'});
 const w=dom.window,d=w.document;w.setInterval=()=>0;w.setTimeout=()=>0;
 w.fetch=async url=>{
  if(url==='/api/me')return {ok:false,status:401,json:async()=>({detail:'Sign in required'})};
  if(url==='/api/registration')return {ok:true,status:200,json:async()=>({registration_open:true})};
  throw Error('Unexpected request '+url);
 };
 for(const f of ['locale-resources.js','locale.js','readout.js'])w.eval(fs.readFileSync(root+'web/static/'+f,'utf8'));w.eval(fs.readFileSync(root+'web/static/workspace.js','utf8'));
 for(let i=0;i<20;i++)await Promise.resolve();await new Promise(r=>setImmediate(r));
 for(const lane of ['dns','proxy']){
  const select=d.querySelector(`select[name="${lane}_format"]`),label=d.getElementById(lane+'-mapping'),box=d.querySelector(`textarea[name="${lane}_mapping"]`);
  assert.ok(select&&label&&box,lane+' format controls exist');
  assert.deepEqual([...select.options].map(o=>o.value).slice(1),['ecs-jsonl','splunk-cim-csv','mapped'],lane+' format choices');
  assert.equal(select.value,select.options[0].value,'native format is the default');
  assert.ok(label.hidden&&box.disabled,'mapping is hidden and not submitted by default');
  for(const [value,shown] of [['mapped',true],['ecs-jsonl',false],['mapped',true],['splunk-cim-csv',false]]){
   select.value=value;select.dispatchEvent(new w.Event('change'));
   assert.equal(label.hidden,!shown,lane+' '+value+' mapping visibility');assert.equal(box.disabled,!shown,lane+' '+value+' mapping submission');
  }
  const form=new w.FormData(select.form);assert.equal(form.has(lane+'_mapping'),false,'a disabled mapping is not sent');
 }
 dom.window.close();
 console.log('PASS: log format choices default to native files and the mapping box is shown and sent only for a custom mapping.');
})().catch(error=>{console.error(error);process.exit(1);});
