const {JSDOM}=require('jsdom');
const fs=require('fs');const assert=require('assert/strict');
const root=require('path').resolve(__dirname,'..')+'/';
async function check(registration){
 const dom=new JSDOM(fs.readFileSync(root+'web/index.html','utf8'),{url:'http://localhost/',runScripts:'outside-only'});
 const w=dom.window,d=w.document,requests=[];w.setInterval=()=>0;w.setTimeout=()=>0;
 w.fetch=async url=>{
  requests.push(url);
  if(url==='/api/me')return {ok:false,status:401,json:async()=>({detail:'Sign in required'})};
  if(url==='/api/registration'){
   if(registration==='error')return {ok:false,status:500,json:async()=>({detail:'Unavailable'})};
   return {ok:true,status:200,json:async()=>({registration_open:registration})};
  }
  throw Error('Unexpected request '+url);
 };
 for(const f of ['locale-resources.js','locale.js','readout.js'])w.eval(fs.readFileSync(root+'web/static/'+f,'utf8'));w.eval(fs.readFileSync(root+'web/static/workspace.js','utf8'));
 for(let i=0;i<20;i++)await Promise.resolve();await new Promise(r=>setImmediate(r));
 assert.equal(d.querySelector('#auth-view').hidden,false);
 assert.ok(requests.includes('/api/registration'));
 const hidden=d.querySelector('.auth-switch').hidden;
 dom.window.close();
 return hidden;
}
(async()=>{
 assert.equal(await check(false),true,'closed registration hides the create-account switch');
 assert.equal(await check(true),false,'open registration keeps the switch');
 assert.equal(await check('error'),false,'a failed policy request leaves sign-in usable and the server still enforces the policy');
 console.log('PASS: registration switch follows the deployment policy and failures stay on the server-enforced default.');
})();
