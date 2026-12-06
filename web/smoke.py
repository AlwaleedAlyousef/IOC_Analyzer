"""Run against the local Docker deployment; creates two test accounts and one job."""
import http.cookiejar,json,time,uuid,urllib.request,urllib.error
from provision import create_test_account

def client():return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def call(c,path,data=None,kind='application/json'):
    req=urllib.request.Request('http://127.0.0.1:8000'+path,data=data,headers={'Content-Type':kind,'X-IOC-Client':'web'})
    with c.open(req,timeout=20) as r:return json.load(r)
a,b=client(),client()
# Accounts are created by the administrator command, so smoke works with closed registration.
for c in (a,b):
    username,password=create_test_account('test')
    call(c,'/api/auth/login',json.dumps({'username':username,'password':password}).encode())
assert call(a,'/api/me')['username'].startswith('test-')
assert call(a,'/api/privacy')['default_mode']=='local'
for asset in ('workspace.js','workspace.css','locale.js','locale-resources.js','readout.js','case-workflow.js','fonts/ibm-plex-sans-arabic-400.woff2'):
    with a.open('http://127.0.0.1:8000/static/'+asset) as response:
        assert response.status==200 and response.read()
boundary=uuid.uuid4().hex
parts=[]
for field,name,content in [('message','message.txt',b'portal.example'),('dns','dns.jsonl',b'{"ts":1,"uid":"a","id.orig_h":"192.0.2.1","query":"portal.example"}\n')]:
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"; filename="{name}"\r\nContent-Type: text/plain\r\n\r\n'.encode()+content+b'\r\n')
data=b''.join(parts)+f'--{boundary}--\r\n'.encode()
preview=call(a,'/api/preview',data,'multipart/form-data; boundary='+boundary)
assert any(i['kind']=='domain' and i['indicator']=='portal.example' for i in preview['candidates'])
closing=f'--{boundary}--\r\n'.encode()
extra=(f'--{boundary}\r\nContent-Disposition: form-data; name="reputation"\r\n\r\ntrue\r\n'
       f'--{boundary}\r\nContent-Disposition: form-data; name="reputation_selection"\r\n\r\n["forged"]\r\n').encode()
try:
    call(a,'/api/jobs',data[:-len(closing)]+extra+closing,'multipart/form-data; boundary='+boundary)
    raise AssertionError('Forged indicator selection allowed')
except urllib.error.HTTPError as exc:assert exc.code==400
job=call(a,'/api/jobs',data,'multipart/form-data; boundary='+boundary)['id']
try:
    call(b,'/api/jobs/'+job)
    raise AssertionError('Cross-user read was allowed')
except urllib.error.HTTPError as exc:assert exc.code==404
assert all(row['id']!=job for row in call(b,'/api/jobs'))
for _ in range(30):
    row=call(a,'/api/jobs/'+job)
    if row['status'] not in ('queued','processing'):break
    time.sleep(1)
assert row['status']=='completed',row
assert row['report']['summary']['matched_events']==1
assert row['interpretation_origin']=='saved'
assert row['interpretation']==row['report']['interpretation']
assert row['interpretation']['totals']['matched_events']==1
assert row['interpretation']['basis_report_id']==row['report']['report_id']
assert row['report']['reputation']['requested'] is False
assert row['report']['privacy']['requested_services']==[]
assert row['report']['privacy']['audit_events']==[]
assert call(a,'/api/jobs/'+job+'/sharing')['events']==[]
try:
    call(b,'/api/jobs/'+job+'/sharing')
    raise AssertionError('Cross-user sharing audit was allowed')
except urllib.error.HTTPError as exc:assert exc.code==404
pdf_url='http://127.0.0.1:8000/api/jobs/'+job+'/pdf'
with a.open(urllib.request.Request(pdf_url)) as response: assert response.read().startswith(b'%PDF-')
try:
    call(b,'/api/jobs/'+job+'/rerun',b'{}')
    raise AssertionError('Cross-user rerun allowed')
except urllib.error.HTTPError as exc: assert exc.code==404
try:
    # A fresh Request prevents cookies from the first opener leaking into this check.
    with b.open(urllib.request.Request(pdf_url)) as response:
        response.read()
    raise AssertionError('Cross-user PDF allowed')
except urllib.error.HTTPError as exc: assert exc.code==404
# Manual analyst records stay separate from the immutable saved investigation.
case_path='/api/jobs/'+job+'/case'
profile=call(a,case_path)['profile']
assert profile['root_job_id']==job and profile['revision']==0
change=urllib.request.Request('http://127.0.0.1:8000'+case_path,data=json.dumps({'revision':0,'title':'Smoke review','review_status':'in_review'}).encode(),headers={'Content-Type':'application/json','X-IOC-Client':'web'},method='PATCH')
with a.open(change) as response:assert json.load(response)['revision']==1
assert next(item for item in call(a,'/api/jobs') if item['id']==job)['has_analyst_note'] is False
entry={'entry_id':str(uuid.uuid4()),'kind':'assessment','body':'Manual smoke assessment; no automatic verdict.'}
for _ in range(2):assert call(a,case_path+'/entries',json.dumps(entry).encode())['id']==entry['entry_id']
assert sum(item['id']==entry['entry_id'] for item in call(a,case_path)['entries'])==1
assert next(item for item in call(a,'/api/jobs') if item['id']==job)['has_analyst_note'] is True
for path,payload,method in [(case_path,None,'GET'),(case_path,json.dumps({'revision':1,'title':'forged'}).encode(),'PATCH'),(case_path+'/entries',json.dumps({**entry,'entry_id':str(uuid.uuid4())}).encode(),'POST')]:
    try:
        request=urllib.request.Request('http://127.0.0.1:8000'+path,data=payload,headers={'Content-Type':'application/json','X-IOC-Client':'web'},method=method)
        with b.open(request):pass
        raise AssertionError('Cross-user analyst records were allowed')
    except urllib.error.HTTPError as error:assert error.code==404
assert call(a,'/api/jobs/'+job)['report']==row['report']
new=call(a,'/api/jobs/'+job+'/rerun',b'{}')
assert new['parent_id']==job and new['id']!=job
assert next(item for item in call(a,'/api/jobs') if item['id']==new['id'])['has_analyst_note'] is False
linked_case=call(a,'/api/jobs/'+new['id']+'/case')
assert linked_case['profile']['root_job_id']==job and linked_case['profile']['title']=='Smoke review'
assert any(item['id']==entry['entry_id'] and item['job_id']==job for item in linked_case['entries'])
assert call(a,'/api/jobs/'+job)['report']==row['report']
# Read-only case history: title, shared review and direct-version notes stay distinct.
history=call(a,'/api/history?q=Smoke%20review')
case=next(item for item in history['items'] if item['case_id']==job)
assert case['case_title']=='Smoke review' and case['review_status']=='in_review'
assert case['version_count']==2 and case['case_has_analyst_note'] is True
versions=call(a,'/api/history?grouped=false&case_id='+job)['items']
assert {item['id'] for item in versions}=={job,new['id']}
assert next(item for item in versions if item['id']==job)['has_analyst_note'] is True
assert next(item for item in versions if item['id']==new['id'])['has_analyst_note'] is False
assert all(item['case_id']!=job for item in call(b,'/api/history')['items'])
assert call(b,'/api/history?case_id='+job)['items']==[]
assert call(a,'/api/jobs/'+job)['report']==row['report']
# Snapshot comparison never starts reanalysis or changes either saved report.
for _ in range(100):
    child=call(a,'/api/jobs/'+new['id'])
    if child['report'] is not None:break
    if child['status']=='failed':raise AssertionError('Comparison smoke reanalysis failed')
    time.sleep(0.1)
else:raise AssertionError('Timed out waiting for the comparison smoke report')
comparison_path='/api/jobs/'+new['id']+'/comparison'
comparison=call(a,comparison_path)
assert comparison['baseline']['id']==job and comparison['selected']['id']==new['id']
assert comparison['context']=='same' and comparison['indicators']['total_rows']==0 and comparison['events']['total_rows']==0
try:
    call(b,comparison_path)
    raise AssertionError('Cross-owner comparison was allowed')
except urllib.error.HTTPError as error:assert error.code==404
assert call(a,'/api/jobs/'+job)['report']==row['report']
assert call(a,'/api/jobs/'+new['id'])['report']==child['report']
call(a,'/api/logout',b'{}')
try:
    call(a,'/api/jobs/'+job)
    raise AssertionError('Logged-out read was allowed')
except urllib.error.HTTPError as exc:assert exc.code==401
print('PASS: registration, session identity, workspace assets, local preview, selection validation, upload, background processing, saved report, owner isolation, PDF, sharing policy, owner-scoped audit, saved interpretation, analyst records, analyst note tags, paged case history, saved-version comparison, version links, logout')
