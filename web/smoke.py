"""Run against the local Docker deployment; creates two test accounts and one job."""
import http.cookiejar,json,time,uuid,urllib.request,urllib.error

def client():return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def call(c,path,data=None,kind='application/json'):
    req=urllib.request.Request('http://127.0.0.1:8000'+path,data=data,headers={'Content-Type':kind,'X-IOC-Client':'web'})
    with c.open(req,timeout=20) as r:return json.load(r)
a,b=client(),client()
for c in (a,b):
    call(c,'/api/auth/register',json.dumps({'username':'test-'+uuid.uuid4().hex,'password':uuid.uuid4().hex}).encode())
assert call(a,'/api/me')['username'].startswith('test-')
assert call(a,'/api/privacy')['default_mode']=='local'
for asset in ('workspace.js','workspace.css'):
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
new=call(a,'/api/jobs/'+job+'/rerun',b'{}')
assert new['parent_id']==job and new['id']!=job
assert call(a,'/api/jobs/'+job)['report']==row['report']
call(a,'/api/logout',b'{}')
try:
    call(a,'/api/jobs/'+job)
    raise AssertionError('Logged-out read was allowed')
except urllib.error.HTTPError as exc:assert exc.code==401
print('PASS: registration, session identity, workspace assets, local preview, selection validation, upload, background processing, saved report, owner isolation, PDF, sharing policy, owner-scoped audit, version links, logout')
