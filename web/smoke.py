"""Run against the local Docker deployment; creates two test accounts and one job."""
import http.cookiejar,json,time,uuid,urllib.request,urllib.error

def client():return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def call(c,path,data=None,kind='application/json'):
    req=urllib.request.Request('http://127.0.0.1:8000'+path,data=data,headers={'Content-Type':kind,'X-IOC-Client':'web'})
    with c.open(req,timeout=20) as r:return json.load(r)
a,b=client(),client()
for c in (a,b):
    call(c,'/api/auth/register',json.dumps({'username':'test-'+uuid.uuid4().hex,'password':uuid.uuid4().hex}).encode())
boundary=uuid.uuid4().hex
parts=[]
for field,name,content in [('message','message.txt',b'portal.example'),('dns','dns.jsonl',b'{"ts":1,"uid":"a","id.orig_h":"192.0.2.1","query":"portal.example"}\n')]:
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"; filename="{name}"\r\nContent-Type: text/plain\r\n\r\n'.encode()+content+b'\r\n')
data=b''.join(parts)+f'--{boundary}--\r\n'.encode()
job=call(a,'/api/jobs',data,'multipart/form-data; boundary='+boundary)['id']
try:
    call(b,'/api/jobs/'+job)
    raise AssertionError('Cross-user read was allowed')
except urllib.error.HTTPError as exc:assert exc.code==404
assert all(row['id']!=job for row in call(b,'/api/jobs'))
for _ in range(30):
    row=call(a,'/api/jobs/'+job)
    if row['status']!='queued':break
    time.sleep(1)
assert row['status']=='completed',row
assert row['report']['summary']['matched_events']==1
call(a,'/api/logout',b'{}')
try:
    call(a,'/api/jobs/'+job)
    raise AssertionError('Logged-out read was allowed')
except urllib.error.HTTPError as exc:assert exc.code==401
print('PASS: registration, session, upload, background processing, saved report, owner isolation, logout')
