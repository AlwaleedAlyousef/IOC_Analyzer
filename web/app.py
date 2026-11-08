import hashlib
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4, UUID
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import FastAPI, Request, HTTPException, UploadFile, File, Form
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb
from .db import connect, initialize

hasher = PasswordHasher()

@asynccontextmanager
async def lifespan(app):
    initialize()
    yield

app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None)

@app.middleware('http')
async def security(request, call_next):
    if request.method not in ('GET','HEAD','OPTIONS'):
        if request.headers.get('x-ioc-client') != 'web':
            return JSONResponse({'detail':'Missing request protection header'},status_code=403)
    response = await call_next(request)
    response.headers['Cache-Control']='no-store'
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
    return response

def owner(request):
    token=hashlib.sha256(request.cookies.get('session','').encode()).hexdigest()
    with connect() as db:
        row=db.execute('SELECT owner FROM sessions WHERE token=%s AND expires>now()', (token,)).fetchone()
    if not row: raise HTTPException(401,'Sign in required')
    return row['owner']

@app.get('/',response_class=HTMLResponse)
def home():
    return (Path(__file__).parent / 'index.html').read_text(encoding='utf-8')

@app.post('/api/auth/{action}')
async def auth(action: str, request: Request):
    if action not in ('register','login'): raise HTTPException(404)
    body=await request.json()
    username=str(body.get('username','')).strip().lower()
    password=str(body.get('password',''))
    if not 3<=len(username)<=80 or not 12<=len(password)<=128:
        raise HTTPException(400,'Username: 3–80 characters. Password: 12–128 characters.')
    with connect() as db:
        if action=='register':
            try:
                db.execute('INSERT INTO users VALUES (%s,%s,%s)',(uuid4(),username,hasher.hash(password)))
            except UniqueViolation: raise HTTPException(409,'Username unavailable')
        row=db.execute('SELECT * FROM users WHERE username=%s',(username,)).fetchone()
        try:
            if not row or not hasher.verify(row['password'],password): raise HTTPException(401,'Invalid credentials')
        except VerificationError: raise HTTPException(401,'Invalid credentials')
        token=secrets.token_urlsafe(32)
        db.execute("INSERT INTO sessions VALUES (%s,%s,now()+interval '8 hours')",(hashlib.sha256(token.encode()).hexdigest(),row['id']))
    response=JSONResponse({'username':username})
    response.set_cookie('session',token,httponly=True,samesite='strict',max_age=28800)
    return response

@app.post('/api/logout')
def logout(request: Request):
    with connect() as db:
        db.execute('DELETE FROM sessions WHERE token=%s',(hashlib.sha256(request.cookies.get('session','').encode()).hexdigest(),))
    response=JSONResponse({'ok':True});response.delete_cookie('session');return response

@app.get('/api/jobs')
def jobs(request: Request):
    user=owner(request)
    with connect() as db:
        rows=db.execute('SELECT id,created,status,message_name,error,parent_id,attempts,started_at,finished_at FROM jobs WHERE owner=%s ORDER BY created DESC LIMIT 100',(user,)).fetchall()
    return rows

async def read_upload(file):
    if not file or not file.filename: return None
    data=await file.read(10*1024*1024+1)
    await file.close()
    if len(data)>10*1024*1024: raise HTTPException(413,'Each input is limited to 10 MiB')
    return data

@app.post('/api/jobs',status_code=202)
async def create(request: Request,message: UploadFile=File(...),dns: UploadFile|None=File(None),proxy: UploadFile|None=File(None),start: str=Form(''),end: str=Form(''),client: str=Form(''),reputation: bool=Form(False),reputation_selection: str=Form(''),abuseipdb: bool=Form(False)):
    user=owner(request)
    from ioc_analyzer.unified import time_bound
    import ipaddress
    try:
        low,high=time_bound(start or None),time_bound(end or None)
        if low is not None and high is not None and low>high: raise ValueError('Start exceeds end')
        if client: ipaddress.ip_address(client)
    except ValueError as exc: raise HTTPException(400,str(exc))
    name=Path(message.filename or 'message.txt').name[:200]
    msg,d,p=await read_upload(message),await read_upload(dns),await read_upload(proxy)
    if msg is None or d is None and p is None: raise HTTPException(400,'Supply a message and at least one log')
    selection=None
    if reputation or abuseipdb:
        import json
        from ioc_analyzer.reputation_multi import validate_selection
        try:
            selection=json.loads(reputation_selection) if reputation_selection else []
            selected_items=validate_selection(message_observables(msg,name),selection)
            if abuseipdb and not any(i['kind']=='ip' for i in selected_items):raise ValueError('Select at least one global IP for AbuseIPDB')
            if not selection:raise ValueError('Preview and select at least one indicator')
        except (ValueError,TypeError,RecursionError) as exc:raise HTTPException(400,str(exc))
    identifier=uuid4()
    with connect() as db:
        db.execute('INSERT INTO jobs(id,owner,message,message_name,dns,proxy,options) VALUES (%s,%s,%s,%s,%s,%s,%s)',(identifier,user,msg,name,d,p,Jsonb(dict(start=start or None,end=end or None,client=client or None,reputation=reputation,reputation_selection=selection,abuseipdb=abuseipdb))))
    return {'id':str(identifier)}

@app.get('/api/jobs/{identifier}')
def detail(identifier: UUID,request: Request):
    user=owner(request)
    with connect() as db:
        row=db.execute('SELECT id,created,status,message_name,report,error,parent_id,attempts,started_at,finished_at FROM jobs WHERE id=%s AND owner=%s',(identifier,user)).fetchone()
    if not row: raise HTTPException(404,'Investigation not found')
    return row


@app.post('/api/jobs/{identifier}/rerun',status_code=202)
def rerun(identifier: UUID,request: Request):
    user=owner(request)
    new_id=uuid4()
    with connect() as db:
        row=db.execute('SELECT id FROM jobs WHERE id=%s AND owner=%s',(identifier,user)).fetchone()
        if not row: raise HTTPException(404,'Investigation not found')
        db.execute("""INSERT INTO jobs(id,owner,message,message_name,dns,proxy,options,parent_id)
            SELECT %s,owner,message,message_name,dns,proxy,options,id FROM jobs WHERE id=%s AND owner=%s""",(new_id,identifier,user))
    return {'id':str(new_id),'parent_id':str(identifier)}

@app.get('/api/jobs/{identifier}/pdf')
def pdf(identifier: UUID,request: Request):
    row=detail(identifier,request)
    if not row['report']: raise HTTPException(409,'Report is not ready')
    from fastapi.responses import Response
    from .pdf_report import render
    return Response(render(row),media_type='application/pdf',headers={'Content-Disposition':f'attachment; filename="investigation-{identifier}.pdf"'})


@app.get('/api/me')
def me(request: Request):
    user=owner(request)
    with connect() as db:
        row=db.execute('SELECT username FROM users WHERE id=%s',(user,)).fetchone()
    if not row: raise HTTPException(401,'Sign in required')
    return {'username':row['username']}

from fastapi.staticfiles import StaticFiles
app.mount('/static', StaticFiles(directory=Path(__file__).parent / 'static'), name='static')


def message_observables(data,name):
    from ioc_analyzer.core import extract
    from ioc_analyzer.email_input import extract_eml
    return extract_eml(data,name) if name.lower().endswith('.eml') else extract(data.decode('utf-8-sig'),name)

@app.post('/api/preview')
async def preview(request: Request,message: UploadFile=File(...)):
    owner(request)
    name=Path(message.filename or 'message.txt').name
    data=await read_upload(message)
    if data is None:raise HTTPException(400,'Supply a message')
    from ioc_analyzer.reputation_multi import candidates
    try:return {'candidates':candidates(message_observables(data,name)),'max_selection':3,'preview_limit':100}
    except (ValueError,RecursionError) as exc:raise HTTPException(400,str(exc))
