import hashlib
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4, UUID
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import FastAPI, Request, HTTPException, UploadFile, File, Form
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.types.json import Jsonb
from .db import connect, initialize
from . import auth_guard, privacy

hasher = PasswordHasher()
UNKNOWN_ACCOUNT_HASH = hasher.hash(secrets.token_urlsafe(32))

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

def password_matches(row,password):
    """Verify against a placeholder for unknown accounts so timing does not reveal them."""
    try:
        return hasher.verify(row['password'] if row else UNKNOWN_ACCOUNT_HASH,password) and bool(row)
    except VerificationError:
        return False

@app.get('/api/registration')
def registration():
    with connect() as db:
        return {'registration_open':auth_guard.registration_open(db)}

@app.post('/api/auth/{action}')
async def auth(action: str, request: Request):
    if action not in ('register','login'): raise HTTPException(404)
    body=await request.json()
    username=auth_guard.normalize_username(body.get('username',''))
    password=str(body.get('password',''))
    if not auth_guard.valid_credentials(username,password):
        raise HTTPException(400,auth_guard.CREDENTIAL_RULES)
    client=request.client.host if request.client else 'unknown'
    outcome=None
    # Decide inside one transaction and raise afterwards: raising inside the block
    # would roll back the recorded failure.
    with connect() as db:
        auth_guard.lock_account(db,username)
        if action=='register': auth_guard.lock_registration(db)
        if auth_guard.blocked(db,username,client): outcome='blocked'
        elif action=='register' and not auth_guard.registration_open(db): outcome='closed'
        elif action=='register' and db.execute('SELECT 1 FROM users WHERE username=%s',(username,)).fetchone(): outcome='taken'
        else:
            if action=='register':
                db.execute('INSERT INTO users VALUES (%s,%s,%s)',(uuid4(),username,hasher.hash(password)))
            row=db.execute('SELECT * FROM users WHERE username=%s',(username,)).fetchone()
            if not password_matches(row,password): outcome='invalid'
            else:
                auth_guard.clear_account(db,username)
                token=secrets.token_urlsafe(32)
                db.execute("INSERT INTO sessions VALUES (%s,%s,now()+interval '8 hours')",(hashlib.sha256(token.encode()).hexdigest(),row['id']))
        if outcome in ('invalid','taken'): auth_guard.record_failure(db,username,client)
    if outcome=='blocked':
        raise HTTPException(429,auth_guard.BLOCKED_MESSAGE,headers={'Retry-After':str(auth_guard.WINDOW_MINUTES*60)})
    if outcome=='closed': raise HTTPException(403,auth_guard.CLOSED_MESSAGE)
    if outcome=='taken': raise HTTPException(409,'Username unavailable')
    if outcome=='invalid': raise HTTPException(401,'Invalid credentials')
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
        rows=db.execute('''SELECT j.id,j.created,j.status,j.message_name,j.error,j.parent_id,
            j.attempts,j.started_at,j.finished_at,
            EXISTS (SELECT 1 FROM case_events e WHERE e.job_id=j.id AND e.owner=j.owner
                AND e.kind IN ('note','assessment')) AS has_analyst_note
            FROM jobs j WHERE j.owner=%s ORDER BY j.created DESC LIMIT 100''',(user,)).fetchall()
    return rows

@app.get('/api/history')
def investigation_history(request: Request,q: str='',status: str='all',review: str='all',
        notes: str='all',grouped: bool=True,case_id: UUID|None=None,cursor: str|None=None,limit: int=25):
    from . import investigation_history as history_store
    return history_store.read(owner(request),q=q,status=status,review=review,notes=notes,
        grouped=grouped,case_id=case_id,cursor=cursor,limit=limit)

async def read_upload(file):
    if not file or not file.filename: return None
    data=await file.read(10*1024*1024+1)
    await file.close()
    if len(data)>10*1024*1024: raise HTTPException(413,'Each input is limited to 10 MiB')
    return data

def source_formats(choices):
    """Check log formats and mappings at submission, so a mapping that does not fit fails before queueing.

    Returns only non-default choices for supplied logs; default jobs keep their previous options."""
    import json
    from ioc_analyzer.mapped import validate_mapping
    from ioc_analyzer.sources import DEFAULT_FORMATS, adapter_for, parse_source
    chosen={}
    for lane,(input_format,mapping_text,data) in choices.items():
        input_format=input_format or DEFAULT_FORMATS[lane]
        adapter=adapter_for(lane,input_format)
        mapping=None
        if adapter.custom_mapping:
            if not mapping_text.strip(): raise ValueError(f'Add a field mapping for the {lane} log')
            try: mapping=json.loads(mapping_text)
            except (json.JSONDecodeError,RecursionError) as exc: raise ValueError(f'The {lane} field mapping is not valid JSON') from None
            mapping=validate_mapping(mapping,lane)
        elif mapping_text.strip(): raise ValueError('A field mapping applies only to the custom mapping format')
        if data is not None and input_format!=DEFAULT_FORMATS[lane]:
            parse_source(lane,data,None,input_format,mapping)
            chosen[lane]=dict(format=input_format,mapping=mapping)
    return chosen

@app.post('/api/jobs',status_code=202)
async def create(request: Request,message: UploadFile=File(...),dns: UploadFile|None=File(None),proxy: UploadFile|None=File(None),start: str=Form(''),end: str=Form(''),client: str=Form(''),reputation: bool=Form(False),reputation_selection: str=Form(''),abuseipdb: bool=Form(False),urlhaus: bool=Form(False),threatfox: bool=Form(False),dns_format: str=Form(''),proxy_format: str=Form(''),dns_mapping: str=Form(''),proxy_mapping: str=Form(''),sharing_review: str=Form(''),sharing_acknowledged: bool=Form(False)):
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
    try: formats=source_formats(dict(dns=(dns_format,dns_mapping,d),proxy=(proxy_format,proxy_mapping,p)))
    except ValueError as exc: raise HTTPException(400,str(exc))
    selection=None
    if reputation or abuseipdb or urlhaus or threatfox:
        import json
        from ioc_analyzer.reputation_multi import validate_selection
        try:
            selection=json.loads(reputation_selection) if reputation_selection else []
            selected_items=validate_selection(message_observables(msg,name),selection)
            if abuseipdb and not any(i['kind']=='ip' for i in selected_items):raise ValueError('Select at least one global IP for AbuseIPDB')
            if not selection:raise ValueError('Preview and select at least one indicator')
        except (ValueError,TypeError,RecursionError) as exc:raise HTTPException(400,str(exc))
    options=dict(start=start or None,end=end or None,client=client or None,reputation=reputation,reputation_selection=selection,abuseipdb=abuseipdb,urlhaus=urlhaus,threatfox=threatfox)
    if formats: options['source_formats']=formats
    manifest=privacy.disclosure_plan(message_observables(msg,name),selection or [],options) if selection else []
    if any((reputation,abuseipdb,urlhaus,threatfox)) and not privacy.external_enabled():raise HTTPException(403,'External enrichment is disabled by deployment policy')
    identifier=uuid4()
    with connect() as db:
        if manifest:options['sharing_consent']=consume_review(db,user,sharing_review,sharing_acknowledged,msg,manifest)
        db.execute('INSERT INTO jobs(id,owner,message,message_name,dns,proxy,options) VALUES (%s,%s,%s,%s,%s,%s,%s)',(identifier,user,msg,name,d,p,Jsonb(options)))
    return {'id':str(identifier)}

@app.get('/api/jobs/{identifier}')
def detail(identifier: UUID,request: Request):
    user=owner(request)
    with connect() as db:
        row=db.execute('SELECT id,created,status,message_name,report,error,parent_id,attempts,started_at,finished_at FROM jobs WHERE id=%s AND owner=%s',(identifier,user)).fetchone()
    if not row: raise HTTPException(404,'Investigation not found')
    if row['report']:
        from ioc_analyzer.interpretation import for_report
        row['interpretation'],row['interpretation_origin']=for_report(row['report'])
    return row


@app.get('/api/jobs/{identifier}/comparison')
def compare_versions(identifier: UUID,request: Request,baseline: UUID|None=None,indicator_page: int=0,event_page: int=0):
    if not 0<=indicator_page<=1000000 or not 0<=event_page<=1000000:raise HTTPException(422,'Invalid comparison page')
    from .version_comparison import read
    return read(owner(request),identifier,baseline,indicator_page,event_page)

@app.post('/api/jobs/{identifier}/rerun',status_code=202)
async def rerun(identifier: UUID,request: Request):
    user=owner(request)
    body=await request.json()
    if not isinstance(body,dict):raise HTTPException(400,'Expected request object')
    new_id=uuid4()
    with connect() as db:
        row=db.execute('SELECT * FROM jobs WHERE id=%s AND owner=%s',(identifier,user)).fetchone()
        if not row:raise HTTPException(404,'Investigation not found')
        options=dict(row['options']);options.pop('sharing_consent',None)
        if body.get('local_only') is True:
            for flag in privacy.PROVIDERS:options[flag]=False
            options['reputation_selection']=None
        if any(options.get(flag) for flag in privacy.PROVIDERS):
            if not privacy.external_enabled():raise HTTPException(403,'External enrichment is disabled; reanalyze locally instead')
            manifest=privacy.disclosure_plan(message_observables(bytes(row['message']),row['message_name']),options.get('reputation_selection') or [],options)
            if not manifest:raise HTTPException(409,'Create a new investigation and review selected indicators')
            options['sharing_consent']=consume_review(db,user,body.get('sharing_review',''),body.get('sharing_acknowledged') is True,bytes(row['message']),manifest)
        db.execute('INSERT INTO jobs(id,owner,message,message_name,dns,proxy,options,parent_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)',
            (new_id,user,row['message'],row['message_name'],row['dns'],row['proxy'],Jsonb(options),identifier))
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


def consume_review(db,user,review_id,acknowledged,message,manifest):
    if not acknowledged:raise HTTPException(400,'Review the disclosure and acknowledge external sharing')
    try:identifier=UUID(str(review_id))
    except ValueError:raise HTTPException(400,'A valid sharing review is required')
    row=db.execute("SELECT * FROM sharing_reviews WHERE id=%s AND owner=%s AND expires>now() AND consumed_at IS NULL FOR UPDATE",(identifier,user)).fetchone()
    digest=hashlib.sha256(message).hexdigest()
    if not row or row['message_sha256']!=digest or row['manifest']!=manifest:raise HTTPException(400,'Sharing review expired, was used, or does not match this submission')
    db.execute('UPDATE sharing_reviews SET consumed_at=now() WHERE id=%s',(identifier,))
    return dict(version=1,message_sha256=digest,review_id=str(identifier),reviewed_at_utc=row['created'].isoformat(),acknowledged_at_utc=privacy.now(),acknowledged=True,manifest=manifest)


def save_review(user,message,name,selection,options):
    if not privacy.external_enabled():raise HTTPException(403,'External enrichment is disabled by deployment policy')
    try:manifest=privacy.disclosure_plan(message_observables(message,name),selection,options)
    except (ValueError,TypeError,RecursionError) as exc:raise HTTPException(400,str(exc))
    if not manifest:raise HTTPException(400,'Choose providers and indicators before reviewing')
    identifier=uuid4()
    with connect() as db:
        db.execute('DELETE FROM sharing_reviews WHERE owner=%s AND expires<now() AND consumed_at IS NULL',(user,))
        row=db.execute('INSERT INTO sharing_reviews(id,owner,message_sha256,manifest) VALUES (%s,%s,%s,%s) RETURNING created,expires',
            (identifier,user,hashlib.sha256(message).hexdigest(),Jsonb(manifest))).fetchone()
    return dict(review_id=str(identifier),manifest=manifest,expires_at_utc=row['expires'].isoformat(),processing_location=privacy.policy()['processing_location'])


@app.get('/api/privacy')
def privacy_policy(request: Request):
    owner(request)
    return privacy.policy()


@app.post('/api/sharing-review')
async def sharing_review(request: Request,message: UploadFile=File(...),reputation_selection: str=Form(''),reputation: bool=Form(False),abuseipdb: bool=Form(False),urlhaus: bool=Form(False),threatfox: bool=Form(False)):
    import json
    user=owner(request)
    data=await read_upload(message)
    if data is None:raise HTTPException(400,'Supply a message')
    try:selection=json.loads(reputation_selection)
    except (ValueError,RecursionError):raise HTTPException(400,'Invalid selection')
    return save_review(user,data,message.filename or 'message.txt',selection,dict(reputation=reputation,abuseipdb=abuseipdb,urlhaus=urlhaus,threatfox=threatfox))


@app.post('/api/jobs/{identifier}/sharing-review')
def rerun_review(identifier: UUID,request: Request):
    user=owner(request)
    with connect() as db:row=db.execute('SELECT message,message_name,options FROM jobs WHERE id=%s AND owner=%s',(identifier,user)).fetchone()
    if not row:raise HTTPException(404,'Investigation not found')
    return save_review(user,bytes(row['message']),row['message_name'],row['options'].get('reputation_selection') or [],row['options'])


@app.get('/api/jobs/{identifier}/sharing')
def sharing_history(identifier: UUID,request: Request):
    detail(identifier,request)
    return {'events':privacy.audit_rows(identifier,owner(request)),'note':'Entries record outbound attempts, not proof of receipt. An unfinished attempt has an unknown outcome.'}


# Analyst records never modify saved reports or trigger enrichment.
from . import case_workflow
from fastapi import Query

@app.get('/api/jobs/{identifier}/case')
def case_record(identifier: UUID,request: Request,before: int|None=Query(default=None,ge=1)):
    return case_workflow.read(owner(request),identifier,before)

@app.patch('/api/jobs/{identifier}/case')
def change_case(identifier: UUID,change: case_workflow.ProfileChange,request: Request):
    return case_workflow.update(owner(request),identifier,change)

@app.post('/api/jobs/{identifier}/case/entries',status_code=201)
def add_case_entry(identifier: UUID,entry: case_workflow.NewEntry,request: Request):
    return case_workflow.append(owner(request),identifier,entry)
