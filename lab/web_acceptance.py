"""Exercise the local web queue with live lab logs; never enable enrichment."""
import argparse
import hashlib
import http.cookiejar
import json
from pathlib import Path
import secrets
import time
import urllib.error
import urllib.request
from uuid import UUID,uuid4

from lab.acceptance import cases,evaluate,source_hashes
from lab.verify import verify
from web.provision import create_test_account

BASE='http://127.0.0.1:8000'
MAX_INPUT=10*1024*1024
MAX_RESPONSE=64*1024*1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


class Client:
    def __init__(self):
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect,urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def read(self,path,data=None,content_type='application/json'):
        request=urllib.request.Request(BASE+path,data=data,headers={'Content-Type':content_type,'X-IOC-Client':'web'})
        try:
            with self.opener.open(request,timeout=30) as response:
                result=response.read(MAX_RESPONSE+1)
                if len(result)>MAX_RESPONSE:raise ValueError('Web response exceeds 64 MiB')
                return result
        except urllib.error.HTTPError as error:
            status=error.code;error.close()
            raise ValueError('Local API request failed: HTTP '+str(status)+' at '+path) from None
    def json(self,path,data=None):
        body=None if data is None else json.dumps(data).encode()
        return json.loads(self.read(path,body))
    def upload(self,files,options,message_name='message.txt'):
        if set(options)-{'start','end','client'}:raise ValueError('Only local time/client scope options are permitted')
        boundary='ioc-'+uuid4().hex
        body=[]
        for field,name in [('message',message_name),('dns','dns.log'),('proxy','access.log')]:
            body.append((f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n').encode()+files[field]+b'\r\n')
        # Explicit false flags keep this suite local even on an enabled deployment.
        fields=dict(reputation='false',abuseipdb='false',urlhaus='false',threatfox='false',**options)
        for field,value in fields.items():
            body.append((f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"\r\n\r\n{value}\r\n').encode())
        body.append(f'--{boundary}--\r\n'.encode())
        return json.loads(self.read('/api/jobs',b''.join(body),'multipart/form-data; boundary='+boundary))


def read_limited(path,limit=MAX_INPUT):
    with path.open('rb') as stream:data=stream.read(limit+1)
    if len(data)>limit:raise ValueError('Input exceeds the supported size: '+path.name)
    return data


def file_hash(path):
    digest=hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''):digest.update(block)
    return digest.hexdigest()


def load_lab(directory):
    files={field:read_limited(directory/name) for field,name in [('message','message.txt'),('dns','dns.log'),('proxy','access.log')]}
    reference=json.loads(read_limited(directory/'investigation.json',MAX_RESPONSE))
    validation=json.loads(read_limited(directory/'validation.json'))
    if validation.get('passed') is not True or not verify(reference)['passed']:raise ValueError('The controlled lab has not passed its scenario checks')
    fingerprints=source_hashes(files)
    if not all(reference['evidence'][source]['source_file']['sha256']==fingerprints[field] for field,source in [('message','observables'),('dns','dns'),('proxy','proxy')]):
        raise ValueError('Lab files differ from the validated reference; generate a fresh lab run')
    versions=read_limited(directory/'versions.txt',65536).decode('utf-8',errors='replace')
    pcap=directory/'dns.pcap'
    if pcap.stat().st_size<24:raise ValueError('Missing or empty original network capture')
    return files,reference,dict(input_fingerprints=fingerprints,capture_sha256=file_hash(pcap),versions=versions)


def save_json(path,value):
    with path.open('x',encoding='utf-8') as stream:json.dump(value,stream,indent=2,ensure_ascii=False)


def wait_for_job(client,identifier,timeout):
    deadline=time.monotonic()+timeout
    while True:
        row=client.json('/api/jobs/'+identifier)
        if row['status'] not in ('queued','processing'):return row
        if time.monotonic()>=deadline:raise ValueError('Timed out waiting for local worker; job ID: '+identifier)
        time.sleep(.5)


def case_notes(result,report,description):
    summary=report.get('summary',{})
    lines=['# '+result['name'],'',description,'',
        'Result: '+('PASS' if result['passed'] else 'FAIL'),
        'Matching events: '+str(summary.get('matched_events')),
        'Match groups: '+str(summary.get('match_groups')),
        'Rejected source rows: '+str(summary.get('rejected_rows')),'','## Checks','']
    lines += ['- '+('PASS' if passed else 'FAIL')+' '+name for name,passed in result['checks'].items()]
    return '\n'.join(lines)+'\n'


def run(directory,output,timeout=120,client=None,account=None):
    directory=directory.resolve();output=output.resolve()
    if output==directory or output.is_relative_to(directory) or directory.is_relative_to(output):raise ValueError('Verification output and original lab evidence must be separate sibling directories')
    files,reference,provenance=load_lab(directory)
    definitions=cases(files,reference)
    output.mkdir(parents=True,exist_ok=False)
    receipt=dict(passed=False,completed=False,scenario='controlled-benign-live-lab',input_directory=str(directory),provenance=provenance,
        external_enrichment_requested=False,results=[],note='Live sensor evidence plus explicitly edited copies. No malware, real-user click attribution or detection benchmark.')
    client=client or Client();signed_in=False
    try:
        # Accounts are created by the administrator command, so acceptance works with closed registration.
        username,password=(account or create_test_account)('acceptance')
        client.json('/api/auth/login',{'username':username,'password':password})
        signed_in=True
        receipt['test_account']=username
        receipt['deployment_policy']=client.json('/api/privacy')
        print('Running seven local-only web investigations. No provider lookups are requested.',flush=True)
        for definition in definitions:
            name=definition['name'];case_dir=output/name;case_dir.mkdir()
            for field,filename in [('message',definition['message_name']),('dns','dns.log'),('proxy','access.log')]:
                with (case_dir/filename).open('xb') as stream:stream.write(definition['files'][field])
            created=client.upload(definition['files'],definition['options'],definition['message_name'])
            identifier=str(UUID(str(created['id'])))
            save_json(case_dir/'job.json',dict(id=identifier,options=definition['options'],description=definition['description']))
            row=wait_for_job(client,identifier,timeout)
            save_json(case_dir/'saved-job.json',row)
            report=row.get('report')
            if not report:
                result=dict(name=name,passed=False,checks={'saved_report_available':False},status=row['status'])
                receipt['results'].append(result)
                print('FAIL '+name+' (no saved report)',flush=True)
                continue
            save_json(case_dir/'investigation.json',report)
            result=evaluate(name,report,reference,definition['files'],row['status'])
            result['job_id']=identifier
            sharing=client.json('/api/jobs/'+identifier+'/sharing')
            result['checks']['sharing_endpoint_has_no_attempts']=sharing.get('events')==[]
            pdf=client.read('/api/jobs/'+identifier+'/pdf')
            result['checks']['saved_pdf_available']=pdf.startswith(b'%PDF-')
            result['passed']=all(result['checks'].values())
            with (case_dir/'investigation.pdf').open('xb') as stream:stream.write(pdf)
            save_json(case_dir/'validation.json',result)
            (case_dir/'REVIEW.md').write_text(case_notes(result,report,definition['description']),encoding='utf-8')
            receipt['results'].append(result)
            print(('PASS ' if result['passed'] else 'FAIL ')+name+': '+str(report['summary']['matched_events'])+' matched, '+str(report['summary']['rejected_rows'])+' rejected',flush=True)
            if not result['passed']:print('  Failed checks: '+', '.join(key for key,passed in result['checks'].items() if not passed),flush=True)
        receipt['completed']=True
        receipt['passed']=all(result['passed'] for result in receipt['results']) and len(receipt['results'])==len(definitions)
    except (OSError,ValueError,KeyError,TypeError,RecursionError) as error:
        receipt['error']=str(error)
    finally:
        if signed_in:
            try:client.json('/api/logout',{});receipt['logged_out']=True
            except (OSError,ValueError):
                receipt['logged_out']=False
                receipt['passed']=False
                receipt['logout_error']='Could not close the temporary test session'
        save_json(output/'acceptance.json',receipt)
        lines=['# Controlled investigation acceptance','',
            'Overall: '+('PASS' if receipt['passed'] else 'FAIL / incomplete'),
            'External provider lookups requested: none.','',
            'The temporary acceptance account and its jobs remain in the application database. Credentials are not saved.',
            'To inspect the same evidence in your own account, upload full-evidence/message.txt, dns.log and access.log. Use local-only mode and leave scope filters blank.',
            'Open each case REVIEW.md, saved JSON and PDF to compare behavior. Do not visit the listed scenario URLs.','',
            'First-page provider rows should all say Requested: No for these local-only reports.',
            'The test does not validate provider entitlement, production traffic coverage, throughput or real compromise detection.','']
        lines += ['- '+result['name']+': '+('PASS' if result['passed'] else 'FAIL') for result in receipt['results']]
        if receipt.get('error'):lines += ['', 'Error: '+receipt['error']]
        (output/'REVIEW.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    return receipt


def main(argv=None):
    parser=argparse.ArgumentParser(description='Run local web acceptance using the controlled lab evidence')
    parser.add_argument('--lab',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--timeout',type=int,default=120)
    args=parser.parse_args(argv)
    if not 10<=args.timeout<=600:parser.error('Timeout must be between 10 and 600 seconds per job')
    try:receipt=run(args.lab,args.output,args.timeout)
    except (OSError,ValueError,KeyError,TypeError) as error:parser.exit(1,'Acceptance setup failed: '+str(error)+'\n')
    print(('PASS: seven web investigation scenarios.' if receipt['passed'] else 'FAIL: keep acceptance.json and case diagnostics.'),flush=True)
    if receipt.get('error'):print('Error: '+receipt['error'])
    print('Review: '+str(args.output.resolve()/'REVIEW.md'))
    return 0 if receipt['passed'] else 1


if __name__=='__main__':raise SystemExit(main())
