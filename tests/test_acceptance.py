"""Offline acceptance-contract tests. Fixtures are synthetic, never live sensor data."""
import contextlib
import copy
import hashlib
import io
import json
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4
from ioc_analyzer.core import extract
from ioc_analyzer.squid import parse_squid
from ioc_analyzer.zeek_dns import parse_dns
from ioc_analyzer.unified import investigate
from lab.acceptance import cases,evaluate
from lab.verify import verify
from lab.web_acceptance import Client,load_lab,run
from web.worker import analyze


def fixture():
    message=b'Controlled laboratory scenario. Review these observables:\nhttp://portal.lab.test:8080/Login?Token=AbC\nhttp://blocked.lab.test:8080/Blocked\nquiet.lab.test\n'
    names=['portal.lab.test','blocked.lab.test','quiet.lab.test','portal.lab.test.evil.lab.test']
    dns=b''.join(json.dumps(dict(ts=1700000000+n,uid='unit-'+str(n),query=name,**{'id.orig_h':'127.0.0.1'})).encode()+b'\n' for n,name in enumerate(names))
    proxy=b''
    for n,(target,status) in enumerate([('http://portal.lab.test:8080/Login?Token=AbC','TCP_MISS/200'),('http://blocked.lab.test:8080/Blocked','TCP_DENIED/403'),('http://portal.lab.test:8080/Forbidden','TCP_MISS/403'),('http://portal.lab.test.evil.lab.test:8080/Other','TCP_MISS/200')]):
        proxy+=f'{1700000010+n}.000 10 127.0.0.1 {status} 100 GET {target} - HIER_DIRECT/127.0.0.1 text/html\n'.encode()
    files=dict(message=message,dns=dns,proxy=proxy)
    obs=extract(message.decode(),'message.txt')
    obs['source_file']=dict(name='message.txt',sha256=hashlib.sha256(message).hexdigest(),size_bytes=len(message))
    reference=investigate(obs,parse_dns(dns,'dns.log'),parse_squid(proxy,'access.log'))
    return files,reference


def make_lab(root):
    files,reference=fixture()
    root.mkdir()
    for key,name in [('message','message.txt'),('dns','dns.log'),('proxy','access.log')]: (root/name).write_bytes(files[key])
    (root/'investigation.json').write_text(json.dumps(reference))
    (root/'validation.json').write_text(json.dumps(verify(reference)))
    (root/'versions.txt').write_text('Unit-test fixture only; not a live Zeek capture.\n')
    (root/'dns.pcap').write_bytes(b'fixture-not-live-pcap----')
    return files,reference


def fake_account(prefix):
    return prefix+'-'+uuid4().hex,secrets.token_urlsafe(32)


class FakeClient:
    def __init__(self,fail_upload=None):self.jobs={};self.registered=None;self.logged_out=False;self.fail_upload=fail_upload;self.uploads=0
    def json(self,path,data=None):
        if path=='/api/auth/login':self.registered=data;return {'username':data['username']}
        if path=='/api/privacy':return {'external_enrichment_enabled':True,'default_mode':'local'}
        if path=='/api/logout':self.logged_out=True;return {'ok':True}
        identifier=path.split('/')[3]
        if path.endswith('/sharing'):return {'events':[]}
        return self.jobs[identifier]
    def upload(self,files,options,message_name='message.txt'):
        self.uploads+=1
        if self.uploads==self.fail_upload:raise ValueError('Simulated local API failure')
        row=dict(id=str(uuid4()),owner=str(uuid4()),message=files['message'],message_name=message_name,dns=files['dns'],proxy=files['proxy'],options=options)
        report=analyze(row)
        result=dict(id=row['id'],status='completed_with_issues' if report['summary']['rejected_rows'] else 'completed',report=report)
        self.jobs[row['id']]=result
        return {'id':row['id']}
    def read(self,path):return b'%PDF-fixture'


class AcceptanceTests(unittest.TestCase):
    def test_all_seven_contracts_with_known_fixtures(self):
        files,reference=fixture();before=copy.deepcopy((files,reference))
        for definition in cases(files,reference):
            row=dict(owner='unit',message=definition['files']['message'],message_name=definition['message_name'],dns=definition['files']['dns'],proxy=definition['files']['proxy'],options=definition['options'])
            with patch('socket.socket',side_effect=AssertionError('No network in contract tests')):report=analyze(row)
            status='completed_with_issues' if report['summary']['rejected_rows'] else 'completed'
            result=evaluate(definition['name'],report,reference,definition['files'],status)
            self.assertTrue(result['passed'],result)
        self.assertEqual((files,reference),before)

    def test_full_case_catches_origin_denial_confusion(self):
        files,reference=fixture();report=copy.deepcopy(reference)
        event=next(e for e in report['evidence']['proxy']['events'] if e['target'].endswith('/Forbidden'))
        event['observation']='proxy_denied'
        result=evaluate('full-evidence',report,reference,files,'completed')
        self.assertFalse(result['checks']['scenario_origin_403_not_proxy_denial'])

    def test_outbound_attempt_fails_local_only_contract(self):
        files,reference=fixture();report=copy.deepcopy(reference)
        report['privacy']={'requested_services':[],'audit_events':[{'provider':'unexpected'}]}
        result=evaluate('full-evidence',report,reference,files,'completed')
        self.assertFalse(result['checks']['no_outbound_attempts_recorded'])

    def test_changed_input_rejected_before_account_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);lab=root/'lab';make_lab(lab)
            (lab/'message.txt').write_bytes(b'changed')
            client=FakeClient()
            with self.assertRaisesRegex(ValueError,'differ'):run(lab,root/'output',client=client,account=fake_account)
            self.assertIsNone(client.registered)
            self.assertFalse((root/'output').exists())

    def test_failed_lab_cannot_be_used(self):
        with tempfile.TemporaryDirectory() as directory:
            lab=Path(directory)/'lab';make_lab(lab)
            (lab/'validation.json').write_text('{"passed":false}')
            with self.assertRaisesRegex(ValueError,'has not passed'):load_lab(lab)

    def test_overlapping_output_cannot_modify_input(self):
        with tempfile.TemporaryDirectory() as directory:
            lab=Path(directory)/'lab';make_lab(lab)
            before=(lab/'dns.log').read_bytes()
            with self.assertRaises(ValueError):run(lab,lab/'output',client=FakeClient(),account=fake_account)
            self.assertEqual((lab/'dns.log').read_bytes(),before)

    def test_existing_output_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);lab=root/'lab';make_lab(lab);out=root/'out';out.mkdir();(out/'keep.txt').write_text('keep')
            with self.assertRaises(FileExistsError):run(lab,out,client=FakeClient(),account=fake_account)
            self.assertEqual((out/'keep.txt').read_text(),'keep')

    def test_full_runner_writes_receipts_without_authentication_secrets(self):
        with tempfile.TemporaryDirectory() as directory,contextlib.redirect_stdout(io.StringIO()):
            root=Path(directory);lab=root/'lab';make_lab(lab);out=root/'output';client=FakeClient()
            receipt=run(lab,out,client=client,account=fake_account)
            self.assertTrue(receipt['passed'],receipt)
            self.assertEqual(client.uploads,7);self.assertTrue(client.logged_out)
            self.assertTrue((out/'mime-envelope/message.eml').exists())
            self.assertEqual(len(list(out.glob('*/investigation.pdf'))),7)
            for path in out.rglob('*'):
                if path.is_file():self.assertNotIn(client.registered['password'].encode(),path.read_bytes())

    def test_runner_failure_preserves_diagnostics_and_logs_out(self):
        with tempfile.TemporaryDirectory() as directory,contextlib.redirect_stdout(io.StringIO()):
            root=Path(directory);lab=root/'lab';make_lab(lab);client=FakeClient(fail_upload=2)
            result=run(lab,root/'output',client=client,account=fake_account)
            self.assertFalse(result['passed']);self.assertFalse(result['completed']);self.assertTrue(client.logged_out)
            self.assertEqual(len(result['results']),1)
            self.assertTrue((root/'output/acceptance.json').exists())
            self.assertTrue((root/'output/time-excluded/message.txt').exists())

    def test_upload_flags_cannot_enable_enrichment(self):
        class Capture(Client):
            def read(self,path,data=None,content_type='application/json'):
                self.body=data;return b'{"id":"fixture"}'
        files,_=fixture();client=Capture();client.upload(files,{})
        for flag in ('reputation','abuseipdb','urlhaus','threatfox'):
            self.assertIn(f'name="{flag}"\r\n\r\nfalse\r\n'.encode(),client.body)
        self.assertNotIn(b'sharing_acknowledged',client.body)

    def test_local_credentials_never_redirect_to_another_host(self):
        from lab.web_acceptance import NoRedirect,BASE
        self.assertEqual(BASE,'http://127.0.0.1:8000')
        self.assertIsNone(NoRedirect().redirect_request(None,None,302,'Moved',{},'https://other.example/'))

    def test_scope_options_cannot_smuggle_provider_flags(self):
        client=Client()
        files,_=fixture()
        with patch.object(client,'read') as remote:
            with self.assertRaisesRegex(ValueError,'Only local'):client.upload(files,{'reputation':'true'})
            remote.assert_not_called()

    def test_environment_proxy_cannot_receive_local_uploads(self):
        with patch('urllib.request.build_opener') as build:
            Client()
            proxy=build.call_args.args[0]
            self.assertEqual(proxy.proxies,{})
