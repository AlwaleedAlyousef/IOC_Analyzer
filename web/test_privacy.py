"""Privacy boundaries tested without network access or a database server."""
import hashlib
import json
import os
import unittest
from contextlib import ExitStack
from datetime import datetime,timezone,timedelta
from unittest.mock import patch,MagicMock
from uuid import uuid4
from fastapi import HTTPException
from fastapi.testclient import TestClient
from web.app import app,consume_review
from web import privacy
from web.worker import analyze
from ioc_analyzer.core import extract
from ioc_analyzer.reputation_multi import candidates

MESSAGE=b'https://example.com/Account?token=SECRET example.com '+b'a'*40

class PrivacyTests(unittest.TestCase):
    def row(self,**options):
        return dict(owner=str(uuid4()),message=MESSAGE,message_name='message.txt',dns=b'{"ts":1,"uid":"a","id.orig_h":"192.0.2.1","query":"example.com"}\n',proxy=None,options=options)
    def selection(self):return [i['id'] for i in candidates(extract(MESSAGE.decode()))]
    def files(self):return {'message':('message.txt',MESSAGE,'text/plain'),'dns':('dns.jsonl',b'{}','text/plain')}
    def test_policy_fails_closed_even_when_keys_exist(self):
        for value in ('','true','yes','unknown','disabled'):
            with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':value,'VT_API_KEY':'key'}):self.assertFalse(privacy.external_enabled())
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'enabled'}):self.assertTrue(privacy.external_enabled())

    def test_plan_preserves_full_url_and_exact_recipient(self):
        plan=privacy.disclosure_plan(extract(MESSAGE.decode()),self.selection(),{'urlhaus':True,'threatfox':True})
        self.assertEqual({i['provider'] for i in plan},{'URLhaus','ThreatFox'})
        url=next(i for i in plan if i['indicator_type']=='url')
        self.assertIn('token=SECRET',url['indicator'])
        self.assertIn('query',url['warnings'][1])
        self.assertEqual(url['destination'],'urlhaus-api.abuse.ch')
        self.assertTrue(all(i['action']=='not_sent_unsupported' for i in plan if i['indicator_type']=='sha1'))

    def test_queued_jobs_and_legacy_jobs_cannot_bypass_disabled_policy(self):
        row=self.row(reputation=True,abuseipdb=True,urlhaus=True,threatfox=True,reputation_selection=self.selection())
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'disabled','VT_API_KEY':'key','ABUSECH_AUTH_KEY':'key'}),patch('urllib.request.OpenerDirector.open') as network:
            report=analyze(row)
            network.assert_not_called()
        self.assertEqual(report['summary']['matched_events'],1)
        self.assertEqual(report['privacy']['audit_events'],[])
        self.assertTrue(all(i['status']=='blocked_by_policy' for i in report['reputation']['results']))
        self.assertFalse(report['privacy']['consent_valid'])

    def test_enabled_deployment_still_requires_review(self):
        row=self.row(reputation=True,reputation_selection=self.selection())
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'enabled','VT_API_KEY':'key'}),patch('web.reputation_store.connect') as db:
            result=analyze(row)
            db.assert_not_called()
        self.assertEqual(result['reputation']['results'][0]['status'],'consent_required')

    def test_all_store_gates_precede_cache_and_credentials(self):
        from web.reputation_store import query as vt
        from web.abuse_store import query as abuse
        from web.abusech_store import query as ch
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'disabled'}),ExitStack() as stack:
            databases=[stack.enter_context(patch(name+'.connect')) for name in ('web.reputation_store','web.abuse_store','web.abusech_store')]
            for callback in (lambda:vt('owner','a'*64),lambda:abuse('owner','8.8.8.8'),lambda:ch('owner','ThreatFox','domain','example.com')):
                self.assertEqual(callback()['status'],'blocked_by_policy')
            for db in databases:db.assert_not_called()

    def test_context_cannot_authorize_another_owner_or_value(self):
        plan=privacy.disclosure_plan(extract('example.com'),[candidates(extract('example.com'))[0]['id']],{'reputation':True})
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'enabled'}),privacy.sharing_scope({'id':uuid4(),'owner':'one'},plan,True):
            self.assertIsNone(privacy.blocked_status('one','VirusTotal','domain','example.com'))
            self.assertEqual(privacy.blocked_status('two','VirusTotal','domain','example.com'),'consent_required')
            self.assertEqual(privacy.blocked_status('one','VirusTotal','domain','other.example'),'not_authorized')
            self.assertEqual(privacy.blocked_status('one','ThreatFox','domain','example.com'),'not_authorized')

    def test_consent_must_match_entire_manifest(self):
        plan=privacy.disclosure_plan(extract(MESSAGE.decode()),self.selection(),{'reputation':True})
        consent=dict(version=1,review_id=str(uuid4()),reviewed_at_utc=privacy.now(),acknowledged=True,manifest=plan)
        self.assertTrue(privacy.consent_valid(consent,plan))
        self.assertFalse(privacy.consent_valid(consent,plan[:-1]))
        consent['acknowledged']=False
        self.assertFalse(privacy.consent_valid(consent,plan))

    def test_review_is_not_consumed_for_changed_message_or_manifest(self):
        db=MagicMock();review=uuid4()
        db.execute.return_value.fetchone.return_value=dict(message_sha256=hashlib.sha256(MESSAGE).hexdigest(),manifest=[{'provider':'VirusTotal'}],created=datetime.now(timezone.utc))
        for message,manifest in [(b'changed',[{'provider':'VirusTotal'}]),(MESSAGE,[{'provider':'ThreatFox'}])]:
            with self.assertRaises(HTTPException):consume_review(db,'owner',str(review),True,message,manifest)
        self.assertEqual(db.execute.call_count,2)

    def test_unacknowledged_and_unknown_review_cannot_submit(self):
        db=MagicMock()
        with self.assertRaises(HTTPException):consume_review(db,'owner',str(uuid4()),False,MESSAGE,[])
        db.execute.assert_not_called()
        db.execute.return_value.fetchone.return_value=None
        with self.assertRaises(HTTPException):consume_review(db,'owner',str(uuid4()),True,MESSAGE,[])

    def test_api_cannot_enable_provider_against_deployment_policy(self):
        with TestClientWithoutLifespan() as client,patch('web.app.owner',return_value='owner'),patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'disabled'}),patch('web.app.connect') as db:
            data={'reputation':'true','reputation_selection':json.dumps(self.selection())}
            self.assertEqual(client.post('/api/jobs',headers={'X-IOC-Client':'web'},files=self.files(),data=data).status_code,403)
            self.assertEqual(client.post('/api/sharing-review',headers={'X-IOC-Client':'web'},files=self.files(),data=data).status_code,403)
            db.assert_not_called()

    def test_review_endpoint_records_plan_without_contacting_provider(self):
        expires=datetime.now(timezone.utc)+timedelta(minutes=10)
        with TestClientWithoutLifespan() as client,patch('web.app.owner',return_value='owner'),patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'enabled'}),patch('web.app.connect') as db,patch('urllib.request.OpenerDirector.open') as network:
            db.return_value.__enter__.return_value.execute.return_value.fetchone.return_value=dict(expires=expires)
            result=client.post('/api/sharing-review',headers={'X-IOC-Client':'web'},files=self.files(),data={'urlhaus':'true','reputation_selection':json.dumps(self.selection())})
            self.assertEqual(result.status_code,200)
            self.assertEqual({i['provider'] for i in result.json()['manifest']},{'URLhaus'})
            network.assert_not_called()

    def test_audit_failure_prevents_network_attempt(self):
        plan=[dict(provider='VirusTotal',indicator_type='domain',indicator='example.com',action='eligible_for_lookup')]
        callback=MagicMock()
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'enabled'}),privacy.sharing_scope({'id':uuid4(),'owner':'one'},plan,True),patch('web.privacy.connect',side_effect=RuntimeError('Audit unavailable')):
            with self.assertRaises(RuntimeError):privacy.remote_attempt('one','VirusTotal','domain','example.com',callback)
        callback.assert_not_called()

    def test_api_sharing_routes_require_authentication(self):
        with TestClientWithoutLifespan() as client,patch('web.app.owner',side_effect=HTTPException(401,'Sign in required')):
            self.assertEqual(client.get('/api/privacy').status_code,401)
            self.assertEqual(client.post('/api/sharing-review',headers={'X-IOC-Client':'web'},files=self.files()).status_code,401)
            self.assertEqual(client.get('/api/jobs/'+str(uuid4())+'/sharing').status_code,401)

    def test_valid_review_with_missing_key_preserves_local_report(self):
        row=self.row(reputation=True,reputation_selection=self.selection())
        manifest=privacy.disclosure_plan(extract(MESSAGE.decode()),self.selection(),row['options'])
        row['options']['sharing_consent']=dict(version=1,message_sha256=hashlib.sha256(MESSAGE).hexdigest(),review_id=str(uuid4()),reviewed_at_utc=privacy.now(),acknowledged=True,manifest=manifest)
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'enabled','VT_API_KEY':''}),patch('web.reputation_store.connect') as db:
            report=analyze(row);db.assert_not_called()
        self.assertTrue(report['privacy']['consent_valid'])
        self.assertTrue(all(i['status']=='not_configured' for i in report['reputation']['results']))
        self.assertEqual(report['summary']['matched_events'],1)

    def test_saved_consent_does_not_authorize_changed_message_bytes(self):
        row=self.row(reputation=True,reputation_selection=self.selection())
        manifest=privacy.disclosure_plan(extract(MESSAGE.decode()),self.selection(),row['options'])
        row['options']['sharing_consent']=dict(version=1,message_sha256=hashlib.sha256(b'changed').hexdigest(),review_id=str(uuid4()),reviewed_at_utc=privacy.now(),acknowledged=True,manifest=manifest)
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'enabled'}),patch('web.reputation_store.query') as query:
            report=analyze(row);query.assert_not_called()
        self.assertFalse(report['privacy']['consent_valid'])
        self.assertEqual(report['reputation']['results'][0]['status'],'consent_required')


class TestClientWithoutLifespan:
    def __enter__(self):self.client=TestClient(app);return self.client
    def __exit__(self,*args):self.client.close()
