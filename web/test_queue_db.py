"""Integration tests. Refuse execution against the application database."""
import os
import hashlib
import unittest
from contextlib import ExitStack
from functools import wraps
from unittest.mock import patch
from uuid import uuid4
from psycopg.types.json import Jsonb
from .db import connect, initialize
from .worker import claim, process_one

def isolated_storage_contract(test):
    """Test cache/quota SQL independently of the separately tested sharing gate."""
    @wraps(test)
    def run(self):
        with ExitStack() as stack:
            for module in ('web.privacy','web.reputation_store','web.abuse_store','web.abusech_store'):
                stack.enter_context(patch(module+'.blocked_result',return_value=None))
                if module!='web.privacy':stack.enter_context(patch(module+'.remote_attempt',side_effect=lambda owner,provider,kind,value,callback:callback()))
            return test(self)
    return run


class QueueIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get('PGDATABASE','').startswith('ioc_test_'):
            raise RuntimeError('Use a dedicated ioc_test_ database, never the application database')
        initialize()

    def setUp(self):
        with connect() as db:
            db.execute('TRUNCATE sharing_audit,sharing_reviews,abusech_cache,abusech_requests,abuse_cache,abuse_requests,vt_cache,vt_requests,sessions,jobs,users CASCADE')
            self.owner=uuid4()
            db.execute('INSERT INTO users VALUES (%s,%s,%s)',(self.owner,'test-user','not-a-login-hash'))

    def job(self, message=b'portal.example', dns=None):
        identifier=uuid4()
        if dns is None:
            dns=b'{"ts":1,"uid":"a","id.orig_h":"192.0.2.1","query":"portal.example"}\n'
        with connect() as db:
            db.execute('INSERT INTO jobs(id,owner,message,message_name,dns,options) VALUES (%s,%s,%s,%s,%s,%s)',
                (identifier,self.owner,message,'test.txt',dns,Jsonb({})))
        return identifier

    def get(self, identifier):
        with connect() as db:
            return db.execute('SELECT * FROM jobs WHERE id=%s',(identifier,)).fetchone()

    def test_visible_processing_and_exclusive_claim(self):
        identifier=self.job()
        with connect() as active:
            self.assertEqual(claim(active)['id'],identifier)
            self.assertEqual(self.get(identifier)['status'],'processing')
            with connect() as other:
                self.assertIsNone(claim(other))

    def test_crash_recovery(self):
        identifier=self.job()
        active=connect()
        claim(active)
        active.close()
        self.assertTrue(process_one())
        result=self.get(identifier)
        self.assertEqual(result['status'],'completed')
        self.assertEqual(result['attempts'],2)
        self.assertEqual(result['report']['summary']['matched_events'],1)

    def test_interrupted_attempt_limit(self):
        identifier=self.job()
        for _ in range(3):
            active=connect()
            self.assertIsNotNone(claim(active))
            active.close()
        self.assertFalse(process_one())
        self.assertEqual(self.get(identifier)['status'],'failed')
        self.assertEqual(self.get(identifier)['attempts'],3)

    def test_invalid_encoding_fails_once(self):
        identifier=self.job(message=b'\xff')
        process_one()
        row=self.get(identifier)
        self.assertEqual(row['status'],'failed')
        self.assertEqual(row['attempts'],1)
        self.assertIsNotNone(row['finished_at'])
        self.assertFalse(process_one())

    def test_partial_input_keeps_diagnostics(self):
        identifier=self.job(dns=b'not-json\n')
        process_one()
        row=self.get(identifier)
        self.assertEqual(row['status'],'completed_with_issues')
        self.assertEqual(row['report']['summary']['rejected_rows'],1)

    def test_temporary_failures_backoff_and_limit(self):
        identifier=self.job()
        with self.assertLogs('web.worker',level='ERROR'), patch('web.worker.analyze',side_effect=RuntimeError('Simulated temporary failure')):
            for attempt in range(1,4):
                self.assertTrue(process_one())
                row=self.get(identifier)
                self.assertEqual(row['attempts'],attempt)
                if attempt<3:
                    self.assertEqual(row['status'],'queued')
                    self.assertFalse(process_one())
                    with connect() as db:
                        db.execute("UPDATE jobs SET next_attempt_at=now()-interval '1 second' WHERE id=%s",(identifier,))
        self.assertEqual(self.get(identifier)['status'],'failed')

    def test_completed_report_is_not_reprocessed(self):
        identifier=self.job()
        process_one()
        before=self.get(identifier)
        self.assertFalse(process_one())
        after=self.get(identifier)
        self.assertEqual(after['report'],before['report'])
        self.assertEqual(after['attempts'],1)


    @isolated_storage_contract
    def test_reputation_cache_is_owner_scoped(self):
        import os
        from .reputation_store import query
        digest='a'*64
        result=dict(source='VirusTotal',indicator=digest,status='found',lookup_time_utc='2026-11-08T00:00:00Z',cached=False)
        other=uuid4()
        with connect() as db:db.execute('INSERT INTO users VALUES (%s,%s,%s)',(other,'other-user','not-a-login-hash'))
        with patch.dict(os.environ,{'VT_API_KEY':'test-key'}), patch('web.reputation_store.lookup',return_value=result) as remote:
            self.assertFalse(query(self.owner,digest)['cached'])
            self.assertTrue(query(self.owner,digest)['cached'])
            self.assertFalse(query(other,digest)['cached'])
            self.assertEqual(remote.call_count,2)

    @isolated_storage_contract
    def test_reputation_quota_does_not_send_request(self):
        import os,hashlib
        from .reputation_store import query
        key_hash=hashlib.sha256(b'quota-key').hexdigest()
        with connect() as db:
            for _ in range(4):db.execute('INSERT INTO vt_requests(key_hash) VALUES (%s)',(key_hash,))
        with patch.dict(os.environ,{'VT_API_KEY':'quota-key'}),patch('web.reputation_store.lookup') as remote:
            self.assertEqual(query(self.owner,'a'*64)['status'],'local_quota_deferred')
            remote.assert_not_called()

    def test_opt_in_missing_key_keeps_local_report(self):
        import os
        identifier=self.job(message=b'portal.example '+b'a'*64)
        with connect() as db:db.execute('UPDATE jobs SET options=%s WHERE id=%s',(Jsonb({'reputation':True}),identifier))
        with patch.dict(os.environ,{'VT_API_KEY':'','IOC_EXTERNAL_ENRICHMENT':'disabled'}):process_one()
        row=self.get(identifier)
        self.assertEqual(row['status'],'completed_with_issues')
        self.assertEqual(row['report']['summary']['matched_events'],1)
        self.assertEqual(row['report']['reputation']['results'][0]['status'],'blocked_by_policy')


    @isolated_storage_contract
    def test_multi_type_selection_and_cache(self):
        import os
        from ioc_analyzer.reputation_multi import candidates
        from ioc_analyzer.core import extract
        text=b'portal.example 8.8.8.8'
        identifier=self.job(message=text)
        selected=[candidates(extract(text.decode()))[1]['id']]
        with connect() as db:
            db.execute('UPDATE jobs SET options=%s WHERE id=%s',(Jsonb({'reputation':True,'reputation_selection':selected}),identifier))
        result=dict(source='VirusTotal',indicator_type='ip',indicator='8.8.8.8',status='found',cached=False,lookup_time_utc='2026-11-08T00:00:00Z')
        with patch.dict(os.environ,{'VT_API_KEY':'multi-key'}),patch('ioc_analyzer.reputation_multi.lookup',return_value=result) as remote:
            process_one()
            row=self.get(identifier)
            self.assertEqual(row['status'],'completed')
            self.assertEqual(row['report']['reputation']['results'][0]['indicator_type'],'ip')
            from .reputation_store import query
            self.assertTrue(query(self.owner,'8.8.8.8','ip')['cached'])
            self.assertEqual(remote.call_count,1)


    @isolated_storage_contract
    def test_abuseipdb_cache_and_provider_quota(self):
        import os,hashlib
        from .abuse_store import query
        result=dict(source='AbuseIPDB',indicator='8.8.8.8',status='found',cached=False,lookup_time_utc='2026-11-08T00:00:00Z',abuse_confidence_score=0,total_reports=0)
        with patch.dict(os.environ,{'ABUSEIPDB_API_KEY':'abuse-test-key'}),patch('web.abuse_store.lookup',return_value=result) as remote:
            self.assertFalse(query(self.owner,'8.8.8.8')['cached'])
            self.assertTrue(query(self.owner,'8.8.8.8')['cached'])
            self.assertEqual(remote.call_count,1)
            with connect() as db:
                key_hash=hashlib.sha256(b'abuse-test-key').hexdigest()
                for _ in range(3):db.execute('INSERT INTO abuse_requests(key_hash) VALUES (%s)',(key_hash,))
            self.assertEqual(query(self.owner,'1.1.1.1')['status'],'local_quota_deferred')
            self.assertEqual(remote.call_count,1)

    def test_abuseipdb_without_virustotal(self):
        import os
        from ioc_analyzer.reputation_multi import candidates
        from ioc_analyzer.core import extract
        text=b'portal.example 8.8.8.8';identifier=self.job(message=text)
        selected=[i['id'] for i in candidates(extract(text.decode())) if i['kind']=='ip']
        with connect() as db:db.execute('UPDATE jobs SET options=%s WHERE id=%s',(Jsonb({'reputation':False,'abuseipdb':True,'reputation_selection':selected}),identifier))
        with patch.dict(os.environ,{'ABUSEIPDB_API_KEY':'','IOC_EXTERNAL_ENRICHMENT':'disabled'}):process_one()
        row=self.get(identifier)
        self.assertFalse(row['report']['reputation']['requested'])
        self.assertEqual(row['report']['abuseipdb']['results'][0]['status'],'blocked_by_policy')
        self.assertEqual(row['status'],'completed_with_issues')


    @isolated_storage_contract
    def test_abuseipdb_cache_owner_isolation(self):
        import os
        from .abuse_store import query
        other=uuid4()
        with connect() as db:db.execute('INSERT INTO users VALUES (%s,%s,%s)',(other,'abuse-other','not-a-login-hash'))
        result=dict(source='AbuseIPDB',indicator='8.8.8.8',status='found',cached=False)
        with patch.dict(os.environ,{'ABUSEIPDB_API_KEY':'owner-isolation'}),patch('web.abuse_store.lookup',return_value=result) as remote:
            query(self.owner,'8.8.8.8')
            self.assertTrue(query(self.owner,'8.8.8.8')['cached'])
            self.assertFalse(query(other,'8.8.8.8')['cached'])
            self.assertEqual(remote.call_count,2)

    @isolated_storage_contract
    def test_abusech_cache_owner_service_and_key_isolation(self):
        from .abusech_store import query
        other=uuid4()
        with connect() as db:db.execute('INSERT INTO users VALUES (%s,%s,%s)',(other,'abusech-other','not-a-login-hash'))
        def response(service,kind,value,key):return dict(source=service,indicator_type=kind,indicator=value,status='not_found',records=[],cached=False)
        with patch.dict(os.environ,{'ABUSECH_AUTH_KEY':'abusech-cache-key'}),patch('web.abusech_store.lookup',side_effect=response) as remote:
            self.assertFalse(query(self.owner,'URLhaus','domain','example.com')['cached'])
            self.assertTrue(query(self.owner,'URLhaus','domain','example.com')['cached'])
            self.assertFalse(query(self.owner,'ThreatFox','domain','example.com')['cached'])
            self.assertFalse(query(other,'URLhaus','domain','example.com')['cached'])
            with patch.dict(os.environ,{'ABUSECH_AUTH_KEY':'changed-key'}):
                self.assertFalse(query(self.owner,'URLhaus','domain','example.com')['cached'])
            self.assertEqual(remote.call_count,4)

    @isolated_storage_contract
    def test_abusech_shared_budget_does_not_call_either_service(self):
        import hashlib
        from .abusech_store import query
        fingerprint=hashlib.sha256(b'abusech-budget').hexdigest()
        with connect() as db:
            for service in ('URLhaus','ThreatFox'):
                for _ in range(3):db.execute('INSERT INTO abusech_requests(service,key_hash) VALUES (%s,%s)',(service,fingerprint))
        with patch.dict(os.environ,{'ABUSECH_AUTH_KEY':'abusech-budget'}),patch('web.abusech_store.lookup') as remote:
            for service in ('URLhaus','ThreatFox'):
                self.assertEqual(query(self.owner,service,'domain','example.com')['status'],'local_quota_deferred')
            remote.assert_not_called()

    def test_abusech_service_failure_keeps_other_service_and_local_report(self):
        from ioc_analyzer.reputation_multi import candidates
        from ioc_analyzer.core import extract
        identifier=self.job()
        selected=[candidates(extract('portal.example'))[0]['id']]
        with connect() as db:db.execute('UPDATE jobs SET options=%s WHERE id=%s',(Jsonb({'urlhaus':True,'threatfox':True,'reputation_selection':selected}),identifier))
        self.approve(identifier)
        def response(owner,service,kind,value):return dict(source=service,indicator_type=kind,indicator=value,status='timeout' if service=='URLhaus' else 'not_found',records=[],cached=False)
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'enabled'}),patch('web.abusech_store.query',side_effect=response) as remote:
            process_one()
            self.assertEqual(remote.call_count,2)
        row=self.get(identifier)
        self.assertEqual(row['status'],'completed_with_issues')
        self.assertEqual(row['report']['summary']['matched_events'],1)
        self.assertEqual(row['report']['abusech']['ThreatFox']['results'][0]['status'],'not_found')
        self.assertFalse(row['report']['reputation']['requested'])

    @isolated_storage_contract
    def test_abusech_expired_cache_refresh_and_failure_not_cached(self):
        from .abusech_store import query
        result=dict(source='URLhaus',indicator_type='domain',indicator='example.com',status='not_found',records=[],cached=False)
        with patch.dict(os.environ,{'ABUSECH_AUTH_KEY':'abusech-expiry'}),patch('web.abusech_store.lookup',return_value=result) as remote:
            query(self.owner,'URLhaus','domain','example.com')
            with connect() as db:db.execute("UPDATE abusech_cache SET fetched_at=now()-interval '2 hours'")
            remote.return_value=dict(result,status='timeout')
            self.assertEqual(query(self.owner,'URLhaus','domain','example.com')['status'],'timeout')
            self.assertEqual(query(self.owner,'URLhaus','domain','example.com')['status'],'timeout')
            self.assertEqual(remote.call_count,3)

    def approve(self,identifier):
        from .privacy import disclosure_plan,now
        from .app import message_observables
        row=self.get(identifier);options=dict(row['options'])
        manifest=disclosure_plan(message_observables(bytes(row['message']),row['message_name']),options.get('reputation_selection') or [],options)
        options['sharing_consent']=dict(version=1,message_sha256=hashlib.sha256(bytes(row['message'])).hexdigest(),review_id=str(uuid4()),reviewed_at_utc=now(),acknowledged_at_utc=now(),acknowledged=True,manifest=manifest)
        with connect() as db:db.execute('UPDATE jobs SET options=%s WHERE id=%s',(Jsonb(options),identifier))

    def sharing_job(self):
        from ioc_analyzer.reputation_multi import candidates
        from ioc_analyzer.core import extract
        identifier=self.job()
        options={'urlhaus':True,'reputation_selection':[candidates(extract('portal.example'))[0]['id']]}
        with connect() as db:db.execute('UPDATE jobs SET options=%s WHERE id=%s',(Jsonb(options),identifier))
        return identifier

    def sharing_review(self,identifier):
        from .app import save_review
        row=self.get(identifier)
        return save_review(self.owner,bytes(row['message']),row['message_name'],row['options']['reputation_selection'],row['options'])

    def approve_review(self,identifier,review):
        from .app import consume_review
        row=self.get(identifier);options=dict(row['options'])
        with connect() as db:
            options['sharing_consent']=consume_review(db,self.owner,review['review_id'],True,bytes(row['message']),review['manifest'])
            db.execute('UPDATE jobs SET options=%s WHERE id=%s',(Jsonb(options),identifier))

    def test_sharing_review_is_single_use(self):
        from fastapi import HTTPException
        identifier=self.sharing_job()
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'enabled'}):review=self.sharing_review(identifier)
        self.approve_review(identifier,review)
        with self.assertRaises(HTTPException):self.approve_review(identifier,review)

    def test_sharing_review_expiry_and_owner_binding(self):
        from fastapi import HTTPException
        from .app import consume_review
        identifier=self.sharing_job()
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'enabled'}):review=self.sharing_review(identifier)
        with connect() as db:
            with self.assertRaises(HTTPException):consume_review(db,uuid4(),review['review_id'],True,b'portal.example',review['manifest'])
            db.execute("UPDATE sharing_reviews SET expires=now()-interval '1 second'")
        with self.assertRaises(HTTPException):self.approve_review(identifier,review)

    def test_sharing_audit_committed_before_network_and_cache_avoids_resend(self):
        from .abusech_store import query
        from .privacy import sharing_scope,audit_rows
        identifier=self.sharing_job()
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'enabled','ABUSECH_AUTH_KEY':'audit-test-key'}):
            review=self.sharing_review(identifier);self.approve_review(identifier,review)
            def response(service,kind,value,key):
                rows=audit_rows(identifier,self.owner)
                self.assertEqual(len(rows),1);self.assertEqual(rows[0]['outcome'],'attempt_started')
                return dict(source=service,indicator_type=kind,indicator=value,status='not_found',records=[],cached=False)
            with patch('web.abusech_store.lookup',side_effect=response) as remote:process_one()
            row=self.get(identifier)
            self.assertEqual(row['status'],'completed')
            self.assertEqual(row['report']['privacy']['audit_events'][0]['outcome'],'not_found')
            self.assertNotIn('audit-test-key',str(row['report']))
            with sharing_scope(row,review['manifest'],True),patch('web.abusech_store.lookup') as remote:
                self.assertTrue(query(self.owner,'URLhaus','domain','portal.example')['cached'])
                remote.assert_not_called()
            self.assertEqual(len(audit_rows(identifier,self.owner)),1)
            self.assertEqual(audit_rows(identifier,uuid4()),[])

    def test_policy_blocks_already_reviewed_queued_job(self):
        identifier=self.sharing_job()
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'enabled'}):
            review=self.sharing_review(identifier);self.approve_review(identifier,review)
        with patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'disabled','ABUSECH_AUTH_KEY':'key'}),patch('web.abusech_store.lookup') as remote:
            process_one();remote.assert_not_called()
        row=self.get(identifier)
        self.assertEqual(row['report']['summary']['matched_events'],1)
        self.assertEqual(row['report']['abusech']['URLhaus']['results'][0]['status'],'blocked_by_policy')
        self.assertEqual(row['report']['privacy']['audit_events'],[])

    def test_external_rerun_requires_new_review_and_local_rerun_is_available(self):
        from fastapi.testclient import TestClient
        from .app import app
        identifier=self.sharing_job();client=TestClient(app)
        try:
            with patch('web.app.owner',return_value=self.owner),patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'enabled'}):
                result=client.post('/api/jobs/'+str(identifier)+'/rerun',headers={'X-IOC-Client':'web'},json={})
                self.assertEqual(result.status_code,400)
                review=client.post('/api/jobs/'+str(identifier)+'/sharing-review',headers={'X-IOC-Client':'web'})
                self.assertEqual(review.status_code,200)
                rerun=client.post('/api/jobs/'+str(identifier)+'/rerun',headers={'X-IOC-Client':'web'},json={'sharing_review':review.json()['review_id'],'sharing_acknowledged':True})
                self.assertEqual(rerun.status_code,202)
                self.assertTrue(self.get(rerun.json()['id'])['options']['sharing_consent']['acknowledged'])
            with patch('web.app.owner',return_value=self.owner),patch.dict(os.environ,{'IOC_EXTERNAL_ENRICHMENT':'disabled'}):
                local=client.post('/api/jobs/'+str(identifier)+'/rerun',headers={'X-IOC-Client':'web'},json={'local_only':True})
                self.assertEqual(local.status_code,202)
                options=self.get(local.json()['id'])['options']
                self.assertFalse(options['urlhaus']);self.assertNotIn('sharing_consent',options)
        finally:client.close()

    def test_sharing_endpoints_are_owner_scoped(self):
        from fastapi.testclient import TestClient
        from .app import app
        identifier=self.sharing_job();other=uuid4()
        with connect() as db:db.execute('INSERT INTO users VALUES (%s,%s,%s)',(other,'sharing-other','not-a-login-hash'))
        client=TestClient(app)
        try:
            with patch('web.app.owner',return_value=other):
                self.assertEqual(client.get('/api/jobs/'+str(identifier)+'/sharing').status_code,404)
                self.assertEqual(client.post('/api/jobs/'+str(identifier)+'/sharing-review',headers={'X-IOC-Client':'web'}).status_code,404)
        finally:client.close()

    def test_interpretation_persists_with_original_evidence_references(self):
        from ioc_analyzer.interpretation import pointer
        identifier=self.job()
        process_one()
        report=self.get(identifier)['report'];view=report['interpretation']
        self.assertEqual(view['basis_report_id'],report['report_id'])
        self.assertEqual(view['totals']['matched_events'],report['summary']['matched_events'])
        reference=view['findings'][0]['event_refs'][0]
        self.assertEqual(pointer(report,reference['path'])['query_key'],'portal.example')
        self.assertEqual(reference['line'],1)

    def test_legacy_interpretation_view_and_pdf_do_not_rewrite_saved_json(self):
        from fastapi.testclient import TestClient
        from .app import app
        identifier=self.job();process_one()
        with connect() as db:db.execute("UPDATE jobs SET report=report-'interpretation' WHERE id=%s",(identifier,))
        before=self.get(identifier)['report'];client=TestClient(app)
        try:
            with patch('web.app.owner',return_value=self.owner),patch('urllib.request.OpenerDirector.open',side_effect=AssertionError('No external request')):
                result=client.get('/api/jobs/'+str(identifier))
                self.assertEqual(result.status_code,200)
                self.assertEqual(result.json()['interpretation_origin'],'derived_from_saved_report')
                self.assertEqual(result.json()['report'],before)
                pdf=client.get('/api/jobs/'+str(identifier)+'/pdf')
                self.assertEqual(pdf.status_code,200);self.assertTrue(pdf.content.startswith(b'%PDF-'))
            self.assertEqual(self.get(identifier)['report'],before)
        finally:client.close()
