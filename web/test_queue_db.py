"""Integration tests. Refuse execution against the application database."""
import os
import unittest
from unittest.mock import patch
from uuid import uuid4
from psycopg.types.json import Jsonb
from .db import connect, initialize
from .worker import claim, process_one

class QueueIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get('PGDATABASE','').startswith('ioc_test_'):
            raise RuntimeError('Use a dedicated ioc_test_ database, never the application database')
        initialize()

    def setUp(self):
        with connect() as db:
            db.execute('TRUNCATE abuse_cache,abuse_requests,vt_cache,vt_requests,sessions,jobs,users CASCADE')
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
        with patch.dict(os.environ,{'VT_API_KEY':''}):process_one()
        row=self.get(identifier)
        self.assertEqual(row['status'],'completed_with_issues')
        self.assertEqual(row['report']['summary']['matched_events'],1)
        self.assertEqual(row['report']['reputation']['results'][0]['status'],'not_configured')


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
        with patch.dict(os.environ,{'ABUSEIPDB_API_KEY':''}):process_one()
        row=self.get(identifier)
        self.assertFalse(row['report']['reputation']['requested'])
        self.assertEqual(row['report']['abuseipdb']['results'][0]['status'],'not_configured')
        self.assertEqual(row['status'],'completed_with_issues')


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
