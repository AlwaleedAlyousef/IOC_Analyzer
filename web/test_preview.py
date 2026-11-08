import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from web.app import app

class PreviewTests(unittest.TestCase):
    def setUp(self):self.client=TestClient(app)
    def tearDown(self):self.client.close()
    def test_preview_is_authenticated_and_does_not_query_provider(self):
        with patch('web.app.owner',return_value='test-owner'),patch('web.reputation_store.query') as remote:
            response=self.client.post('/api/preview',headers={'X-IOC-Client':'web'},files={'message':('test.txt',b'example.com 8.8.8.8','text/plain')})
            self.assertEqual(response.status_code,200)
            self.assertEqual(len(response.json()['candidates']),2)
            remote.assert_not_called()
    def test_forged_selection_rejected_before_database_write(self):
        with patch('web.app.owner',return_value='test-owner'),patch('web.app.connect') as db:
            response=self.client.post('/api/jobs',headers={'X-IOC-Client':'web'},files={'message':('test.txt',b'example.com','text/plain'),'dns':('dns.jsonl',b'{}','text/plain')},data={'reputation':'true','reputation_selection':'["forged"]'})
            self.assertEqual(response.status_code,400)
            db.assert_not_called()

    def test_abuse_provider_requires_selected_global_ip(self):
        import json
        from ioc_analyzer.reputation_multi import candidates
        from ioc_analyzer.core import extract
        selected=[candidates(extract('example.com'))[0]['id']]
        with patch('web.app.owner',return_value='test-owner'),patch('web.app.connect') as db:
            response=self.client.post('/api/jobs',headers={'X-IOC-Client':'web'},files={'message':('test.txt',b'example.com','text/plain'),'dns':('dns.jsonl',b'{}','text/plain')},data={'abuseipdb':'true','reputation_selection':json.dumps(selected)})
            self.assertEqual(response.status_code,400)
            db.assert_not_called()

    def test_abusech_forged_selection_rejected_before_database_write(self):
        for service in ('urlhaus','threatfox'):
            with patch('web.app.owner',return_value='test-owner'),patch('web.app.connect') as db:
                response=self.client.post('/api/jobs',headers={'X-IOC-Client':'web'},files={'message':('test.txt',b'example.com','text/plain'),'dns':('dns.jsonl',b'{}','text/plain')},data={service:'true','reputation_selection':'["forged"]'})
                self.assertEqual(response.status_code,400)
                db.assert_not_called()

    def test_abusech_options_are_saved_without_other_providers(self):
        import json
        from ioc_analyzer.reputation_multi import candidates
        from ioc_analyzer.core import extract
        selected=[candidates(extract('example.com'))[0]['id']]
        with patch('web.app.privacy.external_enabled',return_value=True),patch('web.app.consume_review',return_value={'acknowledged':True}),patch('web.app.owner',return_value='test-owner'),patch('web.app.connect') as db:
            response=self.client.post('/api/jobs',headers={'X-IOC-Client':'web'},files={'message':('test.txt',b'example.com','text/plain'),'dns':('dns.jsonl',b'{}','text/plain')},data={'urlhaus':'true','threatfox':'true','reputation_selection':json.dumps(selected)})
            self.assertEqual(response.status_code,202)
            options=db.return_value.__enter__.return_value.execute.call_args.args[1][-1].obj
            self.assertTrue(options['urlhaus']);self.assertTrue(options['threatfox'])
            self.assertFalse(options['reputation']);self.assertFalse(options['abuseipdb'])
