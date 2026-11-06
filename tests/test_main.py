import contextlib
import copy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import requests
import main

HASH = 'a' * 64
PAYLOAD = {'data': {'id': HASH, 'type': 'file', 'attributes': {
    'sha256': HASH, 'last_analysis_stats': {'malicious': 2, 'undetected': 10}}}}

class LookupTests(unittest.TestCase):
    def run_cli(self, status=200, payload=None, value=HASH, key='test-only', error=None):
        with tempfile.TemporaryDirectory() as td:
            response = Mock(status_code=status)
            response.json.return_value = PAYLOAD if payload is None else payload
            with patch.dict(os.environ, {'VT_API_KEY': key}), \
                 patch('sys.argv', ['main.py', '--hash', value, '--output-dir', td]), \
                 patch('main.requests.get', return_value=response, side_effect=error) as get, \
                 contextlib.redirect_stdout(io.StringIO()):
                result = main.main()
            files = list(Path(td).glob('*.json'))
            reports = [json.loads(f.read_text()) for f in files]
            return result, reports, get

    def test_invalid_hash_does_not_send(self):
        for value in ['bad', 'a'*63, 'g'*64, '../file']:
            with self.subTest(value=value):
                rc, reports, get = self.run_cli(value=value)
                self.assertEqual(rc, 1); self.assertFalse(reports); get.assert_not_called()

    def test_blank_key_does_not_send(self):
        rc, reports, get = self.run_cli(key='  ')
        self.assertEqual(rc, 1); get.assert_not_called()

    def test_success_and_normalization(self):
        rc, reports, get = self.run_cli(value='  '+HASH.upper()+'  ')
        self.assertEqual(rc, 0)
        self.assertEqual(reports[0]['source_report_id'], HASH)
        self.assertEqual(reports[0]['analysis_stats']['malicious'], 2)
        self.assertNotIn('test-only', json.dumps(reports))
        self.assertEqual(get.call_args.kwargs['timeout'], 15)
        self.assertFalse(get.call_args.kwargs['allow_redirects'])

    def test_not_found_is_saved(self):
        rc, reports, _ = self.run_cli(status=404)
        self.assertEqual(rc, 0)
        self.assertEqual(reports[0]['lookup_status'], 'not_found')
        self.assertNotIn('analysis_stats', reports[0])

    def test_http_errors(self):
        for status in [301,401,403,429,500]:
            with self.subTest(status=status):
                rc, reports, _ = self.run_cli(status=status)
                self.assertEqual(rc, 1); self.assertFalse(reports)

    def test_network_errors(self):
        for error in [requests.exceptions.Timeout(), requests.exceptions.ConnectionError()]:
            rc, reports, _ = self.run_cli(error=error)
            self.assertEqual(rc, 1); self.assertFalse(reports)

    def test_identity_mismatch(self):
        for field, value in [('id','b'*64),('type','url'),('id',None)]:
            payload = copy.deepcopy(PAYLOAD); payload['data'][field] = value
            rc, reports, _ = self.run_cli(payload=payload)
            self.assertEqual(rc, 1); self.assertFalse(reports)

    def test_conflicting_attribute_hash(self):
        payload = copy.deepcopy(PAYLOAD); payload['data']['attributes']['sha256'] = 'b'*64
        self.assertEqual(self.run_cli(payload=payload)[0], 1)

    def test_bad_schema(self):
        for payload in [{}, [], {'data': None}, {'data': []}, {'data': {'id':HASH,'type':'file','attributes':[]}}]:
            self.assertEqual(self.run_cli(payload=payload)[0], 1)

    def test_bad_statistics(self):
        for stats in [[], {'malicious':-1}, {'malicious':True}, {'malicious':'2'}, {'malicious':1.5}]:
            payload = copy.deepcopy(PAYLOAD); payload['data']['attributes']['last_analysis_stats'] = stats
            self.assertEqual(self.run_cli(payload=payload)[0], 1)

    def test_missing_statistics(self):
        payload = copy.deepcopy(PAYLOAD); payload['data']['attributes'].pop('last_analysis_stats')
        rc, reports, _ = self.run_cli(payload=payload)
        self.assertEqual(rc, 0); self.assertIsNone(reports[0]['analysis_stats'])

    def test_invalid_json(self):
        with patch('main.requests.models.Response.json', side_effect=ValueError('bad JSON')):
            # Exercise the actual Response JSON failure via the normal request boundary.
            response = requests.Response(); response.status_code = 200
            with patch('main.get_file_report', return_value=response):
                self.assertEqual(self.run_cli()[0], 1)

    def test_save_error(self):
        with patch('main.save_report', side_effect=OSError('read-only')):
            self.assertEqual(self.run_cli()[0], 1)
            self.assertEqual(self.run_cli(status=404)[0], 1)

    def test_timestamp(self):
        self.assertEqual(main.timestamp_to_utc(0), '1970-01-01T00:00:00+00:00')
        for value in [None, 'bad', 10**100]:
            self.assertIsNone(main.timestamp_to_utc(value))

if __name__ == '__main__':
    unittest.main()
