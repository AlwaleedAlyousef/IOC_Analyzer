import io,json,unittest,urllib.error
from unittest.mock import Mock
from ioc_analyzer.abuseipdb import lookup,enrich
from ioc_analyzer.core import extract
from ioc_analyzer.reputation_multi import candidates

class Response(io.BytesIO):status=200

def data():return {'data':{'ipAddress':'8.8.8.8','abuseConfidenceScore':0,'totalReports':0,'numDistinctUsers':0,'lastReportedAt':None}}
def client(payload):return Mock(open=Mock(return_value=Response(json.dumps(payload).encode())))

class AbuseTests(unittest.TestCase):
    def test_read_only_request_and_zero_values(self):
        opener=client(data());result=lookup('8.8.8.8','secret',opener)
        request=opener.open.call_args.args[0]
        self.assertEqual(request.get_method(),'GET');self.assertIsNone(request.data)
        self.assertIn('maxAgeInDays=30',request.full_url);self.assertNotIn('secret',request.full_url)
        self.assertEqual(result['status'],'found');self.assertEqual(result['total_reports'],0)
        self.assertEqual(result['abuse_confidence_score'],0);self.assertNotIn('secret',json.dumps(result))
    def test_missing_key_and_private_addresses(self):
        opener=Mock();self.assertEqual(lookup('8.8.8.8','',opener)['status'],'not_configured');opener.open.assert_not_called()
        for ip in ('127.0.0.1','192.0.2.1','10.0.0.1'):
            with self.assertRaises(ValueError):lookup(ip,'key',opener)
    def test_identity_and_score_validation(self):
        wrong=data();wrong['data']['ipAddress']='1.1.1.1'
        self.assertEqual(lookup('8.8.8.8','key',client(wrong))['status'],'invalid_response')
        for score in (True,-1,101,'0'):
            wrong=data();wrong['data']['abuseConfidenceScore']=score
            self.assertEqual(lookup('8.8.8.8','key',client(wrong))['status'],'invalid_response')
    def test_report_timestamps(self):
        payload=data();payload['data']['lastReportedAt']='2026-11-08T13:00:00+03:00'
        self.assertEqual(lookup('8.8.8.8','key',client(payload))['last_reported_at_utc'],'2026-11-08T10:00:00+00:00')
    def test_provider_http_failures(self):
        for code,status in ((401,'authentication_failed'),(429,'rate_limited'),(503,'server_error')):
            opener=Mock();opener.open.side_effect=urllib.error.HTTPError('https://example.test',code,'test',{},None)
            self.assertEqual(lookup('8.8.8.8','key',opener)['status'],status)
    def test_only_explicit_selected_ips_sent(self):
        obs=extract('example.com 8.8.8.8 1.1.1.1')
        selected=candidates(obs)
        query=Mock(return_value={'status':'found'})
        result=enrich(obs,[selected[0]['id'],selected[1]['id']],query)
        query.assert_called_once_with('8.8.8.8');self.assertEqual(len(result['excluded_indicators']),1)
    def test_missing_counts_are_unknown(self):
        payload=data();del payload['data']['totalReports']
        result=lookup('8.8.8.8','key',client(payload))
        self.assertEqual(result['status'],'found');self.assertIsNone(result['total_reports'])
