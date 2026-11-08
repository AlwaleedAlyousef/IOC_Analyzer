import io
import json
import socket
import unittest
import urllib.error
from unittest.mock import Mock,patch
from ioc_analyzer.core import extract
from ioc_analyzer.reputation import lookup,enrich,MAX_RESPONSE

SHA='a'*64

def payload():
    return {'data':{'id':SHA,'type':'file','attributes':{'sha256':SHA,'last_analysis_stats':{'malicious':2,'undetected':5},'last_analysis_date':1,'meaningful_name':'example.bin'}}}

class Response(io.BytesIO):
    status=200

def opener(data):
    return Mock(open=Mock(return_value=Response(json.dumps(data).encode())))

class ReputationTests(unittest.TestCase):
    def test_opt_out_is_offline(self):
        with patch('socket.socket',side_effect=AssertionError('No network')):
            query=Mock()
            result=enrich(extract(SHA),False,query)
            query.assert_not_called()
            self.assertEqual(result['status'],'disabled')
    def test_missing_key_does_not_send_request(self):
        client=Mock()
        result=lookup(SHA,'',client)
        client.open.assert_not_called()
        self.assertIsNone(result['lookup_time_utc'])
        self.assertEqual(result['status'],'not_configured')
    def test_existing_report_identity_and_request(self):
        client=opener(payload())
        result=lookup(SHA,'test-key',client)
        request=client.open.call_args.args[0]
        self.assertEqual(request.get_method(),'GET')
        self.assertIsNone(request.data)
        self.assertEqual(request.full_url,'https://www.virustotal.com/api/v3/files/'+SHA)
        self.assertEqual(client.open.call_args.kwargs['timeout'],15)
        self.assertEqual(result['status'],'found')
        self.assertEqual(result['analysis_stats']['malicious'],2)
        self.assertEqual(result['last_analysis_time_utc'],'1970-01-01T00:00:01+00:00')
        self.assertNotIn('test-key',json.dumps(result))
    def test_identity_and_stats_rejected(self):
        variants=[]
        p=payload();p['data']['id']='b'*64;variants.append(p)
        p=payload();p['data']['attributes']['sha256']='b'*64;variants.append(p)
        p=payload();p['data']['type']='domain';variants.append(p)
        for n in (True,-1,'2'):
            p=payload();p['data']['attributes']['last_analysis_stats']={'malicious':n};variants.append(p)
        for p in variants:self.assertEqual(lookup(SHA,'key',opener(p))['status'],'invalid_response')
    def test_http_outcomes(self):
        for code,status in [(404,'not_found'),(401,'authentication_failed'),(403,'forbidden'),(429,'rate_limited'),(503,'server_error'),(302,'http_error')]:
            client=Mock();client.open.side_effect=urllib.error.HTTPError('https://example.test',code,'failure',{},None)
            self.assertEqual(lookup(SHA,'key',client)['status'],status)
    def test_network_and_timeout(self):
        for exc,status in [(TimeoutError(),'timeout'),(urllib.error.URLError('failed'),'network_error'),(urllib.error.URLError(socket.timeout()),'timeout')]:
            client=Mock();client.open.side_effect=exc
            self.assertEqual(lookup(SHA,'key',client)['status'],status)
    def test_bounded_response(self):
        client=Mock(open=Mock(return_value=Response(b'x'*(MAX_RESPONSE+1))))
        self.assertEqual(lookup(SHA,'key',client)['status'],'invalid_response')
    def test_invalid_json_and_missing_stats(self):
        self.assertEqual(lookup(SHA,'key',Mock(open=Mock(return_value=Response(b'not-json'))))['status'],'invalid_response')
        p=payload();p['data']['attributes'].pop('last_analysis_stats')
        r=lookup(SHA,'key',opener(p))
        self.assertEqual(r['status'],'found');self.assertIsNone(r['analysis_stats'])
    def test_duplicates_limit_headers_and_other_types(self):
        obs=extract(SHA+' '+SHA+' '+'b'*64+' '+'c'*64+' '+'d'*64+' example.test 192.0.2.1')
        query=Mock(side_effect=lambda h:dict(indicator=h,status='not_found'))
        result=enrich(obs,True,query)
        self.assertEqual(query.call_count,3)
        self.assertEqual(result['results'][0]['occurrence_indices'],[0,1])
        self.assertEqual(result['results'][-1]['status'],'skipped_limit')
        obs=extract(SHA);obs['occurrences'][0]['context']='header:Subject'
        query.reset_mock();result=enrich(obs,True,query)
        query.assert_not_called();self.assertEqual(result['status'],'no_eligible_hashes')
    def test_invalid_hash_rejected_before_request(self):
        with self.assertRaises(ValueError):lookup('../invalid','key',Mock())
