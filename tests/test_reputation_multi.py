import base64
import io
import json
import unittest
from unittest.mock import Mock,patch
from ioc_analyzer.core import extract
from ioc_analyzer.reputation_multi import lookup,candidates,validate_selection,enrich_selected

class Response(io.BytesIO):status=200

def client(payload):return Mock(open=Mock(return_value=Response(json.dumps(payload).encode())))

def data(kind,value):
    rid='a'*64 if kind in ('md5','sha1','sha256','url') else value
    attrs={'last_analysis_stats':{'malicious':0}}
    if kind in ('md5','sha1','sha256'):attrs[kind]=value;attrs['sha256']=rid
    if kind=='url':attrs['url']=value
    return {'data':{'id':rid,'type':'file' if kind in ('md5','sha1','sha256') else 'ip_address' if kind=='ip' else kind,'attributes':attrs}}

class MultiReputationTests(unittest.TestCase):
    def test_six_types_routes_and_identity(self):
        for kind,value,path in [('md5','b'*32,'files'),('sha1','b'*40,'files'),('sha256','a'*64,'files'),('ip','8.8.8.8','ip_addresses'),('domain','example.com','domains'),('url','https://example.com/Login?Token=AbC','urls')]:
            opener=client(data(kind,value));result=lookup(kind,value,'key',opener)
            self.assertEqual(result['status'],'found',(kind,result))
            request=opener.open.call_args.args[0]
            self.assertEqual(request.get_method(),'GET');self.assertIsNone(request.data)
            self.assertIn('/'+path+'/',request.full_url)
            if kind=='url':self.assertTrue(request.full_url.endswith(base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')))
    def test_identity_mismatches_rejected(self):
        for kind,value in [('md5','b'*32),('sha1','b'*40),('domain','example.com'),('ip','8.8.8.8'),('url','https://example.com/a')]:
            payload=data(kind,value)
            if kind in ('md5','sha1'):payload['data']['attributes'][kind]='c'*len(value)
            elif kind=='url':payload['data']['attributes']['url']='https://example.com/b'
            else:payload['data']['id']='wrong.example'
            self.assertEqual(lookup(kind,value,'key',client(payload))['status'],'invalid_response')
    def test_hash_identity_required_for_short_hashes(self):
        payload=data('md5','b'*32);del payload['data']['attributes']['md5']
        self.assertEqual(lookup('md5','b'*32,'key',client(payload))['status'],'invalid_response')
    def test_preview_is_local_and_deduplicated(self):
        with patch('socket.socket',side_effect=AssertionError('No network')):
            items=candidates(extract('example.com example.com 192.0.2.1 8.8.8.8 https://example.com/a?secret=123'))
        self.assertEqual(len(items),3)
        self.assertEqual(items[0]['occurrence_indices'],[0,1])
        self.assertTrue(items[-1]['sensitive'])
    def test_headers_and_long_urls_excluded(self):
        obs=extract('example.com https://example.com/'+ 'x'*2100)
        obs['occurrences'][0]['context']='header:From'
        self.assertEqual(candidates(obs),[])
    def test_only_selected_values_are_queried(self):
        obs=extract('example.com 8.8.8.8 '+'b'*32)
        items=candidates(obs);query=Mock(return_value={'status':'not_found'})
        result=enrich_selected(obs,[items[1]['id']],query)
        query.assert_called_once_with('ip','8.8.8.8')
        self.assertEqual(result['results'][0]['occurrence_indices'],[1])
    def test_forged_stale_duplicate_and_overlimit_rejected(self):
        obs=extract('example.com 8.8.8.8 '+'b'*32+' '+'a'*64)
        ids=[i['id'] for i in candidates(obs)]
        for selection in [['forged'],[ids[0],ids[0]],ids,'not-list']:
            with self.assertRaises(ValueError):validate_selection(obs,selection)
        with self.assertRaises(ValueError):validate_selection(extract('other.example'),[ids[0]])
    def test_no_key_and_private_ip_are_offline(self):
        opener=Mock();self.assertEqual(lookup('domain','example.com','',opener)['status'],'not_configured');opener.open.assert_not_called()
        with self.assertRaises(ValueError):lookup('ip','127.0.0.1','key',opener)
    def test_url_query_identity_remains_case_sensitive(self):
        value='https://example.com/a?Token=ABC';payload=data('url',value)
        payload['data']['attributes']['url']='https://example.com/a?Token=abc'
        self.assertEqual(lookup('url',value,'key',client(payload))['status'],'invalid_response')
