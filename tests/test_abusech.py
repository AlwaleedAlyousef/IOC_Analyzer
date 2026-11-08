"""Offline contract tests; no keys, submissions or malware downloads."""
import io
import json
import unittest
import urllib.error
from ioc_analyzer.abusech import lookup, parse, request_spec, enrich, MAX_RECORDS
from ioc_analyzer.core import extract
from ioc_analyzer.reputation_multi import candidates

HASH='a'*64
URL='https://example.com/Login?Token=AbC'

class Response(io.BytesIO):
    status=200

class Transport:
    def __init__(self,payload=None,error=None):self.payload=payload;self.error=error;self.requests=[]
    def open(self,request,timeout):
        self.requests.append(request)
        if self.error:raise self.error
        return Response(json.dumps(self.payload).encode())

class AbuseCHTests(unittest.TestCase):
    def test_urlhaus_routes_and_encoded_url(self):
        from urllib.parse import parse_qs
        for kind,value,route,field in [('url',URL,'url','url'),('domain','example.com','host','host'),('ip','8.8.8.8','host','host'),('md5','a'*32,'payload','md5_hash'),('sha256',HASH,'payload','sha256_hash')]:
            url,body,_=request_spec('URLhaus',kind,value)
            self.assertEqual(url,'https://urlhaus-api.abuse.ch/v1/'+route+'/')
            self.assertEqual(parse_qs(body.decode()),{field:[value]})

    def test_threatfox_exact_search_and_hash_relation_query(self):
        self.assertEqual(json.loads(request_spec('ThreatFox','url',URL)[1]),{'query':'search_ioc','search_term':URL,'exact_match':True})
        self.assertEqual(json.loads(request_spec('ThreatFox','sha256',HASH)[1]),{'query':'search_hash','hash':HASH})

    def test_unsupported_sha1_and_non_global_ip_send_nothing(self):
        transport=Transport()
        for service in ('URLhaus','ThreatFox'):
            self.assertEqual(lookup(service,'sha1','a'*40,'key',transport)['status'],'unsupported')
            self.assertEqual(lookup(service,'ip','127.0.0.1','key',transport)['status'],'unsupported')
        self.assertEqual(lookup('URLhaus','ip','2606:4700:4700::1111','key',transport)['status'],'unsupported')
        self.assertEqual(transport.requests,[])

    def test_missing_key_has_no_request_timestamp(self):
        transport=Transport()
        result=lookup('URLhaus','url',URL,'',transport)
        self.assertEqual(result['status'],'not_configured')
        self.assertIsNone(result['lookup_time_utc']);self.assertFalse(transport.requests)

    def test_url_identity_and_case_are_preserved(self):
        transport=Transport({'query_status':'ok','url':URL,'date_added':'2026-11-08 12:00:00 UTC','tags':['sample']})
        result=lookup('URLhaus','url',URL,'private-key',transport)
        self.assertEqual(result['status'],'found')
        self.assertEqual(result['records'][0]['relation'],'direct_url_match')
        self.assertEqual(transport.requests[0].get_header('Auth-key'),'private-key')
        self.assertNotIn('private-key',json.dumps(result))
        with self.assertRaises(ValueError):parse('URLhaus','url',URL,{'query_status':'ok','url':URL.lower()})

    def test_url_payload_label_is_related_not_selected_hash_match(self):
        result=parse('URLhaus','url',URL,{'query_status':'ok','url':URL,'payloads':[{'response_sha256':HASH,'signature':'ExampleFamily'}]})
        related=result['records'][1]
        self.assertEqual(related['signature'],'ExampleFamily')
        self.assertEqual(related['relation'],'payload_observed_at_selected_url')
        self.assertFalse(related['identity_verified'])

    def test_host_query_does_not_match_similar_host(self):
        result=parse('URLhaus','domain','example.com',{'query_status':'ok','urls':[{'url':'https://example.com/a'},{'url':'https://example.com.evil.test/b'}]})
        self.assertEqual(len(result['records']),1)
        self.assertEqual(result['records'][0]['relation'],'url_on_selected_host')

    def test_host_only_mismatch_is_invalid_not_not_found(self):
        with self.assertRaises(ValueError):parse('URLhaus','domain','example.com',{'query_status':'ok','urls':[{'url':'https://other.example/a'}]})

    def test_payload_hash_requires_echo_and_limits_associations(self):
        payload={'query_status':'ok','sha256_hash':HASH,'signature':'ExampleFamily','urls':[{'url':'https://example.com/'+str(i)} for i in range(30)]}
        result=parse('URLhaus','sha256',HASH,payload)
        self.assertEqual(len(result['records']),MAX_RECORDS)
        self.assertTrue(result['truncated']);self.assertEqual(result['returned_relationships'],31)
        self.assertEqual(result['records'][0]['relation'],'direct_payload_hash_match')
        payload['sha256_hash']='b'*64
        with self.assertRaises(ValueError):parse('URLhaus','sha256',HASH,payload)

    def test_threatfox_domain_filters_lookalikes(self):
        result=parse('ThreatFox','domain','example.com',{'query_status':'ok','data':[{'ioc':'example.com','ioc_type':'domain','malware_printable':'ExampleFamily','confidence_level':80},{'ioc':'example.com.evil.test','ioc_type':'domain'}]})
        self.assertEqual(len(result['records']),1)
        self.assertEqual(result['records'][0]['provider_confidence'],80)
        self.assertEqual(result['records'][0]['malware_printable'],'ExampleFamily')

    def test_threatfox_ip_port_is_explicit_relationship(self):
        result=parse('ThreatFox','ip','8.8.8.8',{'query_status':'ok','data':[{'ioc':'8.8.8.8:443','ioc_type':'ip:port'},{'ioc':'1.1.1.1:443','ioc_type':'ip:port'}]})
        self.assertEqual(len(result['records']),1)
        self.assertEqual(result['records'][0]['relation'],'selected_ip_with_observed_port')
        with self.assertRaises(ValueError):parse('ThreatFox','ip','8.8.8.8',{'query_status':'ok','data':[{'ioc':'8.8.8.8:99999','ioc_type':'ip:port'}]})

    def test_hash_search_without_echo_retains_only_attributed_relationship(self):
        result=parse('ThreatFox','sha256',HASH,{'query_status':'ok','data':[{'ioc':'example.com','ioc_type':'domain','malware':'test.family'}]})
        record=result['records'][0]
        self.assertEqual(record['relation'],'provider_hash_search_relation')
        self.assertFalse(record['identity_verified'])

    def test_hash_search_with_mismatched_echo_is_rejected(self):
        with self.assertRaises(ValueError):parse('ThreatFox','sha256',HASH,{'query_status':'ok','data':[{'ioc':'example.com','ioc_type':'domain','malware_samples':[{'sha256_hash':'b'*64}]}]})

    def test_unknown_and_error_statuses_are_not_negative_findings(self):
        for status,expected in [('no_results','not_found'),('no_result','not_found'),('auth_key_invalid','authentication_failed'),('unknown','provider_error')]:
            self.assertEqual(parse('URLhaus','url',URL,{'query_status':status})['status'],expected)

    def test_http_failure_and_timeout(self):
        for code,status in [(401,'authentication_failed'),(403,'forbidden'),(429,'rate_limited'),(503,'server_error')]:
            transport=Transport(error=urllib.error.HTTPError('https://provider.invalid',code,'error',{},None))
            self.assertEqual(lookup('ThreatFox','domain','example.com','key',transport)['status'],status)
        self.assertEqual(lookup('ThreatFox','domain','example.com','key',Transport(error=TimeoutError()))['status'],'timeout')

    def test_malformed_response_is_not_cached_success(self):
        for payload in [[],{'query_status':'ok','data':'bad'},{'query_status':'ok','data':[{'ioc':'example.com','ioc_type':'domain','confidence_level':101}]}]:
            self.assertEqual(lookup('ThreatFox','domain','example.com','key',Transport(payload))['status'],'invalid_response')

    def test_explicit_selection_and_service_independence(self):
        obs=extract('example.com other.example')
        chosen=candidates(obs)[0]
        calls=[]
        def query(service,kind,value):
            calls.append((service,kind,value))
            return {'status':'timeout' if service=='URLhaus' else 'not_found','records':[]}
        result=enrich(obs,[chosen['id']],['URLhaus','ThreatFox'],query)
        self.assertEqual(calls,[('URLhaus','domain','example.com'),('ThreatFox','domain','example.com')])
        self.assertEqual(result['URLhaus']['results'][0]['status'],'timeout')
        self.assertEqual(result['ThreatFox']['results'][0]['status'],'not_found')
        self.assertEqual(result['ThreatFox']['results'][0]['occurrence_indices'],chosen['occurrence_indices'])
        with self.assertRaises(ValueError):enrich(obs,['forged'],['URLhaus'],query)

    def test_response_size_and_redirect_policy(self):
        from ioc_analyzer.reputation import MAX_RESPONSE, NoRedirect
        class Oversized:
            def open(self,request,timeout):return Response(b' '*(MAX_RESPONSE+1))
        self.assertEqual(lookup('URLhaus','url',URL,'key',Oversized())['status'],'invalid_response')
        self.assertIsNone(NoRedirect().redirect_request(None,None,302,'Moved',{},'https://other.example/'))

    def test_matching_sample_hash_is_saved_as_verifiable_evidence(self):
        result=parse('ThreatFox','sha256',HASH,{'query_status':'ok','data':[{'ioc':'example.com','ioc_type':'domain','malware_samples':[{'sha256_hash':HASH}]}]})
        self.assertEqual(result['records'][0]['matched_sample_hash'],HASH)
        self.assertTrue(result['records'][0]['identity_verified'])
        self.assertEqual(result['records'][0]['relation'],'provider_hash_search_relation')

    def test_url_response_shape_mismatch_is_invalid(self):
        result=lookup('URLhaus','url',URL,'key',Transport({'query_status':'ok','url':URL,'payloads':'bad'}))
        self.assertEqual(result['status'],'invalid_response')
