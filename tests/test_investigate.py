import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from ioc_analyzer.core import extract
from ioc_analyzer.email_input import extract_eml
from ioc_analyzer.zeek_dns import parse_dns
from ioc_analyzer.investigate import match_dns,main

def dns(query='portal.example',**kw):
 return (json.dumps(dict({'ts':1,'uid':'Ctest','id.orig_h':'192.0.2.10','query':query},**kw))+'\n').encode()
def match(text,data=None):return match_dns(extract(text),parse_dns(dns() if data is None else data))
class MatchingTests(unittest.TestCase):
 def test_exact_url_host(self):
  r=match('hxxps://PORTAL[.]example:8443/Login?A=1');self.assertEqual(r['summary']['matched_events'],1);self.assertEqual(r['matches'][0]['rule'],'dns_query_exact_v1')
 def test_similar_domains_excluded(self):
  for q in ['portal.example.attacker.test','notportal.example','child.portal.example']:
   self.assertEqual(match('portal.example',dns(q))['matches'],[])
 def test_duplicate_observables_not_double_counted(self):
  r=match('portal.example https://portal.example/a');self.assertEqual(len(r['matches']),1);self.assertEqual(r['matches'][0]['occurrence_indices'],[0,1])
 def test_duplicate_events_retained(self):self.assertEqual(len(match('portal.example',dns()+dns())['matches']),2)
 def test_nxdomain_is_not_success(self):
  r=match('portal.example',dns(rcode=3,rcode_name='NXDOMAIN'));self.assertEqual(len(r['matches']),1);self.assertEqual(r['evidence']['dns']['events'][0]['rcode'],3)
 def test_headers_default_excluded(self):
  obs=extract_eml(b'From: x@portal.example\nContent-Type: text/plain\n\nHello')
  self.assertFalse(match_dns(obs,parse_dns(dns()))['matches']);self.assertTrue(match_dns(obs,parse_dns(dns()),True)['matches'])
 def test_unsupported_indicators(self):
  r=match('192.0.2.10 '+ 'A'*64+' https://192.0.2.10/');self.assertFalse(r['matches']);self.assertEqual(len(r['excluded_occurrences']),3)
 def test_evidence_references(self):
  r=match('portal.example');m=r['matches'][0];e=r['evidence']['dns']['events'][m['event_index']];o=r['evidence']['observables']['occurrences'][m['occurrence_indices'][0]]
  self.assertEqual(e['evidence']['raw_line'].encode(),dns());self.assertEqual(o['raw'],'portal.example')
 def test_idn(self):self.assertTrue(match('bücher.example',dns('xn--bcher-kva.example.'))['matches'])
 def test_no_query_or_bad_rows(self):
  r=match('portal.example',b'bad\n'+dns(query=None));self.assertFalse(r['matches']);self.assertEqual(r['summary']['rejected_dns_rows'],1)
 def test_offline_cli_and_protection(self):
  with tempfile.TemporaryDirectory() as td,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()),patch('socket.socket',side_effect=AssertionError('offline')):
   p=Path(td);a=p/'message.txt';b=p/'dns.jsonl';out=p/'result.json';a.write_text('portal.example');b.write_bytes(dns()+b'bad\n');args=[str(a),'--dns',str(b),'--output',str(out)]
   self.assertEqual(main(args),2);self.assertIn('sha256',json.loads(out.read_text())['evidence']['observables']['source_file'])
   with self.assertRaises(SystemExit):main(args)
   with self.assertRaises(SystemExit):main([str(a),'--dns',str(b),'--output',str(b)])
 def test_match_limit(self):
  with patch('ioc_analyzer.investigate.MAX_MATCHES',0),self.assertRaises(ValueError):match('portal.example')
