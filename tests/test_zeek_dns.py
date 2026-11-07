import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from ioc_analyzer.zeek_dns import parse_dns, main
BASE={'ts':1.25,'uid':'Ctest','id.orig_h':'192.0.2.10','query':'PORTAL.example.','answers':['203.0.113.10'],'rcode':0}
def encode(**changes):return (json.dumps(dict(BASE,**changes))+'\n').encode()
class ZeekDNSTests(unittest.TestCase):
 def test_evidence(self):
  data=encode();e=parse_dns(data)['events'][0]
  self.assertEqual(e['timestamp_utc'],'1970-01-01T00:00:01.250000+00:00');self.assertEqual(e['query_key'],'portal.example');self.assertEqual(e['evidence']['raw_line'].encode(),data)
 def test_bad_then_valid(self):
  r=parse_dns(b'{bad}\n'+encode());self.assertEqual(r['counts']['accepted_rows'],1);self.assertEqual(r['events'][0]['evidence']['line'],2)
 def test_missing_required(self):
  for field in ['ts','uid','id.orig_h']:
   b=BASE.copy();b.pop(field);self.assertEqual(parse_dns(json.dumps(b).encode())['counts']['rejected_rows'],1)
 def test_missing_query(self):
  b=BASE.copy();b.pop('query');e=parse_dns(json.dumps(b).encode())['events'][0];self.assertIsNone(e['query_key']);self.assertTrue(e['warnings'])
 def test_bad_types(self):
  for changes in [{'ts':True},{'ts':'1'},{'answers':'bad'},{'rejected':'false'},{'rcode':True},{'id.orig_h':123},{'query':[]}]:self.assertEqual(parse_dns(encode(**changes))['counts']['rejected_rows'],1)
 def test_special_query(self):
  e=parse_dns(encode(query='_sip._tcp.example'))['events'][0];self.assertIsNone(e['query_key']);self.assertTrue(e['warnings'])
 def test_ipv6(self):self.assertEqual(parse_dns(encode(**{'id.orig_h':'2001:db8::1'}))['events'][0]['client_ip'],'2001:db8::1')
 def test_duplicate_rows_order(self):self.assertEqual([e['timestamp_epoch'] for e in parse_dns(encode(ts=3)+encode(ts=1)+encode(ts=1))['events']],['3','1','1'])
 def test_duplicate_keys_and_nan(self):
  for data in [b'{"ts":1,"ts":2}\n',encode(ts=float('nan'))]:self.assertEqual(parse_dns(data)['counts']['rejected_rows'],1)
 def test_nxdomain(self):
  b=dict(BASE,rcode=3,rcode_name='NXDOMAIN');b.pop('answers');e=parse_dns(json.dumps(b).encode())['events'][0];self.assertEqual(e['rcode'],3);self.assertIsNone(e['answers'])
 def test_bom_crlf_offsets(self):
  data=b'\xef\xbb\xbf'+encode().replace(b'\n',b'\r\n')+b'\r\n'+encode();r=parse_dns(data);self.assertEqual(r['counts']['blank_lines'],1);e=r['events'][1]['evidence'];self.assertEqual(data[e['byte_start']:e['byte_end']].decode(),e['raw_line'])
 def test_invalid_encoding(self):self.assertEqual(parse_dns(b'\xff\n'+encode())['counts']['accepted_rows'],1)
 def test_limits(self):
  with patch('ioc_analyzer.zeek_dns.MAX_BYTES',1),self.assertRaises(ValueError):parse_dns(encode())
  with patch('ioc_analyzer.zeek_dns.MAX_LINE_BYTES',1):self.assertEqual(parse_dns(encode())['counts']['rejected_rows'],1)
 def test_offline(self):
  with patch('socket.socket',side_effect=AssertionError('Network forbidden')):self.assertEqual(len(parse_dns(encode())['events']),1)
 def test_cli(self):
  with tempfile.TemporaryDirectory() as td,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
   src=Path(td)/'dns.log';out=Path(td)/'report.json';src.write_bytes(encode()+b'bad\n');self.assertEqual(main([str(src),'--output',str(out)]),2);original=out.read_bytes()
   with self.assertRaises(SystemExit):main([str(src),'--output',str(out)])
   self.assertEqual(original,out.read_bytes())
