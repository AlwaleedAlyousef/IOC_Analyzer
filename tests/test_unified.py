import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from ioc_analyzer.core import extract
from ioc_analyzer.zeek_dns import parse_dns
from ioc_analyzer.squid import parse_squid
from ioc_analyzer.unified import investigate, main

class UnifiedTests(unittest.TestCase):
    def setUp(self):
        self.obs=extract('https://portal.example/Login?Token=AbC portal.example')
        self.dns=parse_dns(b'\n'.join(json.dumps(dict(ts=t,uid=str(i),**{'id.orig_h':ip},query='portal.example')).encode() for i,(t,ip) in enumerate([(3,'192.0.2.1'),(1,'192.0.2.2'),(3,'192.0.2.1')])))
        self.proxy=parse_squid(b'2.000 10 192.0.2.1 TCP_MISS/200 10 GET https://portal.example/Login?Token=AbC - HIER_DIRECT/203.0.113.1 text/html\n')
    def test_order_and_groups(self):
        r=investigate(self.obs,self.dns,self.proxy)
        self.assertEqual([e['timestamp_epoch'] for e in r['timeline']],['1','2.000','3','3'])
        self.assertEqual(r['summary']['matched_events'],4)
        self.assertEqual(r['summary']['match_groups'],5)
        for event in r['timeline']:
            for i in event['match_indices']:
                m=r['matches'][i]
                self.assertEqual((m['source'],m['event_index']),(event['source'],event['event_index']))
    def test_inclusive_and_original_indices(self):
        r=investigate(self.obs,self.dns,self.proxy,start='1970-01-01T00:00:03Z',end='1970-01-01T03:00:03+03:00')
        self.assertEqual([e['event_index'] for e in r['timeline']],[0,2])
        self.assertEqual(len(r['evidence']['dns']['events']),3)
    def test_client(self):
        r=investigate(self.obs,self.dns,self.proxy,client='192.0.2.2')
        self.assertEqual(r['summary']['matched_events'],1)
        self.assertEqual(r['timeline'][0]['event_index'],1)
    def test_invalid_scope(self):
        for kwargs in ({'start':'1970-01-01T00:00:00'}, {'start':'bad'}, {'client':'bad'}, {'start':'1970-01-02T00:00:00Z','end':'1970-01-01T00:00:00Z'}):
            with self.assertRaises(ValueError): investigate(self.obs,self.dns,**kwargs)
    def test_no_logs(self):
        with self.assertRaises(ValueError): investigate(self.obs)
    def test_single_source_and_empty(self):
        self.assertEqual(investigate(self.obs,proxy=self.proxy)['summary']['matched_events'],1)
        self.assertEqual(investigate(self.obs,self.dns,client='192.0.2.99')['summary']['matched_events'],0)
    def test_no_mutation(self):
        before=json.dumps(self.dns)
        investigate(self.obs,self.dns,client='192.0.2.2')
        self.assertEqual(before,json.dumps(self.dns))
    def test_cli_log_formats_and_mapping(self):
        examples=Path(__file__).resolve().parents[1]/'examples'
        with tempfile.TemporaryDirectory() as directory,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            root=Path(directory)
            mapping=root/'map.json'
            mapping.write_text(json.dumps(dict(format='csv',fields=dict(timestamp='_time',client_ip='src',query='query'))))
            runs={
                'native':['--dns',str(examples/'dns-synthetic.jsonl')],
                'preset':['--dns',str(examples/'dns-ecs.jsonl'),'--dns-format','ecs-jsonl'],
                'mapped':['--dns',str(examples/'dns-splunk-cim.csv'),'--dns-format','mapped','--dns-mapping',str(mapping)],
            }
            reports={}
            for name,extra in runs.items():
                out=root/(name+'.json')
                self.assertEqual(main([str(examples/'message.eml'),*extra,'--output',str(out)]),0)
                reports[name]=json.loads(out.read_text(encoding='utf-8'))
            self.assertTrue(reports['native']['matches'])
            for name in ('preset','mapped'):
                self.assertEqual(reports[name]['matches'],reports['native']['matches'])
            self.assertEqual(reports['mapped']['evidence']['dns']['input_type'],'mapped')
            with self.assertRaises(SystemExit):
                main([str(examples/'message.eml'),'--dns',str(examples/'dns-splunk-cim.csv'),'--dns-format','mapped','--output',str(root/'missing.json')])
            self.assertFalse((root/'missing.json').exists())
    def test_cli_partial_offline_and_protection(self):
        with tempfile.TemporaryDirectory() as directory,patch('socket.socket',side_effect=AssertionError('offline')),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            root=Path(directory); msg=root/'m.txt'; log=root/'dns.jsonl'; out=root/'result.json'
            msg.write_text('portal.example')
            log.write_text('{"ts":1,"uid":"a","id.orig_h":"192.0.2.1","query":"portal.example"}\nbad\n')
            args=[str(msg),'--dns',str(log),'--output',str(out)]
            self.assertEqual(main(args),2)
            self.assertEqual(json.loads(out.read_text())['summary']['rejected_rows'],1)
            for target in (out,msg,log):
                before=target.read_bytes()
                with self.assertRaises(SystemExit): main(args[:-1]+[str(target)])
                self.assertEqual(before,target.read_bytes())
