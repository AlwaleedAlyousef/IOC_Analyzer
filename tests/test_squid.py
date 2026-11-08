import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from ioc_analyzer.core import extract
from ioc_analyzer.squid import parse_squid
from ioc_analyzer.investigate_proxy import match_proxy, main

ROW = b'1794042001.123 80 192.0.2.10 TCP_MISS/200 1500 GET https://portal.example/Login?Token=AbC - HIER_DIRECT/203.0.113.10 text/html\n'

class SquidTests(unittest.TestCase):
    def test_evidence(self):
        data = b'\r\n'+ROW.replace(b'\n', b'\r\n')
        report = parse_squid(data)
        event = report['events'][0]
        self.assertEqual(event['elapsed_ms'], 80)
        ev = event['evidence']
        self.assertEqual(data[ev['byte_start']:ev['byte_end']].decode(), ev['raw_line'])
        self.assertEqual(report['counts']['blank_lines'], 1)

    def test_denial(self):
        for code, expected in ((b'TCP_MISS/403', 'status_recorded'), (b'TCP_DENIED_ABORTED/403', 'proxy_denied')):
            self.assertEqual(parse_squid(ROW.replace(b'TCP_MISS/200', code))['events'][0]['observation'], expected)

    def test_connect(self):
        data = ROW.replace(b'GET https://portal.example/Login?Token=AbC', b'CONNECT portal.example:8443').replace(b'TCP_MISS', b'TCP_TUNNEL')
        event = parse_squid(data)['events'][0]
        self.assertIsNone(event['url_key'])
        self.assertEqual(event['port'], 8443)
        self.assertEqual(event['observation'], 'tunnel_reported')
        report = match_proxy(extract('https://portal.example/Login?Token=AbC'), parse_squid(data))
        self.assertEqual(report['matches'][0]['rule'], 'proxy_connect_host_v1')

    def test_connect_ipv6(self):
        data = ROW.replace(b'GET https://portal.example/Login?Token=AbC', b'CONNECT [2001:db8::1]:443')
        self.assertEqual(parse_squid(data)['events'][0]['host_key'], '2001:db8::1')

    def test_unsupported_targets(self):
        for target in (b'ftp://portal.example/file', b'-', b'http://bad:99999/x'):
            event = parse_squid(ROW.replace(b'https://portal.example/Login?Token=AbC', target))['events'][0]
            self.assertIsNone(event['host_key'])
            self.assertTrue(event['warnings'])

    def test_invalid_connect(self):
        for target in (b'portal.example', b'portal.example:0', b'portal.example:99999', b'user@portal.example:443'):
            event = parse_squid(ROW.replace(b'GET https://portal.example/Login?Token=AbC', b'CONNECT '+target))['events'][0]
            self.assertIsNone(event['host_key'])

    def test_bad_rows(self):
        for bad in (b'bad\n', ROW.replace(b'1794042001.123', b'NaN'), ROW.replace(b' 80 ', b' -1 '), ROW.replace(b'192.0.2.10', b'999.0.0.1'), ROW.replace(b'/200', b'/999'), ROW.replace(b' 1500 ', b' -1 '), b'\xff\n'):
            report = parse_squid(ROW+bad)
            self.assertEqual(report['counts']['accepted_rows'], 1)
            self.assertEqual(report['counts']['rejected_rows'], 1)

    def test_limits(self):
        with patch('ioc_analyzer.squid.MAX_BYTES', 2):
            with self.assertRaises(ValueError): parse_squid(ROW)
        with patch('ioc_analyzer.squid.MAX_LINE_BYTES', 10):
            self.assertEqual(parse_squid(ROW)['counts']['rejected_rows'], 1)

    def test_duplicates(self):
        report = match_proxy(extract('portal.example portal.example'), parse_squid(ROW+ROW))
        self.assertEqual(report['summary']['matched_events'], 2)
        self.assertEqual(report['matches'][0]['occurrence_indices'], [0,1])

    def test_exact_and_host(self):
        report = match_proxy(extract('https://PORTAL.example/Login?Token=AbC#fragment portal.example'), parse_squid(ROW))
        self.assertEqual(report['matches'][0]['rule'], 'proxy_url_exact_v1')
        self.assertEqual(report['matches'][0]['occurrence_indices'], [0])
        self.assertEqual(report['matches'][1]['rule'], 'proxy_host_exact_v1')
        self.assertEqual(report['summary']['matched_events'], 1)

    def test_path_query_port(self):
        for url in ('https://portal.example/login?Token=AbC','https://portal.example/Login?Token=abc','https://portal.example:443/Login?Token=AbC'):
            self.assertEqual(match_proxy(extract(url),parse_squid(ROW))['matches'][0]['rule'], 'proxy_host_exact_v1')

    def test_similar_domains(self):
        for host in ('portal.example.attacker.test','sub.portal.example','notportal.example'):
            self.assertFalse(match_proxy(extract(host),parse_squid(ROW))['matches'])

    def test_headers(self):
        obs=extract('portal.example')
        obs['occurrences'][0]['context']='header:From'
        self.assertFalse(match_proxy(obs,parse_squid(ROW))['matches'])
        self.assertTrue(match_proxy(obs,parse_squid(ROW),True)['matches'])

    def test_ip_hash(self):
        report=match_proxy(extract('192.0.2.5 '+ 'a'*64),parse_squid(ROW.replace(b'portal.example',b'192.0.2.5')))
        self.assertEqual(report['matches'][0]['occurrence_indices'],[0])
        self.assertEqual(len(report['excluded_occurrences']),1)

    def test_match_limit(self):
        with patch('ioc_analyzer.investigate_proxy.MAX_MATCHES',1):
            with self.assertRaises(ValueError): match_proxy(extract('portal.example'),parse_squid(ROW+ROW))

    def test_cli(self):
        with tempfile.TemporaryDirectory() as directory, patch('socket.socket', side_effect=AssertionError('Network disabled')), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            base=Path(directory)
            msg,log,out=[base/n for n in ('message.txt','access.log','report.json')]
            msg.write_text('portal.example'); log.write_bytes(ROW+b'bad\n')
            args=[str(msg),'--proxy',str(log),'--output',str(out)]
            self.assertEqual(main(args),2)
            self.assertEqual(json.loads(out.read_text())['summary']['matched_events'],1)
            original=out.read_bytes()
            with self.assertRaises(SystemExit): main(args)
            self.assertEqual(original,out.read_bytes())
            for path in (msg,log):
                old=path.read_bytes()
                with self.assertRaises(SystemExit): main(args[:-1]+[str(path)])
                self.assertEqual(old,path.read_bytes())


class SquidIncompleteTransactionTests(unittest.TestCase):
    def test_actual_incomplete_transaction(self):
        raw = b'1794088041.920 0 127.0.0.1 NONE_NONE/000 0 - error:transaction-end-before-headers - HIER_NONE/- -\n'
        parsed = parse_squid(raw)
        self.assertEqual(parsed['counts']['rejected_rows'], 0)
        event = parsed['events'][0]
        self.assertEqual(event['method'], '-')
        self.assertEqual(event['http_status'], 0)
        self.assertIsNone(event['host_key'])
        self.assertEqual(event['evidence']['raw_line'], raw.decode())
        self.assertTrue(event['warnings'])
        self.assertFalse(match_proxy(extract('portal.example'), parsed)['matches'])

    def test_missing_method_never_matches_url_target(self):
        raw = ROW.replace(b' GET ', b' - ')
        parsed = parse_squid(raw)
        self.assertIsNone(parsed['events'][0]['url_key'])
        self.assertFalse(match_proxy(extract('portal.example'), parsed)['matches'])


class SquidRedactedQueryTests(unittest.TestCase):
    def test_stripped_query_only_matches_host(self):
        parsed = parse_squid(ROW.replace(b'?Token=AbC', b'?'))
        result = match_proxy(extract('https://portal.example/Login?Token=AbC'), parsed)
        self.assertEqual(len(result['matches']), 1)
        self.assertEqual(result['matches'][0]['rule'], 'proxy_host_exact_v1')
