import json
import unittest
from decimal import Decimal
from pathlib import Path
from ioc_analyzer import sources
from ioc_analyzer.email_input import extract_eml
from ioc_analyzer.interpretation import build
from ioc_analyzer.mapped import MappingError, parse_mapped, validate_mapping
from ioc_analyzer.unified import investigate

EXAMPLES = Path(__file__).resolve().parent.parent / 'examples'
read = lambda name: (EXAMPLES / name).read_bytes()
MESSAGE = extract_eml(read('message.eml'), 'message.eml')
NATIVE = {'dns': ('zeek-dns-jsonl', 'dns-synthetic.jsonl'), 'proxy': ('squid-native', 'squid-synthetic.log')}
EXPORTS = {
    'ecs-jsonl': {'dns': 'dns-ecs.jsonl', 'proxy': 'proxy-ecs.jsonl'},
    'splunk-cim-csv': {'dns': 'dns-splunk-cim.csv', 'proxy': 'proxy-splunk-cim.csv'},
}


def run(dns_format, proxy_format, **scope):
    def source(lane, input_format):
        name = NATIVE[lane][1] if input_format == NATIVE[lane][0] else EXPORTS[input_format][lane]
        return sources.parse_source(lane, read(name), name, input_format)
    report = investigate(MESSAGE, source('dns', dns_format), source('proxy', proxy_format), **scope)
    report['interpretation'] = build(report)
    return report


FILE_POSITION = {'line', 'byte_start', 'byte_end'}


def without_file_position(value):
    """Line numbers and byte ranges point into each source file, so they differ by format."""
    if isinstance(value, dict):
        return {k: without_file_position(v) for k, v in value.items() if k not in FILE_POSITION}
    if isinstance(value, list):
        return [without_file_position(v) for v in value]
    return value


def essence(report):
    """What an analyst concludes: matches, timeline and findings, independent of input format."""
    findings = without_file_position(report['interpretation']['findings'])
    return dict(
        matches=[(m['source'], m['event_index'], m['rule'], m['occurrence_indices']) for m in report['matches']],
        timeline=[(t['source'], t['event_index'], Decimal(t['timestamp_epoch']), t['timestamp_utc'], t['client_ip'])
                  for t in report['timeline']],
        findings=[(f['code'], json.dumps(f, sort_keys=True)) for f in findings],
        excluded=report['excluded_occurrences'],
        summary={k: v for k, v in report['summary'].items() if k != 'sources'},
    )


class ExportParityTests(unittest.TestCase):
    """The bundled exports carry the Zeek/Squid example events in other formats."""

    def setUp(self):
        self.reference = essence(run('zeek-dns-jsonl', 'squid-native'))
        self.assertTrue(self.reference['matches'])

    def test_each_export_reaches_the_native_result(self):
        for input_format in EXPORTS:
            with self.subTest(format=input_format):
                self.assertEqual(essence(run(input_format, input_format)), self.reference)

    def test_formats_can_be_mixed_per_lane(self):
        self.assertEqual(essence(run('zeek-dns-jsonl', 'splunk-cim-csv')), self.reference)
        self.assertEqual(essence(run('ecs-jsonl', 'squid-native')), self.reference)

    def test_scope_filters_behave_the_same(self):
        scope = dict(start='2026-11-07T12:00:02+03:00', client='192.0.2.10')
        expected = essence(run('zeek-dns-jsonl', 'squid-native', **scope))
        for input_format in EXPORTS:
            with self.subTest(format=input_format):
                self.assertEqual(essence(run(input_format, input_format, **scope)), expected)

    def test_reports_keep_mapping_and_provenance(self):
        report = sources.parse_source('proxy', read('proxy-splunk-cim.csv'), 'proxy-splunk-cim.csv', 'splunk-cim-csv')
        self.assertEqual(report['input_type'], 'splunk-cim-csv')
        self.assertEqual(report['mapping']['fields']['url'], 'url')
        self.assertEqual(report['counts']['header_lines'], 1)
        first = report['events'][0]
        self.assertEqual(first['evidence']['line'], 2)
        self.assertTrue(first['evidence']['raw_line'].startswith('2026-11-07T12:00:01.123000+03:00,'))
        data = read('proxy-splunk-cim.csv')
        self.assertEqual(data[first['evidence']['byte_start']:first['evidence']['byte_end']].decode(), first['evidence']['raw_line'])


CSV_DNS = dict(format='csv', fields=dict(timestamp='time', client_ip='ip', query='name'))
CSV_PROXY = dict(format='csv', fields=dict(timestamp='time', client_ip='ip', url='url', http_status='code'))


def parse(lane, mapping, text):
    return sources.parse_source(lane, text.encode('utf-8'), 'export', 'mapped', mapping)


class CustomMappingTests(unittest.TestCase):
    def test_csv_rows_with_offsets_epochs_and_rejects(self):
        report = parse('dns', CSV_DNS, 'time,ip,name\n'
                       '1794042000.5,192.0.2.1,Portal.Example.\n'
                       '2026-11-07T12:00:00+03:00,192.0.2.1,portal.example\n'
                       '2026-11-07T12:00:00,192.0.2.1,portal.example\n'
                       ',192.0.2.1,portal.example\n'
                       '1,not-an-ip,portal.example\n'
                       '1,192.0.2.1\n'
                       '\n')
        events, issues = report['events'], report['issues']
        self.assertEqual([e['query_key'] for e in events], ['portal.example', 'portal.example'])
        self.assertEqual(events[0]['timestamp_epoch'], '1794042000.5')
        self.assertEqual(events[1]['timestamp_utc'], '2026-11-07T09:00:00+00:00')
        self.assertEqual([i['line'] for i in issues], [4, 5, 6, 7])
        self.assertIn('no time zone', issues[0]['reason'])
        self.assertIn('Missing timestamp', issues[1]['reason'])
        self.assertIn('client IP', issues[2]['reason'])
        self.assertIn('Expected 3 columns', issues[3]['reason'])
        self.assertEqual(report['counts'], dict(total_lines=8, blank_lines=1, header_lines=1, accepted_rows=2, rejected_rows=4))

    def test_quoted_csv_values_and_bom(self):
        report = parse('proxy', CSV_PROXY, '﻿time,ip,url,code\n'
                       '1,192.0.2.1,"https://portal.example/a,b?x=1",200\n'
                       '1,192.0.2.1,"https://portal.example/open,200\n')
        self.assertEqual(report['events'][0]['target'], 'https://portal.example/a,b?x=1')
        self.assertEqual(len(report['issues']), 1)

    def test_epoch_milliseconds(self):
        mapping = dict(CSV_DNS, timestamp_format='epoch_ms')
        event = parse('dns', mapping, 'time,ip,name\n1794042000123,192.0.2.1,portal.example\n')['events'][0]
        self.assertEqual(Decimal(event['timestamp_epoch']), Decimal('1794042000.123'))

    def test_jsonl_nested_and_flattened_paths(self):
        mapping = dict(format='jsonl', fields={'timestamp': '@timestamp', 'client_ip': 'source.ip', 'query': 'dns.question.name'})
        report = parse('dns', mapping,
                       '{"@timestamp":"2026-11-07T09:00:00Z","source":{"ip":"192.0.2.1"},"dns":{"question":{"name":"portal.example"}}}\n'
                       '{"@timestamp":"2026-11-07T09:00:00Z","source.ip":"192.0.2.2","dns.question.name":"portal.example"}\n'
                       '{"@timestamp":"2026-11-07T09:00:00Z","source":{"ip":["192.0.2.1","192.0.2.2"]},"dns":{"question":{"name":"x.example"}}}\n'
                       '[1,2]\n{"broken"\n')
        self.assertEqual([e['client_ip'] for e in report['events']], ['192.0.2.1', '192.0.2.2'])
        self.assertEqual(len(report['issues']), 3)
        self.assertIn('single', report['issues'][0]['reason'])

    def test_proxy_host_only_connect_and_denial(self):
        mapping = dict(format='csv', denied_values=['Blocked'], fields=dict(
            timestamp='time', client_ip='ip', url='url', host='host', method='verb', http_status='code', action='act'))
        report = parse('proxy', mapping, 'time,ip,url,host,verb,code,act\n'
                       '1,192.0.2.1,,Portal.Example,,200,allowed\n'
                       '2,192.0.2.1,portal.example:443,,connect,200,allowed\n'
                       '3,192.0.2.1,https://portal.example/x,,GET,403,BLOCKED\n'
                       '4,192.0.2.1,https://portal.example/y,,GET,403,allowed\n'
                       '5,192.0.2.1,not a url,,GET,200,allowed\n')
        events = report['events']
        self.assertEqual([(e['host_key'], e['url_key'], e['method']) for e in events[:2]],
                         [('portal.example', None, '-'), ('portal.example', None, 'CONNECT')])
        self.assertEqual([e['observation'] for e in events[:4]],
                         ['status_recorded', 'tunnel_reported', 'proxy_denied', 'status_recorded'])
        self.assertIsNone(events[4]['host_key'])
        self.assertTrue(events[4]['warnings'])
        self.assertIn('Host-only', events[0]['warnings'][-1])

    def test_status_must_be_valid(self):
        report = parse('proxy', CSV_PROXY, 'time,ip,url,code\n1,192.0.2.1,https://a.example/,600\n1,192.0.2.1,https://a.example/,ok\n')
        self.assertEqual(report['counts']['rejected_rows'], 2)

    def test_mapping_that_does_not_fit_the_file_is_refused(self):
        with self.assertRaisesRegex(MappingError, 'not found in the CSV header: name'):
            parse('dns', CSV_DNS, 'time,ip,query\n1,192.0.2.1,portal.example\n')
        with self.assertRaisesRegex(MappingError, 'header'):
            parse('dns', CSV_DNS, 'time,"ip,name\n')

    def test_mapping_validation(self):
        cases = [
            ([], 'JSON object'),
            (dict(format='xml', fields={}), 'csv or jsonl'),
            (dict(format='csv', fields=dict(timestamp='t', client_ip='i')), 'needs: query'),
            (dict(format='csv', fields=dict(timestamp='t', client_ip='i', query='q', url='u')), 'not a dns field'),
            (dict(format='csv', fields=dict(timestamp='t', client_ip='i', query=' ')), 'nonempty'),
            (dict(format='csv', fields=dict(timestamp='t', client_ip='i', query='q'), extra=1), 'Unknown mapping keys'),
            (dict(format='csv', fields=dict(timestamp='t', client_ip='i', query='q'), timestamp_format='local'), 'timestamp_format'),
            (dict(format='csv', fields=dict(timestamp='t', client_ip='i', query='q'), denied_values=['x']), 'only to proxy'),
        ]
        for mapping, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, message):
                    validate_mapping(mapping, 'dns')
        with self.assertRaisesRegex(ValueError, 'at least one of: url, host'):
            validate_mapping(dict(format='csv', fields=dict(timestamp='t', client_ip='i', http_status='s')), 'proxy')
        with self.assertRaisesRegex(ValueError, 'requires an action'):
            validate_mapping(dict(CSV_PROXY, denied_values=['blocked']), 'proxy')

    def test_mapping_is_required_only_for_custom_format(self):
        with self.assertRaisesRegex(ValueError, 'needs a field mapping'):
            sources.parse_source('dns', b'', 'x', 'mapped')
        with self.assertRaisesRegex(ValueError, 'only to the custom'):
            sources.parse_source('dns', read('dns-ecs.jsonl'), 'x', 'ecs-jsonl', CSV_DNS)
        with self.assertRaisesRegex(ValueError, 'only to the custom'):
            sources.parse_source('dns', read('dns-synthetic.jsonl'), 'x', None, CSV_DNS)

    def test_size_limit(self):
        with self.assertRaisesRegex(ValueError, '10 MiB'):
            parse_mapped(b'x' * (10 * 1024 * 1024 + 1), 'big', 'dns', CSV_DNS)

    def test_preset_formats_are_listed_for_both_lanes(self):
        for lane in sources.LANES:
            formats = [adapter.input_format for adapter in sources.formats_for(lane)]
            self.assertEqual(formats[0], sources.DEFAULT_FORMATS[lane])
            self.assertTrue({'ecs-jsonl', 'splunk-cim-csv', 'mapped'} <= set(formats))


if __name__ == '__main__':
    unittest.main()
