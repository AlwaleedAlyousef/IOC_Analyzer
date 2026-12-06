import copy
import json
import unittest
from pathlib import Path
from ioc_analyzer import sources
from ioc_analyzer.core import extract
from ioc_analyzer.unified import investigate

EXAMPLES = Path(__file__).resolve().parent.parent / 'examples'
DNS = (EXAMPLES / 'dns-synthetic.jsonl').read_bytes()
PROXY = (EXAMPLES / 'squid-synthetic.log').read_bytes()


class AdapterRegistryTests(unittest.TestCase):
    def test_every_adapter_targets_known_lanes_and_round_trips(self):
        samples = {('zeek-dns-jsonl', 'dns'): DNS, ('squid-native', 'proxy'): PROXY,
                   ('ecs-jsonl', 'dns'): (EXAMPLES / 'dns-ecs.jsonl').read_bytes(),
                   ('ecs-jsonl', 'proxy'): (EXAMPLES / 'proxy-ecs.jsonl').read_bytes(),
                   ('splunk-cim-csv', 'dns'): (EXAMPLES / 'dns-splunk-cim.csv').read_bytes(),
                   ('splunk-cim-csv', 'proxy'): (EXAMPLES / 'proxy-splunk-cim.csv').read_bytes()}
        for adapter in sources.ADAPTERS.values():
            for lane in adapter.lanes:
                self.assertIn(lane, sources.LANES)
                if adapter.custom_mapping:
                    continue
                with self.subTest(adapter=adapter.input_format, lane=lane):
                    report = sources.parse_source(lane, samples[adapter.input_format, lane], input_format=adapter.input_format)
                    self.assertEqual(report['input_type'], adapter.input_format)
                    self.assertEqual(report['source_file']['name'], adapter.default_name)
                    self.assertTrue(report['events'])
                    self.assertFalse(report['issues'])

    def test_every_lane_has_a_default_adapter(self):
        for lane in sources.LANES:
            self.assertIn(lane, sources.adapter_for(lane).lanes)

    def test_format_must_belong_to_the_lane(self):
        with self.assertRaisesRegex(ValueError, 'Unsupported dns input format'):
            sources.parse_source('dns', PROXY, input_format='squid-native')
        with self.assertRaisesRegex(ValueError, 'Unsupported proxy input format'):
            sources.parse_source('proxy', PROXY, input_format='unknown')

    def test_parse_source_matches_direct_parser(self):
        from ioc_analyzer.zeek_dns import parse_dns
        from ioc_analyzer.squid import parse_squid
        self.assertEqual(sources.parse_source('dns', DNS, 'x.log'), parse_dns(DNS, 'x.log'))
        self.assertEqual(sources.parse_source('proxy', PROXY, 'y.log'), parse_squid(PROXY, 'y.log'))


class LaneContractTests(unittest.TestCase):
    def setUp(self):
        self.dns = sources.parse_source('dns', DNS)
        self.proxy = sources.parse_source('proxy', PROXY)

    def broken(self, lane, mutate):
        report = copy.deepcopy(self.dns if lane == 'dns' else self.proxy)
        mutate(report)
        return report

    def assertRejected(self, lane, mutate, message):
        with self.assertRaisesRegex(sources.SourceContractError, message):
            sources.validate(lane, self.broken(lane, mutate))

    def test_valid_reports_pass_unchanged(self):
        before = copy.deepcopy(self.proxy)
        self.assertIs(sources.validate('proxy', self.proxy), self.proxy)
        self.assertEqual(self.proxy, before)

    def test_missing_common_field(self):
        self.assertRejected('dns', lambda r: r['events'][0].pop('client_ip'), 'client_ip')

    def test_missing_lane_field(self):
        self.assertRejected('proxy', lambda r: r['events'][0].pop('host_key'), 'host_key')
        self.assertRejected('dns', lambda r: r['events'][0].pop('query_key'), 'query_key')

    def test_wrong_type(self):
        self.assertRejected('proxy', lambda r: r['events'][0].update(http_status='200'), 'http_status')

    def test_event_in_wrong_lane(self):
        self.assertRejected('dns', lambda r: r['events'][0].update(event_type='proxy'), 'not dns')

    def test_timestamp_must_be_finite(self):
        self.assertRejected('dns', lambda r: r['events'][0].update(timestamp_epoch='NaN'), 'finite')
        self.assertRejected('dns', lambda r: r['events'][0].update(timestamp_epoch='soon'), 'finite')

    def test_unknown_proxy_observation(self):
        self.assertRejected('proxy', lambda r: r['events'][0].update(observation='malicious'), 'observation')

    def test_report_structure(self):
        self.assertRejected('dns', lambda r: r.pop('issues'), 'issues')
        self.assertRejected('dns', lambda r: r['source_file'].pop('sha256'), 'sha256')
        self.assertRejected('dns', lambda r: r['counts'].update(rejected_rows=True), 'rejected_rows')

    def test_unknown_lane(self):
        with self.assertRaisesRegex(sources.SourceContractError, 'Unknown evidence lane'):
            sources.validate('firewall', self.dns)

    def test_investigation_refuses_contract_violation(self):
        report = self.broken('proxy', lambda r: r['events'][0].pop('url_key'))
        with self.assertRaises(sources.SourceContractError):
            investigate(extract('portal.example'), proxy=report)

    def test_extra_source_specific_fields_are_allowed(self):
        report = self.broken('dns', lambda r: r['events'][0].update(vendor_field={'any': 'value'}))
        sources.validate('dns', report)


class EcsViewTests(unittest.TestCase):
    def test_proxy_event(self):
        event = sources.parse_source('proxy', b'2.000 10 192.0.2.1 TCP_MISS/200 10 GET https://portal.example/a - HIER_DIRECT/203.0.113.1 text/html\n')['events'][0]
        view = sources.ecs_view('proxy', event)
        self.assertEqual(view['event'], {'category': 'web'})
        self.assertEqual(view['source'], {'ip': '192.0.2.1'})
        self.assertEqual(view['url']['original'], 'https://portal.example/a')
        self.assertEqual(view['http'], {'request': {'method': 'GET'}, 'response': {'status_code': 200, 'bytes': 10, 'mime_type': 'text/html'}})
        self.assertNotIn('user', view, "Squid '-' means no user and is omitted")
        self.assertEqual(view['@timestamp'], event['timestamp_utc'])

    def test_dns_event(self):
        line = json.dumps({'ts': 1, 'uid': 'a', 'id.orig_h': '192.0.2.1', 'query': 'portal.example', 'rcode_name': 'NOERROR'}).encode()
        view = sources.ecs_view('dns', sources.parse_source('dns', line)['events'][0])
        self.assertEqual(view['dns'], {'question': {'name': 'portal.example'}, 'response_code': 'NOERROR'})
        self.assertEqual(view['event'], {'category': 'network'})

    def test_mapping_uses_contract_or_known_fields(self):
        for lane in sources.LANES:
            for field in sources.ECS_FIELDS[lane]:
                self.assertIsInstance(field, str)
            self.assertIn(lane, sources.ECS_CATEGORY)


if __name__ == '__main__':
    unittest.main()
