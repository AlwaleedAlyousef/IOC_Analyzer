"""Log format choices at submission and in the worker."""
import json
import unittest
from pathlib import Path

from .app import source_formats
from .worker import analyze

EXAMPLES = Path(__file__).resolve().parents[1] / 'examples'


def read(name):
    return (EXAMPLES / name).read_bytes()


def matches(report):
    return sorted((m['source'], m['rule'], m['event_index'], tuple(m['occurrence_indices']))
                  for m in report['matches'])


class SubmissionTests(unittest.TestCase):
    def test_default_formats_add_no_options(self):
        self.assertEqual(source_formats({'dns': ('', '', read('dns-synthetic.jsonl')),
                                         'proxy': ('squid-native', '', read('squid-synthetic.log'))}), {})

    def test_preset_is_recorded_without_mapping(self):
        chosen = source_formats({'dns': ('ecs-jsonl', '', read('dns-ecs.jsonl')), 'proxy': ('', '', None)})
        self.assertEqual(chosen, {'dns': {'format': 'ecs-jsonl', 'mapping': None}})

    def test_custom_mapping_is_validated_and_kept(self):
        mapping = {'format': 'csv', 'fields': {'timestamp': '_time', 'client_ip': 'src', 'query': 'query'}}
        chosen = source_formats({'dns': ('mapped', json.dumps(mapping), read('dns-splunk-cim.csv'))})
        self.assertEqual(chosen['dns']['format'], 'mapped')
        self.assertEqual(chosen['dns']['mapping']['fields']['query'], 'query')

    def test_rejections(self):
        cases = {
            'unknown format': {'dns': ('no-such-format', '', b'')},
            'format of other lane': {'dns': ('squid-native', '', b'')},
            'missing mapping': {'dns': ('mapped', ' ', read('dns-splunk-cim.csv'))},
            'invalid JSON': {'dns': ('mapped', '{', read('dns-splunk-cim.csv'))},
            'missing required field': {'dns': ('mapped', json.dumps({'format': 'csv', 'fields': {'timestamp': '_time', 'client_ip': 'src'}}),
                                               read('dns-splunk-cim.csv'))},
            'mapping with preset': {'dns': ('ecs-jsonl', '{"format":"jsonl"}', read('dns-ecs.jsonl'))},
            'mapping that does not fit the file': {'dns': ('mapped', json.dumps({'format': 'csv', 'fields':
                {'timestamp': '_time', 'client_ip': 'src', 'query': 'no_such_column'}}), read('dns-splunk-cim.csv'))},
        }
        for name, choices in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                source_formats(choices)


class WorkerTests(unittest.TestCase):
    def row(self, dns, proxy, formats=None):
        options = {'source_formats': formats} if formats else {}
        return dict(message=read('message.eml'), message_name='message.eml',
                    dns=dns, proxy=proxy, options=options)

    def test_exports_give_the_same_matches_as_native_logs(self):
        native = analyze(self.row(read('dns-synthetic.jsonl'), read('squid-synthetic.log')))
        self.assertTrue(native['matches'])
        for dns_format, dns_file, proxy_format, proxy_file in [
                ('ecs-jsonl', 'dns-ecs.jsonl', 'ecs-jsonl', 'proxy-ecs.jsonl'),
                ('splunk-cim-csv', 'dns-splunk-cim.csv', 'splunk-cim-csv', 'proxy-splunk-cim.csv')]:
            with self.subTest(dns_format):
                formats = {'dns': {'format': dns_format, 'mapping': None},
                           'proxy': {'format': proxy_format, 'mapping': None}}
                report = analyze(self.row(read(dns_file), read(proxy_file), formats))
                self.assertEqual(matches(report), matches(native))
                self.assertEqual(report['summary'], native['summary'])
                self.assertEqual(report['evidence']['dns']['input_type'], dns_format)
                self.assertEqual(report['evidence']['proxy']['input_type'], proxy_format)
                self.assertIn('mapping', report['evidence']['proxy'])


if __name__ == '__main__':
    unittest.main()
