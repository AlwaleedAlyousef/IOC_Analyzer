"""Saved-report regression: the full web analysis path must keep producing the same reports.

The reference was generated before the source adapter refactor. A difference means
saved reports, interpretation or exports changed. If a change is intended, review
the diff, then regenerate from the repository root:

    python -m web.test_golden_reports --update
"""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from .worker import analyze

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / 'examples'
REFERENCE = ROOT / 'tests' / 'golden' / 'web-reports.json'
VOLATILE = {'report_id', 'generated_at', 'basis_report_id', 'basis_generated_at'}
SCENARIOS = {
    'eml-both': ('message.eml', 'dns-synthetic.jsonl', 'squid-synthetic.log', {}),
    'txt-both': ('message.txt', 'dns-synthetic.jsonl', 'squid-synthetic.log', {}),
    'multi-dns-only': ('multi-indicator-message.txt', 'dns-synthetic.jsonl', None, {}),
    'txt-proxy-only': ('message.txt', None, 'squid-synthetic.log', {}),
    'malformed-dns': ('message.txt', 'dns-malformed.jsonl', 'squid-synthetic.log', {}),
    'scoped': ('message.eml', 'dns-synthetic.jsonl', 'squid-synthetic.log',
               {'start': '2026-01-01T00:00:00Z', 'client': '192.0.2.10', 'include_headers': True}),
}


def clean(value):
    if isinstance(value, dict):
        return {k: '<volatile>' if k in VOLATILE else clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v) for v in value]
    return value


def generate():
    read = lambda name: (EXAMPLES / name).read_bytes() if name else None
    result = {}
    with patch.dict('os.environ', {'IOC_EXTERNAL_ENRICHMENT': 'disabled'}):
        for name, (message, dns, proxy, options) in SCENARIOS.items():
            row = dict(message=read(message), message_name=message, dns=read(dns), proxy=read(proxy), options=options)
            result[name] = clean(analyze(row))
    return result


def serialize(reports):
    return json.dumps(reports, indent=1, sort_keys=True, ensure_ascii=False)


class GoldenReportTests(unittest.TestCase):
    maxDiff = 4000

    def test_reports_match_reference(self):
        expected = json.loads(REFERENCE.read_text(encoding='utf-8'))
        actual = json.loads(serialize(generate()))
        self.assertEqual(sorted(actual), sorted(expected))
        for name in expected:
            with self.subTest(scenario=name):
                self.assertEqual(actual[name], expected[name])


if __name__ == '__main__':
    if sys.argv[1:] == ['--update']:
        REFERENCE.parent.mkdir(parents=True, exist_ok=True)
        REFERENCE.write_text(serialize(generate()) + '\n', encoding='utf-8')
        print('Updated', REFERENCE.relative_to(ROOT))
    else:
        unittest.main()
