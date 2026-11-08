"""Run with python -m unittest web.test_pdf -v."""
import copy
import unittest
from web.pdf_report import render

class PDFTests(unittest.TestCase):
    def test_empty_report_preserves_saved_data(self):
        report=dict(report_id='saved-id',generated_at='2026-11-08T00:00:00Z',timeline=[],matches=[],summary=dict(rejected_rows=0),scope={},evidence={},limitations=['No compromise verdict.'])
        row=dict(id='job-id',message_name='<test>&.eml',report=report)
        before=copy.deepcopy(row)
        data=render(row)
        self.assertTrue(data.startswith(b'%PDF-'))
        self.assertEqual(row,before)

    def test_abusech_saved_relationships_render_without_network_or_mutation(self):
        from unittest.mock import patch
        report=dict(report_id='saved-id',generated_at='2026-11-08T00:00:00Z',timeline=[],matches=[],summary=dict(rejected_rows=0),scope={},evidence={},limitations=[])
        report['abusech']={'ThreatFox':dict(requested=True,note='Provider context.',results=[dict(indicator_type='sha256',indicator='a'*64,status='found',cached=True,lookup_time_utc='2026-11-08T00:00:00Z',occurrence_indices=[0],records=[dict(observed_indicator='https://example.com/?q=<test>&x=1',relation='provider_hash_search_relation',identity_verified=False,malware_printable='ExampleFamily',first_seen='2026-11-01 12:00:00 UTC')])])}
        row=dict(id='job-id',message_name='saved.txt',report=report)
        before=copy.deepcopy(row)
        with patch('urllib.request.OpenerDirector.open',side_effect=AssertionError('PDF export must not query providers')):
            self.assertTrue(render(row).startswith(b'%PDF-'))
        self.assertEqual(row,before)
