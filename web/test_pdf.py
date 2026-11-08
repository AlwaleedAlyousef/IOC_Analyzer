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
