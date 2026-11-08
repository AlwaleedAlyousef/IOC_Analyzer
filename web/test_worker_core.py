import copy
import unittest
from web.worker import analyze, retry_delay

class WorkerCoreTests(unittest.TestCase):
    def row(self, message=b'portal.example', dns=b'{"ts":1,"uid":"a","id.orig_h":"192.0.2.1","query":"portal.example"}\n'):
        return dict(message=message,message_name='message.txt',dns=dns,proxy=None,options={})
    def test_saved_evidence_and_input_preservation(self):
        row=self.row()
        before=copy.deepcopy(row)
        report=analyze(row)
        self.assertEqual(report['summary']['matched_events'],1)
        self.assertEqual(report['evidence']['observables']['source_file']['size_bytes'],len(row['message']))
        self.assertEqual(row,before)
    def test_invalid_utf8_is_terminal_input_error(self):
        with self.assertRaises(ValueError): analyze(self.row(message=b'\xff'))
    def test_rejected_rows_are_reported_not_lost(self):
        report=analyze(self.row(dns=b'bad-json\n'))
        self.assertEqual(report['summary']['rejected_rows'],1)
        self.assertEqual(len(report['evidence']['dns']['issues']),1)
