import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from ioc_analyzer.__main__ import main

class LocalCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'input.txt'
        self.output = self.root / 'report.json'
        self.source.write_bytes(b'\xef\xbb\xbfHello\r\nlogin.example\r\n')
    def run_cli(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return main([str(self.source), '--output', str(self.output)])
    def test_offline_evidence(self):
        with patch('socket.socket', side_effect=AssertionError('Network forbidden')), patch.dict('os.environ', {}, clear=True):
            self.assertEqual(self.run_cli(), 0)
        report = json.loads(self.output.read_text())
        self.assertEqual(report['source_file']['sha256'], hashlib.sha256(self.source.read_bytes()).hexdigest())
        item = report['occurrences'][0]
        self.assertEqual(item['line'], 2)
        text = self.source.read_bytes().decode('utf-8-sig')
        self.assertEqual(text[item['start']:item['end']], item['raw'])
    def test_existing_output_untouched(self):
        self.output.write_text('keep')
        with self.assertRaises(SystemExit): self.run_cli()
        self.assertEqual(self.output.read_text(), 'keep')
    def test_source_not_overwritten(self):
        original = self.source.read_bytes(); self.output = self.source
        with self.assertRaises(SystemExit): self.run_cli()
        self.assertEqual(self.source.read_bytes(), original)
    def test_invalid_encoding(self):
        self.source.write_bytes(b'\xff\xfe')
        with self.assertRaises(SystemExit): self.run_cli()
        self.assertFalse(self.output.exists())
    def test_size_limit(self):
        with patch('ioc_analyzer.__main__.MAX_BYTES', 3), self.assertRaises(SystemExit): self.run_cli()
    def test_missing_input(self):
        self.source.unlink()
        with self.assertRaises(SystemExit): self.run_cli()
    def test_eml_supported(self):
        self.source = self.root / 'message.eml'; self.source.write_text('Content-Type: text/plain\n\nhttps://mail.example/')
        self.assertEqual(self.run_cli(), 0)
        self.assertEqual(json.loads(self.output.read_text())['input_type'], 'eml')
    def test_empty_text(self):
        self.source.write_text('')
        self.assertEqual(self.run_cli(), 0)
        self.assertEqual(json.loads(self.output.read_text())['occurrences'], [])
