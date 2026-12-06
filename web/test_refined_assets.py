"""Check live static delivery and private-data separation for the refined UI."""
import unittest
from unittest.mock import patch
from fastapi import HTTPException
from pathlib import Path
from fastapi.testclient import TestClient
from web.app import app

class RefinedAssetTests(unittest.TestCase):
    def setUp(self):self.client=TestClient(app)
    def tearDown(self):self.client.close()
    def test_local_modules_and_arabic_fonts_are_served(self):
        for name in ['locale-resources.js','locale.js','readout.js','case-workflow.js','version-comparison.js','workspace.js','workspace.css','fonts/ibm-plex-sans-arabic-400.woff2','fonts/ibm-plex-sans-arabic-500.woff2','fonts/ibm-plex-sans-arabic-600.woff2']:
            with self.subTest(name=name):
                response=self.client.get('/static/'+name)
                self.assertEqual(response.status_code,200)
                self.assertGreater(len(response.content),100)
    def test_live_shell_uses_no_sample_report_or_remote_fonts(self):
        response=self.client.get('/')
        self.assertEqual(response.status_code,200)
        for text in ['SAMPLE-001','portal.example','sample-report','fonts.googleapis.com','fonts.gstatic.com']:
            self.assertNotIn(text,response.text)
        self.assertIn('data-language-toggle',response.text)
        self.assertIn('evidence-technical',response.text)
        self.assertIn("default-src 'self'",response.headers['content-security-policy'])
    def test_ui_resources_are_text_not_markup_templates(self):
        folder=Path(__file__).parent/'static'
        for name in ['locale.js','readout.js','workspace.js','case-workflow.js','version-comparison.js']:
            code=(folder/name).read_text(encoding="utf-8")
            self.assertNotIn('.innerHTML',code)
            self.assertNotIn('eval(',code)
            self.assertNotIn('new Function',code)
    def test_new_assets_do_not_require_auth_or_contact_provider(self):
        # Only static delivery is public. Saved reports remain behind existing routes.
        self.assertEqual(self.client.get('/static/locale.js').status_code,200)
        with patch('web.app.owner',side_effect=HTTPException(401,'Sign in required')):
            self.assertEqual(self.client.get('/api/me').status_code,401)
