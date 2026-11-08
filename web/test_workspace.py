"""Check workspace assets and session boundary without a database connection."""
import unittest
from unittest.mock import patch
from fastapi import HTTPException
from fastapi.testclient import TestClient
from web.app import app

class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.client=TestClient(app)
    def tearDown(self):
        self.client.close()
    def test_static_assets(self):
        response=self.client.get('/')
        self.assertEqual(response.status_code,200)
        for path,content_type in [('/static/workspace.js','javascript'),('/static/workspace.css','text/css')]:
            result=self.client.get(path)
            self.assertEqual(result.status_code,200)
            self.assertIn(content_type,result.headers['content-type'])
        self.assertIn('hidden',response.text)
        self.assertIn("frame-ancestors 'none'",response.headers['content-security-policy'])
    def test_me_requires_session(self):
        with patch('web.app.owner',side_effect=HTTPException(401,'Sign in required')):
            response=self.client.get('/api/me')
        self.assertEqual(response.status_code,401)
        self.assertEqual(response.json()['detail'],'Sign in required')
    def test_me_returns_authenticated_name(self):
        with patch('web.app.owner',return_value='authenticated-id'),patch('web.app.connect') as connect:
            execute=connect.return_value.__enter__.return_value.execute
            execute.return_value.fetchone.return_value={'username':'analyst'}
            response=self.client.get('/api/me')
            self.assertEqual(response.json(),{'username':'analyst'})
            self.assertEqual(execute.call_args.args[1],('authenticated-id',))
