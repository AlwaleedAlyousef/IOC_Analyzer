"""Owner-scoped saved/legacy interpretation views without database writes."""
import copy
import unittest
from uuid import uuid4
from unittest.mock import patch
from fastapi.testclient import TestClient
from web.app import app
from ioc_analyzer.core import extract
from ioc_analyzer.zeek_dns import parse_dns
from ioc_analyzer.unified import investigate
from ioc_analyzer.interpretation import build

class InterpretationViewTests(unittest.TestCase):
    def setUp(self):
        self.client=TestClient(app);self.identifier=str(uuid4())
        report=investigate(extract('portal.example'),parse_dns(b'{"ts":1,"uid":"a","id.orig_h":"192.0.2.1","query":"portal.example"}\n'))
        self.row=dict(id=self.identifier,message_name='saved.txt',report=report,status='completed')
    def tearDown(self):self.client.close()
    def fetch(self,row):
        with patch('web.app.owner',return_value='owner'),patch('web.app.connect') as db:
            db.return_value.__enter__.return_value.execute.return_value.fetchone.return_value=row
            result=self.client.get('/api/jobs/'+self.identifier)
            return result,db.return_value.__enter__.return_value.execute
    def test_old_report_gets_projection_but_original_json_is_unchanged(self):
        before=copy.deepcopy(self.row['report'])
        result,execute=self.fetch(self.row)
        self.assertEqual(result.status_code,200)
        self.assertEqual(result.json()['interpretation_origin'],'derived_from_saved_report')
        self.assertEqual(result.json()['report'],before)
        self.assertEqual(result.json()['interpretation']['totals']['matched_events'],1)
        self.assertEqual(execute.call_count,1)
        self.assertTrue(execute.call_args.args[0].startswith('SELECT'))
    def test_saved_interpretation_is_returned_consistently(self):
        self.row['report']['interpretation']=build(self.row['report'])
        result,_=self.fetch(self.row)
        self.assertEqual(result.json()['interpretation_origin'],'saved')
        self.assertEqual(result.json()['interpretation'],result.json()['report']['interpretation'])
    def test_non_owner_does_not_reach_projection(self):
        with patch('ioc_analyzer.interpretation.build') as derive:
            result,_=self.fetch(None)
            self.assertEqual(result.status_code,404);derive.assert_not_called()
    def test_pending_job_has_no_fabricated_interpretation(self):
        self.row.update(report=None,status='queued')
        result,_=self.fetch(self.row)
        self.assertEqual(result.status_code,200)
        self.assertNotIn('interpretation',result.json())
