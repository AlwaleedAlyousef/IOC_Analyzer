"""Version comparison SQL isolation; only run against an ioc_test_ database."""
import copy,unittest
from uuid import uuid4
from fastapi import HTTPException
from psycopg.types.json import Jsonb
from web import test_case_workflow_db as workflow
from web import version_comparison as store
from web.db import connect
from ioc_analyzer.core import extract
from ioc_analyzer.zeek_dns import parse_dns
from ioc_analyzer.unified import investigate

DNS=b'{"ts":1,"uid":"a","id.orig_h":"203.0.113.8","query":"portal.example"}\n'
class VersionComparisonIntegrationTests(unittest.TestCase):
    setUpClass=classmethod(workflow.AnalystWorkflowIntegrationTests.setUpClass.__func__)
    job=workflow.AnalystWorkflowIntegrationTests.job
    def setUp(self):
        workflow.AnalystWorkflowIntegrationTests.setUp(self)
        self.original=investigate(extract('portal.example'),parse_dns(DNS))
        with connect() as db:db.execute('UPDATE jobs SET report=%s,dns=%s',(Jsonb(self.original),DNS))
    def test_default_parent_and_immutable_read_without_profile_creation(self):
        result=store.read(self.owner,self.child)
        self.assertEqual(result['baseline']['id'],str(self.root));self.assertEqual(result['selected']['id'],str(self.child));self.assertEqual(result['case_id'],str(self.root));self.assertEqual(result['events']['counts']['unchanged'],1)
        with connect() as db:
            self.assertEqual(db.execute('SELECT count(*) AS n FROM case_profiles').fetchone()['n'],0)
            for row in db.execute('SELECT report,status FROM jobs').fetchall():self.assertEqual(row['report'],self.original);self.assertEqual(row['status'],'completed')
    def test_missing_parent_and_self_comparison(self):
        for job,baseline,status in [(self.root,None,409),(self.child,self.child,422)]:
            with self.assertRaises(HTTPException) as error:store.read(self.owner,job,baseline)
            self.assertEqual(error.exception.status_code,status)
    def test_foreign_selected_or_baseline_remains_not_found(self):
        foreign=self.job(owner=self.other)
        for current,baseline,user in [(self.child,self.root,self.other),(self.child,foreign,self.owner),(foreign,self.root,self.owner)]:
            with self.assertRaises(HTTPException) as error:store.read(user,current,baseline)
            self.assertEqual(error.exception.status_code,404)
    def test_unrelated_same_filename_rejected(self):
        other=self.job()
        with self.assertRaises(HTTPException) as error:store.read(self.owner,self.child,other)
        self.assertEqual(error.exception.status_code,409)
    def test_any_same_case_version_can_be_explicit_baseline(self):
        newer=self.job(parent=self.child)
        result=store.read(self.owner,self.child,newer)
        self.assertEqual(result['baseline']['id'],str(newer));self.assertEqual(result['selected']['id'],str(self.child))
    def test_pending_and_unsupported_saved_reports_refuse(self):
        for report in (None,{'report_type':'other'}):
            with connect() as db:db.execute('UPDATE jobs SET report=%s WHERE id=%s',(Jsonb(report) if report is not None else None,self.child))
            with self.assertRaises(HTTPException) as error:store.read(self.owner,self.child)
            self.assertEqual(error.exception.status_code,409)
    def test_foreign_or_cyclic_ancestry_fails_closed(self):
        foreign=self.job(owner=self.other)
        with connect() as db:db.execute('UPDATE jobs SET parent_id=%s WHERE id=%s',(foreign,self.root))
        with self.assertRaises(HTTPException) as error:store.read(self.owner,self.child)
        self.assertEqual(error.exception.status_code,409)
        with connect() as db:db.execute('UPDATE jobs SET parent_id=%s WHERE id=%s',(self.child,self.root))
        with self.assertRaises(HTTPException) as error:store.read(self.owner,self.child)
        self.assertEqual(error.exception.status_code,409)
