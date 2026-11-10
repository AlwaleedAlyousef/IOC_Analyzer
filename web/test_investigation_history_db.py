"""Read-only history integration; isolated test database only."""
import unittest
from uuid import uuid4
from fastapi import HTTPException
from web import test_case_workflow_db as workflow
from web import investigation_history as history
from web.db import connect
from web import case_workflow

class HistoryIntegrationTests(unittest.TestCase):
    setUpClass=classmethod(workflow.AnalystWorkflowIntegrationTests.setUpClass.__func__)
    setUp=workflow.AnalystWorkflowIntegrationTests.setUp
    job=workflow.AnalystWorkflowIntegrationTests.job
    note=workflow.AnalystWorkflowIntegrationTests.note
    assert_original=workflow.AnalystWorkflowIntegrationTests.assert_original
    def test_grouped_title_latest_version_and_full_counts(self):
        case_workflow.update(self.owner,self.root,case_workflow.ProfileChange(revision=0,title='مراجعة بريد',review_status='closed'))
        out=history.read(self.owner)
        self.assertEqual(len(out['items']),1);row=out['items'][0]
        self.assertEqual(row['id'],self.child);self.assertEqual(row['case_id'],self.root);self.assertEqual(row['case_title'],'مراجعة بريد');self.assertEqual(row['review_status'],'closed');self.assertEqual(row['version_count'],2)
        self.assertEqual(out['counts']['matching_versions'],2);self.assertEqual(out['counts']['matching_cases'],1);self.assert_original()
    def test_same_filename_different_cases_not_merged(self):
        other=self.job()
        out=history.read(self.owner)
        self.assertEqual(len(out['items']),2);self.assertEqual({x['case_id'] for x in out['items']},{self.root,other})
    def test_notes_filter_direct_version_not_shared_metadata(self):
        case_workflow.update(self.owner,self.root,case_workflow.ProfileChange(revision=0,title='Title'))
        self.assertEqual(history.read(self.owner,notes='yes')['items'],[])
        self.note(job=self.root)
        all_rows=history.read(self.owner)['items'];self.assertFalse(all_rows[0]['has_analyst_note']);self.assertTrue(all_rows[0]['case_has_analyst_note'])
        yes=history.read(self.owner,notes='yes')['items'];self.assertEqual([x['id'] for x in yes],[self.root])
        no=history.read(self.owner,notes='no',grouped=False)['items'];self.assertEqual([x['id'] for x in no],[self.child]);self.assert_original()
    def test_search_title_filename_id_and_literal_percent(self):
        case_workflow.update(self.owner,self.root,case_workflow.ProfileChange(revision=0,title='Case 100% _'))
        for query in ['100%','_','message.txt',str(self.child)[:8],str(self.root)]:
            self.assertTrue(history.read(self.owner,q=query)['items'])
        self.assertEqual(history.read(self.owner,q="%' OR true --")['items'],[])
    def test_filters_apply_before_latest_selection(self):
        with connect() as db:db.execute("UPDATE jobs SET status='failed' WHERE id=%s",(self.child,))
        self.assertEqual(history.read(self.owner,status='completed')['items'][0]['id'],self.root)
        self.assertEqual(history.read(self.owner,status='failed')['items'][0]['id'],self.child)
        self.assertEqual(history.read(self.owner,review='closed')['items'],[])
    def test_owner_foreign_ancestry_and_cycle_fail_closed(self):
        foreign=self.job(owner=self.other);broken=self.job(parent=foreign);a=self.job();b=self.job(parent=a)
        with connect() as db:db.execute('UPDATE jobs SET parent_id=%s WHERE id=%s',(b,a))
        case_workflow.update(self.other,foreign,case_workflow.ProfileChange(revision=0,title='Foreign secret',review_status='closed'))
        out=history.read(self.owner,grouped=False)
        self.assertNotIn(foreign,[x['id'] for x in out['items']]);self.assertEqual(history.read(self.owner,case_id=foreign)['items'],[])
        self.assertEqual(history.read(self.owner,q='Foreign secret')['items'],[])
        for row in out['items']:
            if row['id'] in (broken,a,b):self.assertFalse(row['ancestry_available']);self.assertIsNone(row['review_status']);self.assertEqual(row['case_id'],row['id'])
    def test_cursor_paging_beyond_100_with_tied_dates(self):
        for i in range(105):self.job()
        with connect() as db:db.execute("UPDATE jobs SET created='2026-11-09T00:00:00Z'")
        cursor=None;seen=[]
        while True:
            out=history.read(self.owner,grouped=False,cursor=cursor,limit=25)
            seen.extend(x['id'] for x in out['items']);cursor=out['next_cursor']
            if not cursor:break
        self.assertEqual(len(seen),107);self.assertEqual(len(set(seen)),107)
        with self.assertRaises(HTTPException):history.read(self.owner,grouped=True,cursor=history.read(self.owner,grouped=False,limit=1)['next_cursor'])
        self.assert_original()
    def test_case_scope_lists_all_linked_versions_and_no_writes(self):
        other=self.job()
        result=history.read(self.owner,case_id=self.root,grouped=False)
        self.assertEqual({x['id'] for x in result['items']},{self.root,self.child})
        with connect() as db:self.assertEqual(db.execute('SELECT count(*) AS n FROM case_profiles').fetchone()['n'],0)
        self.assertNotIn(other,[x['id'] for x in result['items']]);self.assert_original()
