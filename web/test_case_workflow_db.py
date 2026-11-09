"""Analyst-workflow SQL tests; run only in an isolated ioc_test_ database."""
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4
from fastapi import HTTPException
from psycopg.types.json import Jsonb
from web.db import connect,initialize
from web import case_workflow as store

class AnalystWorkflowIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get('PGDATABASE','').startswith('ioc_test_'):raise RuntimeError('Use a dedicated ioc_test_ database')
        initialize()
    def setUp(self):
        self.owner=uuid4();self.other=uuid4();self.original={'immutable':'saved evidence','nested':{'token':'AbC'}}
        with connect() as db:
            db.execute('TRUNCATE sharing_audit,sharing_reviews,abusech_cache,abusech_requests,abuse_cache,abuse_requests,vt_cache,vt_requests,sessions,jobs,users CASCADE')
            for user,name in [(self.owner,'workflow-owner'),(self.other,'workflow-other')]:db.execute('INSERT INTO users VALUES (%s,%s,%s)',(user,name,'not-a-login-hash'))
        self.root=self.job();self.child=self.job(parent=self.root)
    def job(self,parent=None,owner=None):
        identifier=uuid4()
        with connect() as db:db.execute('''INSERT INTO jobs(id,owner,message,message_name,dns,options,report,status,parent_id)
            VALUES (%s,%s,%s,%s,%s,%s,%s,'completed',%s)''',(identifier,owner or self.owner,b'portal.example','message.txt',b'{}',Jsonb({}),Jsonb(self.original),parent))
        return identifier
    def note(self,job=None,entry_id=None,body='Manual note',kind='note',owner=None):
        return store.append(owner or self.owner,job or self.child,store.NewEntry(entry_id=entry_id or uuid4(),kind=kind,body=body))
    def assert_original(self):
        with connect() as db:
            for row in db.execute('SELECT report,options,message,status FROM jobs').fetchall():
                self.assertEqual(row['report'],self.original);self.assertEqual(row['options'],{});self.assertEqual(bytes(row['message']),b'portal.example');self.assertEqual(row['status'],'completed')
    def test_virtual_read_does_not_create_records(self):
        data=store.read(self.owner,self.child);self.assertEqual(data['profile']['root_job_id'],self.root);self.assertEqual(data['profile']['review_status'],'unreviewed')
        with connect() as db:self.assertEqual(db.execute('SELECT count(*) AS n FROM case_profiles').fetchone()['n'],0)
        self.assert_original()
    def test_titles_status_history_and_versions_share_root(self):
        store.update(self.owner,self.child,store.ProfileChange(revision=0,title='مراجعة بريد',review_status='in_review'))
        store.update(self.owner,self.root,store.ProfileChange(revision=1,review_status='closed'))
        store.update(self.owner,self.child,store.ProfileChange(revision=2,review_status='in_review'))
        data=store.read(self.owner,self.root);self.assertEqual(data['profile']['title'],'مراجعة بريد');self.assertEqual(data['profile']['revision'],3);self.assertEqual(len(data['entries']),3)
        self.assertEqual(data['entries'][0]['author_name'],'workflow-owner');self.assertEqual(data['entries'][0]['changes']['review_status'],{'before':'closed','after':'in_review'});self.assert_original()
    def test_other_owner_cannot_read_change_or_add(self):
        for action in [lambda:store.read(self.other,self.child),lambda:store.update(self.other,self.root,store.ProfileChange(revision=0,title='forged')),lambda:self.note(owner=self.other)]:
            with self.assertRaises(HTTPException) as error:action()
            self.assertEqual(error.exception.status_code,404)
        self.assert_original()
    def test_stale_revision_is_rejected_without_lost_update(self):
        store.update(self.owner,self.root,store.ProfileChange(revision=0,title='First'))
        with self.assertRaises(HTTPException) as error:store.update(self.owner,self.child,store.ProfileChange(revision=0,title='Stale'))
        self.assertEqual(error.exception.status_code,409);data=store.read(self.owner,self.child);self.assertEqual(data['profile']['title'],'First');self.assertEqual(len(data['entries']),1);self.assert_original()
    def test_note_idempotency_preserves_exact_body_and_version(self):
        identifier=uuid4();body='ملاحظة <img src=x>\nhttps://example.com/Login?Token=AbC'
        a=self.note(entry_id=identifier,body=body);b=self.note(entry_id=identifier,body=body)
        self.assertEqual(a['id'],b['id']);self.assertEqual(a['seq'],b['seq']);self.assertEqual(a['job_id'],self.child)
        for action in [lambda:self.note(entry_id=identifier,body='changed'),lambda:self.note(job=self.root,entry_id=identifier,body=body)]:
            with self.assertRaises(HTTPException) as error:action()
            self.assertEqual(error.exception.status_code,409)
        self.assertEqual(len(store.read(self.owner,self.root)['entries']),1);self.assert_original()
    def test_assessment_history_cursor_handles_tied_timestamps(self):
        for i in range(27):self.note(body='Record '+str(i),kind='assessment' if i==0 else 'note')
        with connect() as db:db.execute("UPDATE case_events SET created='2026-11-09T12:00:00Z'")
        first=store.read(self.owner,self.root);second=store.read(self.owner,self.root,first['next_before']);self.assertEqual(len(first['entries']),25);self.assertEqual(len(second['entries']),2)
        ids=[e['id'] for e in first['entries']+second['entries']];self.assertEqual(len(set(ids)),27);self.assertIsNone(second['next_before']);self.assertEqual(second['entries'][-1]['kind'],'assessment');self.assertEqual(second['entries'][-1]['job_id'],self.child);self.assert_original()
    def test_concurrent_profile_writes_do_not_overwrite(self):
        start=Barrier(2)
        def write(title):
            start.wait(timeout=5)
            try:store.update(self.owner,self.child,store.ProfileChange(revision=0,title=title));return 200
            except HTTPException as error:return error.status_code
        with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(write,['A','B']))
        self.assertEqual(sorted(results),[200,409]);self.assertEqual(len(store.read(self.owner,self.root)['entries']),1);self.assert_original()
    def test_foreign_owner_parent_does_not_leak_or_create_profile(self):
        invalid=self.job(owner=self.other,parent=self.root)
        with self.assertRaises(HTTPException) as error:store.read(self.other,invalid)
        self.assertEqual(error.exception.status_code,409)
        with connect() as db:self.assertEqual(db.execute('SELECT count(*) AS n FROM case_profiles').fetchone()['n'],0)

    def test_history_tags_notes_on_their_actual_version_only(self):
        from unittest.mock import patch
        from starlette.requests import Request
        from web.app import jobs
        def flags(user):
            with patch('web.app.owner',return_value=user):
                return {row['id']:row['has_analyst_note'] for row in jobs(Request({'type':'http'}))}
        store.update(self.owner,self.root,store.ProfileChange(revision=0,title='Metadata only'))
        self.assertEqual(flags(self.owner),{self.root:False,self.child:False})
        self.note(job=self.child)
        self.assertEqual(flags(self.owner),{self.root:False,self.child:True})
        self.assertEqual(len(store.read(self.owner,self.root)['entries']),2)
        other=self.job(owner=self.other);self.note(job=other,owner=self.other)
        self.assertNotIn(other,flags(self.owner));self.assertEqual(flags(self.other),{other:True})
        self.note(job=self.root,kind='assessment')
        self.assertEqual(flags(self.owner),{self.root:True,self.child:True})
        self.assert_original()
