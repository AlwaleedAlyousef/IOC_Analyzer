"""Contract checks for analyst records without a database connection."""
import unittest
from uuid import uuid4
from unittest.mock import patch,MagicMock
from fastapi import HTTPException
from fastapi.testclient import TestClient
from web.app import app
from web import case_workflow as store

class CaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.client=TestClient(app);self.user=uuid4();self.job=uuid4();self.path='/api/jobs/'+str(self.job)+'/case'
    def tearDown(self):self.client.close()
    def test_routes_bind_authenticated_owner_and_job(self):
        with patch('web.app.owner',return_value=self.user),patch('web.case_workflow.read',return_value={'profile':{},'entries':[]}) as read:
            self.assertEqual(self.client.get(self.path+'?before=12').status_code,200)
            read.assert_called_once_with(self.user,self.job,12)
    def test_no_session_cannot_read_or_write(self):
        with patch('web.app.owner',side_effect=HTTPException(401,'Sign in required')),patch('web.case_workflow.update') as update,patch('web.case_workflow.append') as append:
            self.assertEqual(self.client.get(self.path).status_code,401)
            self.assertEqual(self.client.patch(self.path,json={'revision':0,'title':'Title'},headers={'X-IOC-Client':'web'}).status_code,401)
            self.assertEqual(self.client.post(self.path+'/entries',json={'entry_id':str(uuid4()),'kind':'note','body':'Test'},headers={'X-IOC-Client':'web'}).status_code,401)
            update.assert_not_called();append.assert_not_called()
    def test_mutations_require_request_protection(self):
        with patch('web.app.owner',return_value=self.user),patch('web.case_workflow.update') as change:
            self.assertEqual(self.client.patch(self.path,json={'revision':0,'title':'Title'}).status_code,403)
            change.assert_not_called()
    def test_profile_validation_and_reserved_fields(self):
        for data in [{'revision':True,'title':'Title'},{'revision':-1,'title':'Title'},{'revision':0,'title':' '},{'revision':0,'title':'a'*121},{'revision':0,'title':'A\nB'},{'revision':0,'review_status':'safe'},{'revision':0,'title':'T','owner':str(self.user)}]:
            with self.subTest(data=data),patch('web.app.owner',return_value=self.user),patch('web.case_workflow.update') as change:
                self.assertEqual(self.client.patch(self.path,json=data,headers={'X-IOC-Client':'web'}).status_code,422);change.assert_not_called()
    def test_entry_validation_and_untrusted_author(self):
        for extra in [{'body':''},{'body':' '},{'body':'x'*8001},{'body':'x\x00y'},{'body':123},{'kind':'profile_updated'},{'author_name':'someone else'},{'owner':str(self.user)}]:
            data={'entry_id':str(uuid4()),'kind':'note','body':'Text',**extra}
            with self.subTest(extra=extra),patch('web.app.owner',return_value=self.user),patch('web.case_workflow.append') as append:
                self.assertEqual(self.client.post(self.path+'/entries',json=data,headers={'X-IOC-Client':'web'}).status_code,422);append.assert_not_called()
    def test_unicode_notes_preserve_original_text(self):
        text='  ملاحظة: <script>alert(1)</script>\nhttps://example.com/Login?Token=AbC\n  '
        entry=store.NewEntry(entry_id=uuid4(),kind='assessment',body=text)
        self.assertEqual(entry.body,text)
    def test_unsupported_edit_and_delete_routes_are_absent(self):
        for method in ['put','delete']:
            self.assertIn(getattr(self.client,method)(self.path+'/entries/'+str(uuid4()),headers={'X-IOC-Client':'web'}).status_code,(404,405))
    def test_cross_owner_errors_remain_not_found(self):
        with patch('web.app.owner',return_value=self.user),patch('web.case_workflow.read',side_effect=HTTPException(404,'Investigation not found')):
            self.assertEqual(self.client.get(self.path).status_code,404)
    def test_metadata_conflict_is_not_silently_overwritten(self):
        with patch('web.app.owner',return_value=self.user),patch('web.case_workflow.update',side_effect=HTTPException(409,'Case changed. Reload before saving again.')):
            self.assertEqual(self.client.patch(self.path,json={'revision':0,'title':'New title'},headers={'X-IOC-Client':'web'}).status_code,409)
    def test_read_uses_owner_restricted_ancestry_and_does_not_create(self):
        db=MagicMock();cursor=db.execute.return_value;cursor.fetchone.side_effect=[{'id':self.job,'parent_id':None,'message_name':'message.txt'},None];cursor.fetchall.return_value=[]
        with patch('web.case_workflow.connect') as connect:
            connect.return_value.__enter__.return_value=db;result=store.read(self.user,self.job)
        self.assertEqual(result['profile']['review_status'],'unreviewed')
        statements=[call.args[0] for call in db.execute.call_args_list]
        self.assertFalse(any(s.startswith(('UPDATE','INSERT','DELETE')) for s in statements))
        self.assertIn('READ ONLY',statements[0]);self.assertIn('j.owner=%s',statements[1]);self.assertEqual(db.execute.call_args_list[1].args[1],(self.job,self.user,self.user))
    def test_broken_or_foreign_ancestry_fails_closed(self):
        db=MagicMock();db.execute.return_value.fetchone.return_value={'id':uuid4(),'parent_id':uuid4(),'message_name':'x'}
        with self.assertRaises(HTTPException) as error:store.root_for(db,self.user,self.job)
        self.assertEqual(error.exception.status_code,409)
    def test_history_cursor_is_bounded_and_owner_scoped(self):
        db=MagicMock();db.execute.return_value.fetchall.return_value=[{'seq':i} for i in range(30,4,-1)]
        page=store.history(db,self.user,self.job,40)
        self.assertEqual(len(page['entries']),25);self.assertEqual(page['next_before'],6)
        self.assertIn('LIMIT 26',db.execute.call_args.args[0]);self.assertEqual(db.execute.call_args.args[1],(self.user,self.job,40))

    def test_history_note_flag_is_version_and_owner_scoped(self):
        rows=[{'id':str(self.job),'has_analyst_note':True}]
        with patch('web.app.owner',return_value=self.user),patch('web.app.connect') as connect:
            db=connect.return_value.__enter__.return_value
            db.execute.return_value.fetchall.return_value=rows
            result=self.client.get('/api/jobs')
        self.assertEqual(result.json(),rows)
        sql,params=db.execute.call_args.args
        self.assertIn('e.job_id=j.id',sql);self.assertIn('e.owner=j.owner',sql)
        self.assertIn("e.kind IN ('note','assessment')",sql)
        self.assertIn('WHERE j.owner=%s',sql);self.assertEqual(params,(self.user,))
