"""Authenticated comparison contracts without PostgreSQL."""
import unittest
from unittest.mock import patch,MagicMock
from uuid import uuid4
from fastapi import HTTPException
from fastapi.testclient import TestClient
from web.app import app
from web import version_comparison as store

class ComparisonRouteTests(unittest.TestCase):
    def setUp(self):self.client=TestClient(app);self.user=uuid4();self.job=uuid4();self.base=uuid4();self.path='/api/jobs/'+str(self.job)+'/comparison'
    def tearDown(self):self.client.close()
    def test_authenticated_owner_and_baseline_are_bound(self):
        with patch('web.app.owner',return_value=self.user),patch.object(store,'read',return_value={'ok':True}) as read:
            result=self.client.get(self.path+'?baseline='+str(self.base)+'&event_page=2')
            self.assertEqual(result.status_code,200);read.assert_called_once_with(self.user,self.job,self.base,0,2)
    def test_missing_session_does_not_reach_comparison(self):
        with patch('web.app.owner',side_effect=HTTPException(401,'Sign in required')),patch.object(store,'read') as read:
            self.assertEqual(self.client.get(self.path).status_code,401);read.assert_not_called()
    def test_invalid_identifiers_and_pages(self):
        for query in ['?baseline=bad','?event_page=-1','?indicator_page=1000001','?event_page=no']:
            with self.subTest(query=query),patch('web.app.owner',return_value=self.user),patch.object(store,'read') as read:
                self.assertEqual(self.client.get(self.path+query).status_code,422);read.assert_not_called()
    def test_missing_owned_job_fails_before_projection(self):
        with patch.object(store,'connect') as connect,patch.object(store,'compare') as compare:
            db=connect.return_value.__enter__.return_value;db.execute.return_value.fetchone.return_value=None
            with self.assertRaises(HTTPException) as error:store.read(self.user,self.job,self.base)
            self.assertEqual(error.exception.status_code,404);compare.assert_not_called()
            self.assertIn('READ ONLY',db.execute.call_args_list[0].args[0]);self.assertIn(self.user,db.execute.call_args.args[1])
    def test_other_case_is_rejected_without_projection(self):
        with patch.object(store,'connect') as connect,patch.object(store,'root_for',side_effect=[{'id':uuid4()},{'id':uuid4()}]),patch.object(store,'compare') as compare:
            connect.return_value.__enter__.return_value.execute.return_value.fetchone.side_effect=[{'parent_id':self.base,'report':{}},{'report':{}}]
            with self.assertRaises(HTTPException) as error:store.read(self.user,self.job,self.base)
            self.assertEqual(error.exception.status_code,409);compare.assert_not_called()
    def test_comparison_is_not_a_mutation_route(self):
        with patch('web.app.owner',return_value=self.user),patch.object(store,'read') as read:
            self.assertEqual(self.client.post(self.path,headers={'X-IOC-Client':'web'}).status_code,405);read.assert_not_called()
