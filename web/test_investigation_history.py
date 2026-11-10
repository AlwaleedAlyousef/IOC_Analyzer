"""History filter/cursor and authenticated route contracts without PostgreSQL."""
import unittest
from uuid import uuid4
from datetime import datetime,timezone
from unittest.mock import patch,MagicMock
from fastapi import HTTPException
from fastapi.testclient import TestClient
from web.app import app
from web import investigation_history as history

class HistoryTests(unittest.TestCase):
    def test_cursor_roundtrip_and_filter_binding(self):
        row={'id':uuid4(),'created':datetime.now(timezone.utc)}
        value=history.encode_cursor(row,'filters')
        self.assertEqual(history.decode_cursor(value,'filters'),(row['created'],row['id']))
        for token,binding in [(value,'other'),('not-json','filters'),('x'*600,'filters')]:
            with self.assertRaises(HTTPException) as error:history.decode_cursor(token,binding)
            self.assertEqual(error.exception.status_code,422)
    def test_invalid_filters_rejected_before_connect(self):
        for fields in [{'q':'x'*121},{'q':'a\x00b'},{'notes':'maybe'},{'review':'safe'},{'status':'malicious'},{'limit':0},{'limit':51}]:
            with self.subTest(fields=fields),patch.object(history,'connect') as connect:
                with self.assertRaises(HTTPException):history.read(uuid4(),**fields)
                connect.assert_not_called()
    def test_query_values_are_bound_and_read_only(self):
        db=MagicMock();db.execute.return_value.fetchone.return_value={'total_versions':0,'matching_cases':0,'matching_versions':0,'annotated_versions':0};db.execute.return_value.fetchall.return_value=[]
        with patch.object(history,'connect') as connect:
            connect.return_value.__enter__.return_value=db
            out=history.read(uuid4(),q="%' OR 1=1 --",notes='yes')
        self.assertEqual(out['items'],[])
        self.assertIn('READ ONLY',db.execute.call_args_list[0].args[0])
        for call in db.execute.call_args_list[1:]:
            self.assertNotIn("%' OR 1=1 --",call.args[0]);self.assertIn("%' OR 1=1 --",call.args[1])
    def test_extra_row_builds_cursor_without_returning_it(self):
        rows=[{'id':uuid4(),'created':datetime.now(timezone.utc),'rank':1} for _ in range(3)]
        db=MagicMock();db.execute.return_value.fetchone.return_value={};db.execute.return_value.fetchall.return_value=rows
        with patch.object(history,'connect') as connect:
            connect.return_value.__enter__.return_value=db
            result=history.read(uuid4(),limit=2)
        self.assertEqual(len(result['items']),2);self.assertIsNotNone(result['next_cursor']);self.assertNotIn('rank',result['items'][0])
    def test_route_owner_and_typed_parameters(self):
        user=uuid4()
        client=TestClient(app)
        try:
            with patch('web.app.owner',return_value=user),patch.object(history,'read',return_value={'items':[]}) as read:
                response=client.get('/api/history?q=example&notes=yes&grouped=false&limit=10')
                self.assertEqual(response.status_code,200)
                self.assertEqual(read.call_args.args,(user,));self.assertEqual(read.call_args.kwargs['notes'],'yes');self.assertFalse(read.call_args.kwargs['grouped'])
                self.assertEqual(client.get('/api/history?case_id=invalid').status_code,422)
                self.assertEqual(client.get('/api/history?limit=abc').status_code,422)
        finally:client.close()
    def test_route_requires_session(self):
        client=TestClient(app)
        try:
            with patch('web.app.owner',side_effect=HTTPException(401,'Sign in required')),patch.object(history,'read') as read:
                self.assertEqual(client.get('/api/history').status_code,401);read.assert_not_called()
        finally:client.close()
