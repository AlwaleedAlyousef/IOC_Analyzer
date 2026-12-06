"""Integration tests for sign-in limiting and registration. Refuse the application database."""
import os
import unittest
from unittest.mock import patch
from uuid import uuid4
from fastapi.testclient import TestClient
from . import auth_guard, users
from .app import app
from .db import connect, initialize

HEADERS = {'X-IOC-Client': 'web'}
PASSWORD = 'correct-horse-battery'


class AuthIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get('PGDATABASE', '').startswith('ioc_test_'):
            raise RuntimeError('Use a dedicated ioc_test_ database, never the application database')
        initialize()

    def setUp(self):
        with connect() as db:
            db.execute('DELETE FROM auth_failures')
        self.client = TestClient(app)

    def name(self):
        return 'auth-' + uuid4().hex

    def post(self, action, username, password=PASSWORD):
        return self.client.post('/api/auth/' + action, json={'username': username, 'password': password}, headers=HEADERS)

    def registered(self):
        username = self.name()
        with patch.dict('os.environ', {'IOC_REGISTRATION': 'open'}):
            self.assertEqual(self.post('register', username).status_code, 200)
        return username

    def test_account_locks_after_limit_even_with_correct_password(self):
        username = self.registered()
        for _ in range(auth_guard.ACCOUNT_LIMIT):
            self.assertEqual(self.post('login', username, 'wrong-password-123').status_code, 401)
        response = self.post('login', username)
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers['retry-after'], str(auth_guard.WINDOW_MINUTES * 60))
        self.assertNotIn('session', response.cookies)

    def test_successful_sign_in_clears_account_failures(self):
        username = self.registered()
        for _ in range(auth_guard.ACCOUNT_LIMIT - 1):
            self.post('login', username, 'wrong-password-123')
        self.assertEqual(self.post('login', username).status_code, 200)
        for _ in range(auth_guard.ACCOUNT_LIMIT - 1):
            self.assertEqual(self.post('login', username, 'wrong-password-123').status_code, 401)

    def test_unknown_account_is_limited_like_a_real_one(self):
        username = self.name()
        for _ in range(auth_guard.ACCOUNT_LIMIT):
            self.assertEqual(self.post('login', username).status_code, 401)
        self.assertEqual(self.post('login', username).status_code, 429)

    def test_client_limit_spans_accounts(self):
        with patch.object(auth_guard, 'CLIENT_LIMIT', 3):
            for _ in range(3):
                self.assertEqual(self.post('login', self.name()).status_code, 401)
            self.assertEqual(self.post('login', self.name()).status_code, 429)

    def test_expired_failures_do_not_count(self):
        username = self.registered()
        for _ in range(auth_guard.ACCOUNT_LIMIT):
            self.post('login', username, 'wrong-password-123')
        with connect() as db:
            db.execute("UPDATE auth_failures SET attempted_at=now()-interval '16 minutes'")
        self.assertEqual(self.post('login', username).status_code, 200)

    def test_closed_registration_refuses_and_keeps_sign_in(self):
        username = self.registered()
        with patch.dict('os.environ', {'IOC_REGISTRATION': 'closed'}):
            self.assertEqual(self.client.get('/api/registration').json(), {'registration_open': False})
            response = self.post('register', self.name())
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.json()['detail'], auth_guard.CLOSED_MESSAGE)
            self.assertEqual(self.post('login', username).status_code, 200)

    def test_first_user_mode_closes_once_an_account_exists(self):
        self.registered()
        with patch.dict('os.environ', {'IOC_REGISTRATION': 'first-user'}):
            self.assertEqual(self.client.get('/api/registration').json(), {'registration_open': False})
            self.assertEqual(self.post('register', self.name()).status_code, 403)

    def test_taken_username_is_refused_and_counted(self):
        username = self.registered()
        with patch.dict('os.environ', {'IOC_REGISTRATION': 'open'}):
            self.assertEqual(self.post('register', username, 'another-password-1').status_code, 409)
        with connect() as db:
            count = db.execute('SELECT count(*) AS n FROM auth_failures').fetchone()['n']
        self.assertEqual(count, 2)

    def test_administrator_command_creates_account_for_closed_deployment(self):
        username = self.name()
        with patch.dict('os.environ', {'IOC_REGISTRATION': 'closed'}):
            self.assertEqual(users.create(username.upper(), PASSWORD), username)
            self.assertEqual(self.post('login', username).status_code, 200)
            with self.assertRaisesRegex(ValueError, 'unavailable'):
                users.create(username, PASSWORD)
            with self.assertRaisesRegex(ValueError, 'Password'):
                users.create(self.name(), 'short')


if __name__ == '__main__':
    unittest.main()
