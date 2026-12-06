import unittest
from unittest.mock import patch
from . import auth_guard


class FakeDb:
    def __init__(self, empty):
        self.empty = empty
        self.queries = 0

    def execute(self, query, params=None):
        self.queries += 1
        return self

    def fetchone(self):
        return {'empty': self.empty}


class RegistrationPolicyTests(unittest.TestCase):
    def mode(self, value):
        return patch.dict('os.environ', {} if value is None else {'IOC_REGISTRATION': value}, clear=False)

    def test_default_is_first_user(self):
        with patch.dict('os.environ', {}, clear=True):
            self.assertEqual(auth_guard.registration_mode(), 'first-user')

    def test_known_modes_are_case_insensitive(self):
        for value, expected in [('OPEN', 'open'), (' closed ', 'closed'), ('First-User', 'first-user')]:
            with self.mode(value):
                self.assertEqual(auth_guard.registration_mode(), expected)

    def test_unknown_mode_fails_closed(self):
        for value in ['yes', 'true', '', 'enabled']:
            with self.mode(value):
                self.assertEqual(auth_guard.registration_mode(), 'closed')
                self.assertFalse(auth_guard.registration_open(FakeDb(empty=True)))

    def test_first_user_only_while_no_account_exists(self):
        with self.mode('first-user'):
            self.assertTrue(auth_guard.registration_open(FakeDb(empty=True)))
            self.assertFalse(auth_guard.registration_open(FakeDb(empty=False)))

    def test_open_and_closed_do_not_query_accounts(self):
        for value, expected in [('open', True), ('closed', False)]:
            db = FakeDb(empty=True)
            with self.mode(value):
                self.assertEqual(auth_guard.registration_open(db), expected)
            self.assertEqual(db.queries, 0)


class CredentialRuleTests(unittest.TestCase):
    def test_bounds(self):
        self.assertTrue(auth_guard.valid_credentials('abc', 'x' * 12))
        self.assertFalse(auth_guard.valid_credentials('ab', 'x' * 12))
        self.assertFalse(auth_guard.valid_credentials('abc', 'x' * 11))
        self.assertFalse(auth_guard.valid_credentials('a' * 81, 'x' * 12))
        self.assertFalse(auth_guard.valid_credentials('abc', 'x' * 129))

    def test_username_normalization(self):
        self.assertEqual(auth_guard.normalize_username('  Analyst '), 'analyst')
        self.assertEqual(auth_guard.normalize_username(None), '')


if __name__ == '__main__':
    unittest.main()
