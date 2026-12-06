"""Administrator account creation for deployments with closed registration.

    docker compose exec web python -m web.users create <username>
    docker compose exec -T web python -m web.users create <username> --password-stdin

Without --password-stdin the password is prompted twice and never echoed.
"""
import argparse
import getpass
import sys
from uuid import uuid4
from argon2 import PasswordHasher
from . import auth_guard
from .db import connect, initialize


def create(username, password):
    username = auth_guard.normalize_username(username)
    if not auth_guard.valid_credentials(username, password):
        raise ValueError(auth_guard.CREDENTIAL_RULES)
    initialize()
    with connect() as db:
        auth_guard.lock_registration(db)
        if db.execute('SELECT 1 FROM users WHERE username=%s', (username,)).fetchone():
            raise ValueError('Username unavailable')
        db.execute('INSERT INTO users VALUES (%s,%s,%s)', (uuid4(), username, PasswordHasher().hash(password)))
    return username


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m web.users')
    commands = parser.add_subparsers(dest='command', required=True)
    command = commands.add_parser('create', help='create an account')
    command.add_argument('username')
    command.add_argument('--password-stdin', action='store_true', help='read the password from the first line of stdin')
    args = parser.parse_args(argv)
    if args.password_stdin:
        password = sys.stdin.readline().rstrip('\r\n')
    else:
        password = getpass.getpass('Password: ')
        if password != getpass.getpass('Repeat password: '):
            print('Passwords do not match.', file=sys.stderr)
            return 1
    try:
        username = create(args.username, password)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    print(f'Created account: {username}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
