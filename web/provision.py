"""Create local test accounts through the web container, independent of the registration policy.

Used by web/smoke.py and lab/web_acceptance.py against the local Docker workspace.
Run from the repository root so Docker Compose finds compose.yaml and .env.
"""
import secrets
import subprocess
from uuid import uuid4


def create_test_account(prefix):
    username = f'{prefix}-{uuid4().hex}'
    password = secrets.token_urlsafe(32)
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'web', 'python', '-m', 'web.users', 'create', username, '--password-stdin'],
        input=password + '\n', capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise RuntimeError('Could not create a test account in the web container: ' + (result.stderr.strip() or result.stdout.strip()))
    return username, password
