"""Run via systemd with isolated Python and a root-owned installation."""
import fcntl
import json
import os
import re
import secrets
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import packages

HOME = Path('/var/lib/project-dashboard-server-updater')
CONFIG = HOME / 'config'
PENDING = HOME / 'receipt'
LAST = HOME / 'last-job'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError('Unexpected redirect')


def save(path, data):
    with tempfile.NamedTemporaryFile(dir=str(HOME), mode='w', delete=False) as out:
        json.dump(data, out)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, str(path))
    fd = os.open(str(HOME), os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def send(config, data):
    request = urllib.request.Request(config['url'], json.dumps(data).encode(), {
        'Content-Type': 'application/json', 'Authorization': 'Bearer ' + config['key']})
    with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=15) as response:
        return json.loads(response.read(65536))


def enroll(origin, server, manager):
    if not re.fullmatch(r'https://[A-Za-z0-9._-]+(:[0-9]+)?', origin) or not re.fullmatch('[1-9][0-9]*', server):
        raise ValueError('Invalid endpoint')
    if manager not in ('apt', 'dnf') or PENDING.exists() or CONFIG.exists():
        raise ValueError('Check existing installation')
    code = sys.stdin.readline().strip()
    if not re.fullmatch('[a-f0-9]{64}', code):
        raise ValueError('Invalid enrollment code')
    url = origin + '/api/reports/updater?id=' + server
    key = secrets.token_hex(32)
    config = dict(url=url, key=key, manager=manager)
    import hashlib
    reply = send(dict(url=url, key=code), dict(register=hashlib.sha256(key.encode()).hexdigest(), manager=manager))
    if reply.get('registered') is not True:
        raise RuntimeError('Registration failed')
    save(CONFIG, config)


def deliver(config):
    if PENDING.exists():
        result = json.loads(PENDING.read_text())
        if send(config, result).get('accepted') is not True:
            raise RuntimeError('Receipt pending, check dashboard')
        PENDING.unlink()


def poll(config):
    deliver(config)
    task = send(config, {}).get('task')
    if not task:
        return
    job, stage = task['job'], task['stage']
    if type(job) is not int or job <= 0 or stage not in ('plan', 'apply'):
        raise ValueError('Invalid task')
    identity = dict(job=job, stage=stage)
    start = time.monotonic()
    save(PENDING, dict(identity, error='interrupted'))
    try:
        last = json.loads(LAST.read_text()) if LAST.exists() else {'job': 0}
        if stage == 'apply':
            if last != dict(job=job, mode=task['mode'], digest=task.get('digest')) or not last.get('digest'):
                raise packages.Blocked('changed')
            # Consume authorization before touching packages, even if the machine loses power.
            save(LAST, {'job': job})
        elif job <= last['job']:
            raise packages.Blocked('policy')
        result = packages.execute(task, config['manager'])
        if stage == 'plan':
            result['digest'] = packages.digest(result['plan'])
            save(LAST, dict(job=job, mode=task['mode'], digest=result['digest']))
    except packages.Blocked as exc:
        result = dict(error=str(exc))
    except Exception as exc:
        print('Package operation failed:', type(exc).__name__, file=sys.stderr)
        result = dict(error='packages')
    save(PENDING, dict(identity, seconds=int(time.monotonic() - start), **result))
    deliver(config)


if __name__ == '__main__':
    os.umask(0o077)
    if os.getuid() != 0:
        sys.exit('Run as root')
    with (HOME / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if sys.argv[1:] and sys.argv[1] == '--enroll':
            enroll(*sys.argv[2:])
        else:
            poll(json.loads(CONFIG.read_text()))
