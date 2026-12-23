"""Run via systemd with isolated Python and a root-owned installation."""
import fcntl
import glob
import hashlib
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
import components

VERSION = '1.0.4'
INFO = dict(version=VERSION, protocol=2, capabilities=['packages', 'components', 'self.update', 'components.progress'])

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


def send(config, data, timeout=15):
    request = urllib.request.Request(config['url'], json.dumps(data).encode(), {
        'Content-Type': 'application/json', 'Authorization': 'Bearer ' + config['key']})
    with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=timeout) as response:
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
    reply = send(dict(url=url, key=code), dict(register=hashlib.sha256(key.encode()).hexdigest(), manager=manager))
    if reply.get('registered') is not True:
        raise RuntimeError('Registration failed')
    save(CONFIG, config)


def report_progress(config, task):
    enabled = task.get('report_progress') is True and task['stage'] == 'apply'

    def notify(step, name=None):
        nonlocal enabled
        if enabled:
            try:
                send(config, dict(job=task['job'], progress=step, name=name), timeout=2)
            except Exception:
                # A missing progress event must never interrupt a transaction or rollback.
                enabled = False
    return notify


def deliver(config):
    if PENDING.exists():
        result = json.loads(PENDING.read_text())
        if send(config, result).get('accepted') is not True:
            raise RuntimeError('Receipt pending, check dashboard')
        PENDING.unlink()


def inventory_key(manager):
    # Only stat package databases and index files. No solver work on ordinary polls.
    paths = {
        'apt': ['/var/lib/dpkg/status', '/var/lib/apt/lists/*Packages*',
                '/var/lib/apt/lists/*Release', '/etc/apt/preferences*', '/etc/apt/preferences.d/*'],
        'dnf': ['/var/lib/rpm/Packages', '/var/lib/rpm/rpmdb.sqlite', '/usr/lib/sysimage/rpm/rpmdb.sqlite',
                '/var/cache/dnf/*/repodata/repomd.xml', '/etc/yum.repos.d/*.repo', '/etc/dnf/dnf.conf'],
    }
    digest = hashlib.sha256()
    for pattern in paths[manager]:
        for path in sorted(glob.glob(pattern)):
            try:
                info = os.stat(path)
            except FileNotFoundError:
                continue
            digest.update(repr((path, info.st_ino, info.st_size, info.st_mtime_ns)).encode())
    return digest.hexdigest()


def bounded(checks):
    if checks is None or len(checks) > 2000 or len(json.dumps(checks)) > 400000:
        return None
    if any(not value or len(value.encode()) > 255 for row in checks for value in row[:3]):
        return None
    return checks


def assessment_failure(exc):
    # Never send exception messages or repository URLs.
    if isinstance(exc, packages.Blocked):
        info = {'assessment_error': str(exc)}
        if exc.candidates is not None:
            info['assessment_candidates'] = exc.candidates
        return info
    return {'assessment_error': type(exc).__name__}


def poll(config):
    deliver(config)
    key = inventory_key(config['manager'])
    reply = send(config, dict(inventory=key, component=INFO, releases=components.inventory()))
    task = reply.get('task')
    if not task:
        if reply.get('assess') is True:
            try:
                checks = bounded(packages.assess(config['manager']))
                details = {} if checks is not None else {'assessment_error': 'large'}
            except Exception as exc:
                print('Package assessment failed:', type(exc).__name__, file=sys.stderr)
                checks = None
                details = assessment_failure(exc)
            send(config, dict(details, inventory=key, assessment=checks))
        return
    job, stage = task['job'], task['stage']
    if type(job) is not int or job <= 0 or stage not in ('plan', 'apply'):
        raise ValueError('Invalid task')
    identity = dict(job=job, stage=stage)
    start = time.monotonic()
    save(PENDING, dict(identity, error='interrupted'))
    details = {}
    try:
        last = json.loads(LAST.read_text()) if LAST.exists() else {'job': 0}
        if stage == 'apply':
            expected = dict(job=job, mode=task['mode'], digest=task.get('digest'))
            if task['mode'] == 'components':
                expected['selection'] = task['selection']
            if last != expected or not last.get('digest'):
                raise packages.Blocked('changed')
            # Consume authorization before touching packages, even if the machine loses power.
            save(LAST, {'job': job})
        elif job <= last['job']:
            raise packages.Blocked('policy')
        if task['mode'] == 'components':
            result = components.execute(task, config['manager'], save, report_progress(config, task))
        else:
            result = packages.execute(task, config['manager'])
        if stage == 'plan':
            result['digest'] = packages.digest(result['plan'])
            approved = dict(job=job, mode=task['mode'], digest=result['digest'])
            if task['mode'] == 'components':
                approved['selection'] = task['selection']
            save(LAST, approved)
    except packages.Blocked as exc:
        details = assessment_failure(exc)
        result = dict(error=str(exc))
    except Exception as exc:
        details = assessment_failure(exc)
        print('Package operation failed:', type(exc).__name__, file=sys.stderr)
        result = dict(error='component' if task['mode'] == 'components' else 'packages')
    if stage == 'plan' and task['mode'] in ('refresh', 'all'):
        result['assessment'] = bounded(result.get('assessment'))
        if result['assessment'] is None:
            result.update(details or {'assessment_error': 'large'})
        result['inventory'] = key
    save(PENDING, dict(identity, seconds=int(time.monotonic() - start), **result))
    deliver(config)


if __name__ == '__main__':
    os.umask(0o077)
    if sys.argv[1:2] == ['--check']:
        sys.exit(0 if sys.argv[2:] == [VERSION] else 1)
    if os.getuid() != 0:
        sys.exit('Run as root')
    if sys.argv[1:2] == ['--probe']:
        config = json.loads(CONFIG.read_text())
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            try:
                if send(config, dict(probe=int(sys.argv[2]), component=INFO)).get('healthy') is True:
                    sys.exit(0)
            except OSError:
                pass
            time.sleep(3)
        sys.exit('Component heartbeat timeout')
    with (HOME / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if sys.argv[1:] == ['--rollback']:
            components.rollback()
        elif sys.argv[1:] and sys.argv[1] == '--enroll':
            enroll(*sys.argv[2:])
        else:
            poll(json.loads(CONFIG.read_text()))
