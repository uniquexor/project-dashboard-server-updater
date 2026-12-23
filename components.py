"""Only locally enrolled components and signed, immutable Git revisions may run."""
import base64
import logging
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

import packages

STATE = Path('/var/lib/project-dashboard-server-updater')
ROOT = Path('/opt/project-dashboard-releases')
TRIAL = STATE / 'trial'
CATALOG = STATE / 'catalog'
PUBLIC = Path('/opt/project-dashboard-server-updater/release.pem')
URL = 'https://raw.githubusercontent.com/uniquexor/project-dashboard-server-updater/main/releases.json'
SOURCES = {
    'agent': ('project-dashboard-agent', ['bin/agent', 'bin/report-worker.php']),
    'reporter': ('project-dashboard-server-reporter', ['bin/server-reporter.php']),
    'builder': ('project-dashboard', ['bin/agent/' + file for file in
                                     ('agent.php', 'Updater.php', 'NodeImages.php', 'PackageFailure.php', 'Dockerfile')]),
    'updater': ('project-dashboard-server-updater', ['updater.py', 'packages.py', 'components.py']),
}
VERSION = r'[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}'


def command(args, seconds=120):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          stdin=subprocess.DEVNULL, timeout=seconds).stdout.decode().strip()


def require(value, reason='trust'):
    if not value:
        raise packages.Blocked(reason)


def verify(blob):
    envelope = json.loads(blob.decode())
    payload = base64.b64decode(envelope['payload'], validate=True)
    signature = base64.b64decode(envelope['signature'], validate=True)
    with tempfile.NamedTemporaryFile() as temp:
        temp.write(signature)
        temp.flush()
        result = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(PUBLIC), '-signature', temp.name],
                                input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        require(result.returncode == 0)
    data = json.loads(payload.decode())
    require(data['format'] == 1 and set(data['releases']) == set(SOURCES))
    # Updater 1.0.0 reads the frozen dashboard revision in releases.reporter.
    # Only use a revision signed for the standalone repository here.
    data['releases']['reporter'] = data['public_reporter']
    for release in data['releases'].values():
        require(re.fullmatch(VERSION, release['version']) and re.fullmatch('[a-f0-9]{40}', release['commit']))
    return data['releases']


def catalog(refresh=False):
    if not refresh and CATALOG.exists() and time.time() - CATALOG.stat().st_mtime < 3600:
        return verify(CATALOG.read_bytes())
    with urllib.request.urlopen(URL, timeout=12) as response:
        blob = response.read(16384)
    data = verify(blob)
    with tempfile.NamedTemporaryFile(dir=str(STATE), delete=False) as out:
        out.write(blob)
    os.replace(out.name, str(CATALOG))
    return data


def installed():
    result = {}
    for name in SOURCES:
        link = ROOT / name / 'current'
        if link.is_symlink() and link.is_dir():
            version = link.resolve().name.split('-')[0]
            result[name] = version if re.fullmatch(VERSION, version) else '0.0.0'
    return result


def inventory():
    versions = installed()
    if not versions:
        return {}
    try:
        # A failed catalog request must never prevent ordinary OS maintenance.
        if (STATE / 'retry').exists() and time.time() - (STATE / 'retry').stat().st_mtime < 300:
            latest = {}
        else:
            latest = catalog()
    except Exception:
        (STATE / 'retry').touch()
        latest = {}
    return {name: dict(installed=current, latest=latest.get(name, {}).get('version'))
            for name, current in versions.items()}


def plan(manager, selection, releases):
    versions = installed()
    require(selection == 'all' or selection in versions, 'unmanaged')
    rows = []
    for name in SOURCES:
        if name not in versions or selection not in ('all', name):
            continue
        target = releases[name]
        if tuple(map(int, target['version'].split('.'))) > tuple(map(int, versions[name].split('.'))):
            rows.append([name, versions[name], target['version'], target['commit']])
    return dict(manager=manager, packages=rows, download=0, space=0)


def switch(link, destination):
    temp = link.with_name(link.name + '.new')
    if temp.is_symlink():
        temp.unlink()
    temp.symlink_to(destination)
    os.replace(str(temp), str(link))
    fd = os.open(str(link.parent), os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def stage(name, release):
    repo, paths = SOURCES[name]
    revision = release['commit']
    directory = ROOT / name
    target = directory / (release['version'] + '-' + revision)
    if target.exists():
        require(not target.is_symlink() and target.is_dir() and target.stat().st_uid == os.getuid())
        require(target != (directory / 'current').resolve() and target != (directory / 'previous').resolve())
        # Never activate unverified leftovers from a failed attempt.
        shutil.rmtree(str(target))
    # Keep Git objects private, including unrelated objects from the dashboard repository.
    with tempfile.TemporaryDirectory(dir=str(directory)) as work:
        tree = Path(work) / 'tree'
        tree.mkdir()
        git = ['git', '--git-dir=' + work + '/repo', '--work-tree=' + str(tree)]
        command(git + ['init', '-q'])
        url = 'https://github.com/uniquexor/' + repo + '.git'
        if name == 'builder' and (STATE / 'reporter-ssh').exists():
            url = 'git@github.com:uniquexor/project-dashboard.git'
            git += ['-c', 'core.sshCommand=ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -i ' + str(STATE / 'reporter-ssh')]
        command(git + ['fetch', '--no-tags', '--depth=1', url, revision])
        require(command(git + ['rev-parse', 'FETCH_HEAD']) == revision)
        command(git + ['checkout', revision, '--'] + paths)
        for path in tree.rglob('*'):
            require(not path.is_symlink())
            path.chmod(0o755 if path.is_dir() else 0o644)
            if path.suffix == '.php':
                php = '/usr/local/bin/php' if os.path.exists('/usr/local/bin/php') else '/usr/bin/php'
                command([php, '-n', '-l', str(path)])
        if name == 'updater':
            command([sys.executable, '-I', '-B', str(tree / 'updater.py'), '--check', release['version']])
        tree.chmod(0o755)
        tree.rename(target)
    return target


def services():
    units = command(['systemctl', 'list-units', '--state=active', '--no-legend', '--plain',
                     'project-dashboard@*.service'])
    names = [line.split()[0] for line in units.splitlines() if line.strip()]
    require(names and all(re.fullmatch(r'project-dashboard@[a-zA-Z0-9_.-]+\.service', unit) for unit in names), 'unmanaged')
    for unit in names:
        pid = int(command(['systemctl', 'show', '-p', 'MainPID', '--value', unit]))
        require(pid > 1, 'busy')
        # Brief status checks fork PHP too. Give those a moment to finish.
        for attempt in range(6):
            if not Path('/proc/{}/task/{}/children'.format(pid, pid)).read_text().strip():
                break
            time.sleep(1)
        else:
            raise packages.Blocked('busy')
    return names


def restart(trial):
    for unit in trial['units']:
        command(['systemctl', 'restart', unit])
        command(['systemctl', 'is-active', unit])
    if 'reporter' in trial['old']:
        command(['systemctl', 'start', 'dashboard-inventory.service'])


def rollback():
    trial = json.loads(TRIAL.read_text())
    for name, old in trial['old'].items():
        switch(ROOT / name / 'current', old)
    restart(trial)
    TRIAL.unlink()


def execute(task, manager, save, notify=lambda *args: None):
    try:
        releases = catalog(True)
    except Exception as exc:
        raise packages.Blocked('trust') from exc
    result = plan(manager, task['selection'], releases)
    if task['stage'] == 'plan':
        return {'plan': result}
    require(result['packages'] and packages.digest(result) == task['digest'], 'changed')
    packages.check_space(result)
    targets = {}
    for row in result['packages']:
        name = row[0]
        notify('prepare', name)
        targets[name] = stage(name, releases[name])
    units = services() if 'agent' in targets else []
    if 'builder' in targets:
        command(['systemctl', 'is-active', 'project-agent.service'])
        require(not Path('/var/lib/project-agent/receipt').exists(), 'busy')
        units.append('project-agent.service')
    old = {name: str((ROOT / name / 'current').resolve()) for name in targets}
    trial = dict(old=old, units=units)
    notify('activate')
    save(TRIAL, trial)
    try:
        for name, target in targets.items():
            switch(ROOT / name / 'previous', old[name])
            switch(ROOT / name / 'current', target)
        if units or 'reporter' in targets:
            notify('restart')
        restart(trial)
        # Import and run the actual selected updater in a fresh interpreter.
        command([sys.executable, '-I', '-B', str(ROOT / 'updater/current/updater.py'), '--probe', str(task['job'])], 115)
    except Exception as exc:
        logging.warning('Component health check failed (%s), rolling back', type(exc).__name__)
        rollback()
        raise packages.Blocked('rollback') from exc
    TRIAL.unlink()
    return dict(failed=[], reboot=False)
