import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import components as c
import packages
import updater


class ComponentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state = self.root / 'state'
        self.state.mkdir()
        for module, values in [
            (c, dict(ROOT=self.root, STATE=self.state, TRIAL=self.state / 'trial',
                     PUBLIC=self.state / 'release.pem', CATALOG=self.state / 'catalog')),
            (updater, dict(HOME=self.state, LAST=self.state / 'last', PENDING=self.state / 'receipt')),
        ]:
            context = patch.multiple(module, **values)
            context.start()
            self.addCleanup(context.stop)
        self.releases = {}
        for name in c.SOURCES:
            old = self.root / name / '1.0.0-base'
            old.mkdir(parents=True)
            c.switch(old.parent / 'current', old)
            self.releases[name] = dict(version='1.0.1', commit='a' * 40)
        self.task = dict(job=1, mode='components', selection='all', stage='apply')
        self.task['digest'] = packages.digest(c.plan('apt', 'all', self.releases))

    def test_signature(self):
        key = str(self.root / 'test.pem')
        subprocess.run(['openssl', 'genrsa', '-out', key, '2048'], check=True, stderr=subprocess.PIPE)
        c.command(['openssl', 'rsa', '-in', key, '-pubout', '-out', str(c.PUBLIC)])
        legacy = dict(self.releases, reporter=dict(version='1.0.0', commit='b' * 40))
        data = json.dumps(dict(format=1, releases=legacy, public_reporter=self.releases['reporter'])).encode()
        sig = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', key], input=data, stdout=subprocess.PIPE, check=True).stdout
        def envelope(payload):
            return json.dumps(dict(payload=base64.b64encode(payload).decode(), signature=base64.b64encode(sig).decode())).encode()
        self.assertEqual(c.verify(envelope(data)), self.releases)
        with self.assertRaisesRegex(packages.Blocked, 'trust'):
            c.verify(envelope(data.replace(b'1.0.1', b'1.0.2')))

    def test_no_downgrades_or_unknown_components(self):
        self.releases['agent']['version'] = '0.2.0'
        self.assertEqual(c.plan('apt', 'agent', self.releases)['packages'], [])
        with self.assertRaises(packages.Blocked):
            c.plan('apt', '../foo', self.releases)

    def test_changed_catalog(self):
        self.releases['reporter']['commit'] = 'f' * 40
        with patch.object(c, 'catalog', return_value=self.releases), patch.object(c, 'stage') as stage:
            with self.assertRaisesRegex(packages.Blocked, 'changed'):
                c.execute(self.task, 'apt', updater.save)
            stage.assert_not_called()

    def stage(self, name, release):
        target = self.root / name / '1.0.1-release'
        target.mkdir()
        return target

    def apply(self, failed):
        def probe(args, seconds=120):
            if args[0] == 'systemctl':
                self.assertEqual(args, ['systemctl', 'is-active', 'project-agent.service'])
                return
            self.assertTrue(c.TRIAL.exists())
            self.assertEqual(set(c.installed().values()), {'1.0.1'})
            if failed:
                raise RuntimeError('No new heartbeat')
        with patch.object(c, 'catalog', return_value=self.releases), patch.object(c, 'stage', self.stage), \
                patch.object(packages, 'check_space'), patch.object(c, 'services', return_value=['project-dashboard@test.service']), \
                patch.object(c, 'restart') as restart, patch.object(c, 'command', probe):
            if failed:
                with self.assertRaisesRegex(packages.Blocked, 'rollback'):
                    c.execute(self.task, 'apt', updater.save)
            else:
                events = []
                c.execute(self.task, 'apt', updater.save, lambda *event: events.append(event))
                self.assertEqual(events, [('prepare', name) for name in c.SOURCES] + [('activate',), ('restart',)])
            self.assertEqual(restart.call_count, 2 if failed else 1)
            self.assertFalse(c.TRIAL.exists())

    def test_progress_is_optional_and_cannot_break_installation(self):
        with patch.object(updater, 'send', side_effect=OSError('offline')) as send:
            updater.report_progress({}, self.task)('activate')
            send.assert_not_called()
            notify = updater.report_progress({}, dict(self.task, report_progress=True))
            notify('prepare', 'agent')
            notify('activate')
            send.assert_called_once_with({}, dict(job=1, progress='prepare', name='agent'), timeout=2)

    def test_confirm(self):
        self.apply(False)
        self.assertEqual(set(c.installed().values()), {'1.0.1'})

    def test_failed_probe(self):
        self.apply(True)
        self.assertEqual(set(c.installed().values()), {'1.0.0'})

    def test_interrupted(self):
        current = self.root / 'updater/current'
        updater.save(c.TRIAL, dict(old=dict(updater=str(current.resolve())), units=[]))
        c.switch(current, self.root / 'broken')
        c.rollback()
        self.assertEqual(c.installed()['updater'], '1.0.0')

    def test_public_reporter_ignores_private_key(self):
        (self.state / 'reporter-ssh').touch()
        source = self.root / 'public'
        c.command(['git', 'init', '-q', str(source)])
        (source / 'bin').mkdir()
        (source / 'bin/server-reporter.php').write_text('<?php echo 1;')
        c.command(['git', '-C', str(source), 'add', '.'])
        c.command(['git', '-C', str(source), '-c', 'user.email=test@example.org', '-c', 'user.name=test', 'commit', '-qm', 'test'])
        revision = c.command(['git', '-C', str(source), 'rev-parse', 'HEAD'])
        url = 'https://github.com/uniquexor/project-dashboard-server-reporter.git'
        run = c.command
        def local_command(args):
            if '-l' in args:
                return
            self.assertNotIn('reporter-ssh', ' '.join(args))
            return run(args)
        with patch.dict(os.environ, {'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'url.{}.insteadOf'.format(source),
                                     'GIT_CONFIG_VALUE_0': url, 'GIT_ALLOW_PROTOCOL': 'file'}), \
                patch.object(c, 'command', local_command):
            path = c.stage('reporter', dict(version='1.0.1', commit=revision))
            self.assertTrue((path / 'bin/server-reporter.php').is_file())

    def test_git_stage_and_check(self):
        source = self.root / 'source'
        c.command(['git', 'init', '-q', str(source)])
        for file in c.SOURCES['updater'][1]:
            (source / file).write_bytes(Path(__file__).with_name(file).read_bytes())
        c.command(['git', '-C', str(source), 'add', '.'])
        c.command(['git', '-C', str(source), '-c', 'user.email=test@example.org', '-c', 'user.name=test', 'commit', '-qm', 'test'])
        revision = c.command(['git', '-C', str(source), 'rev-parse', 'HEAD'])
        url = 'https://github.com/uniquexor/project-dashboard-server-updater.git'
        with patch.dict(os.environ, {'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'url.{}.insteadOf'.format(source),
                                     'GIT_CONFIG_VALUE_0': url}):
            path = c.stage('updater', dict(version=updater.VERSION, commit=revision))
            self.assertTrue((path / 'components.py').is_file())
            self.assertFalse((path / '.git').exists())
