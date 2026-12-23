import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

import packages
import updater


class Policy(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        paths = patch.multiple(updater, HOME=home, LAST=home / 'last', PENDING=home / 'pending')
        paths.start()
        self.addCleanup(paths.stop)
        self.plan = dict(manager='apt', packages=[['example', '1', '2', 'a' * 64]], download=1, space=2)

    def test_inventory(self):
        sack = Mock()
        current, candidate = Mock(), Mock()
        current.name = candidate.name = 'lib'
        current.arch = candidate.arch = 'aarch64'
        current.version, current.release, candidate.evr = '1', '3', '2:2-1'
        sack.query().installed().latest.return_value = [current]
        sack.query().available().upgrades().latest.return_value = [candidate]
        candidates = packages.dnf_candidates(sack)
        rows = [['lib.aarch64', '1-3', '2:2-1', 'hash']]
        self.assertEqual(packages.classify(candidates, rows), [['lib.aarch64', '1-3', '2:2-1', True]])
        rows[0][2] = '2:2-2'
        self.assertFalse(packages.classify(candidates, rows)[0][3])
        self.assertIsNone(updater.bounded(rows * 2001))

    def test_idle_poll(self):
        with patch.object(updater, 'send', side_effect=[{}, {'assess': True}, {}]) as send, \
                patch.object(packages, 'assess', side_effect=OSError) as assess:
            updater.poll({'manager': 'apt'})
            assess.assert_not_called()
            updater.poll({'manager': 'apt'})
            self.assertIsNone(send.call_args[0][1]['assessment'])
            self.assertEqual(send.call_args[0][1]['assessment_error'], 'OSError')

    def test_digest_changes(self):
        for field in ('manager', 'download', 'space', 'packages'):
            self.assertNotEqual(packages.digest(self.plan), packages.digest(dict(self.plan, **{field: None})))
        with self.assertRaisesRegex(packages.Blocked, 'changed'):
            packages.review(approved='a' * 64, **self.plan)

    def test_full_disk(self):
        with patch.object(packages.shutil, 'disk_usage', return_value=Mock(free=0)):
            with self.assertRaisesRegex(packages.Blocked, 'space'):
                packages.review(approved=None, **self.plan)

    def test_no_unplanned_apply(self):
        for mode in ('refresh', 'all', 'shell'):
            with self.assertRaises(packages.Blocked):
                packages.execute(dict(mode=mode, stage='apply'), 'apt')

    def test_offline_and_replay(self):
        config = {'manager': 'apt'}
        task = dict(job=1, stage='plan', mode='security')
        with patch.object(updater, 'send', side_effect=[{'task': task}, {'accepted': True}]), \
                patch.object(packages, 'execute', return_value={'plan': self.plan}):
            updater.poll(config)
        task.update(stage='apply', digest=packages.digest(self.plan))
        with patch.object(updater, 'send', side_effect=[{'task': task}, OSError('offline')]), \
                patch.object(packages, 'execute', return_value={'failed': [], 'reboot': False}) as apply:
            with self.assertRaises(OSError):
                updater.poll(config)
            apply.assert_called_once()
        self.assertTrue(updater.PENDING.exists())
        with patch.object(updater, 'send', side_effect=[{'accepted': True}, {'task': task}, {'accepted': True}]) as send, \
                patch.object(packages, 'execute') as apply:
            updater.poll(config)
            apply.assert_not_called()
            self.assertEqual(send.call_args[0][1]['error'], 'changed')
        self.assertFalse(updater.PENDING.exists())

    def test_dnf_reject_removals_and_require_signatures(self):
        import sys
        dnf = Mock()
        base = dnf.Base.return_value = unittest.mock.MagicMock()
        base.__enter__.return_value = base
        item = Mock()
        item.action = dnf.transaction.PKG_ERASE
        base.transaction.__iter__.return_value = [item]
        libdnf = Mock()
        libdnf.transaction.TransactionItemAction_REASON_CHANGE = 11
        with patch.dict(sys.modules, {'dnf': dnf, 'dnf.transaction': dnf.transaction,
                                      'libdnf': libdnf, 'libdnf.transaction': libdnf.transaction}):
            with self.assertRaisesRegex(packages.Blocked, 'remove'):
                packages.dnf_plan('security', None)
            base.add_security_filters.assert_called_once_with('gte', types=['security'])
            reason = Mock(action=11)
            type(reason).pkg = unittest.mock.PropertyMock(side_effect=KeyError)
            base.transaction.__iter__.return_value = [reason]
            base.transaction.install_set = []
            with patch.object(packages, 'dnf_candidates', return_value=[('a', '1', '2', 'a')]):
                self.assertEqual(packages.assess('dnf'), [['a', '1', '2', False]])
                base.transaction.__iter__.return_value = [reason, item]
                with self.assertRaises(packages.Blocked) as blocked:
                    packages.assess('dnf')
                self.assertEqual(updater.assessment_failure(blocked.exception),
                                 {'assessment_error': 'remove', 'assessment_candidates': 1})
            base.transaction.__iter__.return_value = [reason]
            pkg = Mock()
            pkg.repo.gpgcheck = False
            base.transaction.install_set = [pkg]
            with self.assertRaisesRegex(packages.Blocked, 'trust'):
                packages.dnf_plan('all', None)
            base.do_transaction.assert_not_called()

    def test_kernel_rotation(self):
        import sys
        from types import SimpleNamespace as Obj
        def group(n):
            return [Obj(name=name, arch='x86_64', epoch=0, version='4', release=str(n),
                        evr='4-' + str(n), repo=Obj(gpgcheck=True), chksum=(1, b'x' * 32),
                        downloadsize=1, installsize=1) for name in sorted(packages.KERNEL_SET)]

        old, backup, running, new = map(group, range(1, 5))
        dnf, libdnf, rpm = Mock(), Mock(), Mock()
        rpm.labelCompare.side_effect = lambda a, b: (a > b) - (a < b)
        dnf.transaction.PKG_INSTALL = 1
        dnf.transaction.PKG_REMOVE = 8
        libdnf.transaction.TransactionItemAction_REASON_CHANGE = 11
        base = dnf.Base.return_value = unittest.mock.MagicMock()
        base.__enter__.return_value = base
        base.conf.installonly_limit = 3
        base.conf.protect_running_kernel = True
        query = base.sack.query().installed().filter
        query.return_value = old + backup + running
        base.transaction.__iter__.return_value = ([Obj(action=1, pkg=p) for p in new]
                                                  + [Obj(action=8, pkg=p) for p in old])
        base.transaction.install_set = new
        host = Obj(machine='x86_64', release='4-3.x86_64')
        with patch.dict(sys.modules, {'dnf': dnf, 'dnf.transaction': dnf.transaction,
                                      'libdnf': libdnf, 'libdnf.transaction': libdnf.transaction, 'rpm': rpm}), \
                patch.object(packages.os, 'uname', return_value=host), \
                patch.object(packages.os.path, 'isfile', return_value=True) as boot, \
                patch.object(packages, 'check_space'), patch.object(packages, 'dnf_candidates', return_value=[]):
            plan = packages.dnf_plan('all', None)
            self.assertEqual(len(plan['packages']), 6)
            self.assertCountEqual([row for row in plan['packages'] if not row[2]],
                             [[p.name + '.x86_64', '4-1', '', ''] for p in old])
            with self.assertRaisesRegex(packages.Blocked, 'changed'):
                packages.dnf_plan('all', packages.digest(dict(plan, packages=plan['packages'][1:])))
            with self.assertRaisesRegex(packages.Blocked, 'remove'):
                packages.execute(dict(mode='all', stage='plan'), 'dnf')
            for remove, install in [(backup, new), (old, []), (old, backup), (old[:-1], new),
                                    (old, new[:-1]), (old + [Obj(name='other')], new)]:
                with self.assertRaisesRegex(packages.Blocked, 'remove'):
                    packages.kernel_rotation(base, remove, install, {})
            host.release = '4-1.x86_64'
            with self.assertRaises(packages.Blocked):
                packages.dnf_plan('all', None)
            host.release = '4-3.x86_64'
            boot.return_value = False
            with self.assertRaises(packages.Blocked):
                packages.dnf_plan('all', None)
            boot.return_value = True
            query.return_value = old + running
            with self.assertRaises(packages.Blocked):
                packages.dnf_plan('all', None)
            base.do_transaction.assert_not_called()

    def test_failed_service(self):
        with patch.object(packages, 'apt_plan'), patch.object(packages, 'failed_units', side_effect=[{'old'}, {'old', 'new'}]):
            result = packages.execute(dict(mode='all', stage='apply', digest='a' * 64), 'apt')
            self.assertEqual(result['failed'], ['new'])


if __name__ == '__main__':
    unittest.main()
