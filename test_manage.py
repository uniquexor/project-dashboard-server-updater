"""Exercise reporter adoption without access to systemd or the real service paths."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class ManageTests(unittest.TestCase):
    def adopt(self, mode, timer=True):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        base = root / 'releases'
        (base / 'updater').mkdir(parents=True)
        (base / 'updater/current').symlink_to(root)
        (root / 'config').write_text('test')
        state = root / 'inventory'
        state.mkdir()
        script = Path(__file__).with_name('manage.sh').read_text()
        self.assertTrue(script.startswith('#!/bin/bash\n'))
        script = (script.replace('/opt/project-dashboard-releases', str(base))
                  .replace('/var/lib/project-dashboard-server-updater', str(root))
                  .replace('/var/lib/dashboard-inventory', str(state))
                  .replace('/etc/systemd/system', str(root))
                  .replace('/usr/bin/php', '/bin/true')
                  .replace('$EUID', '0'))
        mocks = 'id() { echo 123; }\nrunuser() { return 0; }\nsystemctl() { ' + (
            'return 0;' if timer else 'return 1;') + ' }\n'
        arg = 'send' if mode == 'send' else str(state)
        result = subprocess.run(['bash', '-c', mocks + script, 'manage.sh', 'reporter', 'demo',
                                 '/bin/true', '/bin/true', str(root / 'config'), arg])
        if not timer:
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((base / 'reporter/current').exists())
            return
        result.check_returncode()
        unit = (root / 'dashboard-inventory.service.d/99-release.conf').read_text()
        self.assertIn('server-reporter.php {} {}/config'.format(mode, root), unit)
        if mode == 'send':
            self.assertNotIn('ReadWritePaths', unit)
        else:
            self.assertIn('ReadWritePaths=' + str(state), unit)

    def test_existing_timer(self):
        self.adopt('send')

    def test_send_requires_timer(self):
        self.adopt('send', timer=False)

    def test_auto(self):
        self.adopt('auto')
