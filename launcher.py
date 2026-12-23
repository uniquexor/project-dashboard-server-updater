"""Stable recovery entry point. Never imports an unconfirmed release."""
import fcntl
import os
from pathlib import Path
import subprocess
import sys

state = Path('/var/lib/project-dashboard-server-updater')
root = Path('/opt/project-dashboard-releases/updater')
if os.getuid() != 0:
    sys.exit('Run as root')
os.umask(0o077)
with (state / 'launcher.lock').open('a') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if (state / 'trial').exists():
        # A terminated process left a pending transaction. Recover with the original code.
        import json
        old = json.loads((state / 'trial').read_text())['old'].get('updater', str(root / 'current'))
        subprocess.run([sys.executable, '-I', '-B', str(Path(old) / 'updater.py'), '--rollback'], check=True)
    os.execv(sys.executable, [sys.executable, '-I', '-B', str(root / 'current/updater.py')])
