"""Local package policy. No package name, path or command is supplied by the API."""
import hashlib
import json
import os
import shutil
import subprocess


class Blocked(Exception):
    pass


def digest(plan):
    return hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()


def check_space(plan):
    # Reserve headroom on each filesystem, also when the package cache is separate.
    for path in ('/', '/usr', '/var', '/var/cache', '/boot'):
        if os.path.isdir(path):
            free = shutil.disk_usage(path).free
            if path == '/boot' and os.path.ismount(path):
                required = 128 * 1024 ** 2 if any(p[0].startswith(('linux-', 'kernel')) for p in plan['packages']) else 0
            else:
                required = plan['download'] + plan['space'] + 256 * 1024 ** 2
            if free < required:
                raise Blocked('space')


def review(manager, packages, download, space, approved):
    plan = dict(manager=manager, packages=sorted(packages), download=int(download), space=max(0, int(space)))
    if len(packages) > 2000:
        raise Blocked('large')
    if any(len(value.encode()) > 255 for row in packages for value in row):
        raise Blocked('large')
    if approved and digest(plan) != approved:
        raise Blocked('changed')
    if packages:
        check_space(plan)
    return plan


def apt_plan(mode, approved):
    import apt
    import apt_pkg
    cache = apt.Cache()
    if not approved and not cache.update(raise_on_error=True):
        raise Blocked('metadata')
    with apt_pkg.SystemLock():
        cache.open()
        if cache.broken_count or cache.dpkg_journal_dirty:
            raise Blocked('broken')
        if mode == 'security':
            found = False
            for pkg in cache:
                if not pkg.is_upgradable:
                    continue
                if any(o.trusted and o.archive.endswith('-security') for o in pkg.candidate.origins):
                    found = True
                    if pkg._pkg.selected_state != apt_pkg.SELSTATE_HOLD:
                        pkg.mark_upgrade()
            if not found:
                raise Blocked('security')
        else:
            cache.upgrade(dist_upgrade=False)
        rows = []
        for pkg in cache.get_changes():
            if pkg.marked_delete or pkg.marked_downgrade or pkg.marked_reinstall:
                raise Blocked('remove')
            v = pkg.candidate
            if not v or not any(o.trusted for o in v.origins) or not v.sha256:
                raise Blocked('trust')
            if pkg._pkg.selected_state == apt_pkg.SELSTATE_HOLD:
                raise Blocked('held')
            rows.append([pkg.fullname, pkg.installed.version if pkg.installed else '', v.version, v.sha256])
        if cache.broken_count:
            raise Blocked('broken')
        plan = review('apt', rows, sum(p.candidate.size for p in cache.get_changes()), cache.required_space, approved)
        if approved and rows:
            os.environ['DEBIAN_FRONTEND'] = 'noninteractive'
            os.environ['NEEDRESTART_MODE'] = 'l'
            apt_pkg.config.set('DPkg::Options::', '--force-confold')
            if not cache.commit(allow_unauthenticated=False):
                raise Blocked('install')
        return plan


def dnf_plan(mode, approved):
    import dnf
    import dnf.transaction
    with dnf.Base() as base:
        base.conf.read()
        base.read_all_repos()
        for repo in base.repos.iter_enabled():
            repo.skip_if_unavailable = False
            if not approved:
                repo.metadata_expire = 0
        base.fill_sack()
        if mode == 'security':
            if not hasattr(base, 'add_security_filters'):
                raise Blocked('security')
            base.add_security_filters('gte', types=['security'])
        base.upgrade_all()
        base.resolve(allow_erasing=False)
        rows, downloads, space = [], 0, 0
        old = {}
        for item in base.transaction or ():
            pkg = item.pkg
            if item.action == dnf.transaction.PKG_UPGRADED:
                old[(pkg.name, pkg.arch)] = pkg
            elif item.action not in (dnf.transaction.PKG_INSTALL, dnf.transaction.PKG_UPGRADE):
                raise Blocked('remove')
        incoming = list(base.transaction.install_set) if base.transaction else []
        for pkg in incoming:
            previous = old.pop((pkg.name, pkg.arch), None)
            if not pkg.repo.gpgcheck or not pkg.chksum:
                raise Blocked('trust')
            rows.append([pkg.name + '.' + pkg.arch, previous.evr if previous else '', pkg.evr, pkg.chksum[1].hex()])
            downloads += pkg.downloadsize
            space += max(0, pkg.installsize - (previous.installsize if previous else 0))
        if old:
            raise Blocked('remove')
        if mode == 'security' and not rows:
            raise Blocked('security')
        plan = review('dnf', rows, downloads, space, approved)
        if approved and rows:
            base.download_packages(incoming)
            if any(base.package_signature_check(p)[0] != 0 for p in incoming):
                raise Blocked('trust')
            base.do_transaction()
        return plan


def failed_units():
    output = subprocess.check_output(['/usr/bin/systemctl', 'list-units', '--failed', '--type=service',
                                      '--no-legend', '--plain', '--no-pager'], universal_newlines=True)
    return {line.split()[0] for line in output.splitlines() if line.strip()}


def execute(task, manager):
    mode = task['mode']
    if mode not in ('security', 'all', 'refresh') or task['stage'] not in ('plan', 'apply'):
        raise Blocked('policy')
    applying = task['stage'] == 'apply'
    if applying and (mode == 'refresh' or not task.get('digest')):
        raise Blocked('policy')
    backend = {'apt': apt_plan, 'dnf': dnf_plan}[manager]
    before = failed_units() if applying else set()
    try:
        plan = backend(mode, task['digest'] if applying else None)
    except Exception:
        if applying:
            print('New failed units:', sorted(failed_units() - before))
        raise
    if not applying:
        return {'plan': plan}
    failed = sorted(failed_units() - before)
    reboot = os.path.exists('/run/reboot-required')
    if manager == 'dnf':
        reboot = subprocess.call(['/usr/bin/needs-restarting', '-r']) != 0 if os.path.exists('/usr/bin/needs-restarting') else None
    return {'failed': failed[:50], 'reboot': reboot}
