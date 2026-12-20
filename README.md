# Project Dashboard Server Updater

Optional Linux package worker for Project Dashboard. Requires systemd and the distribution Python interpreter with python3-apt (APT) or python3-dnf (DNF 4). Python 3.6+ is required. No web listener, shell command API, remote package names, distribution upgrade or reboot action.

## Trust and policy

Enrolling grants the dashboard authority to schedule system package upgrades as root. Only connect a dashboard and OS repositories you trust. A compromised dashboard can approve its own plans. Use an independent backup and console or SSH recovery path. Stop the timer to suspend new jobs.

The worker refreshes metadata and resolves packages locally. Plans include versions, package checksums and estimated disk requirements. Security mode uses trusted APT candidate archives ending in -security or DNF security advisories. Dependencies may also be installed. Without relevant metadata, check manually. APT uses conservative upgrades and preserves existing dpkg configuration files on conflict. DNF requires GPG checks and already trusted keys. Removals, replacements and downgrades block the transaction. Review disk usage separately for unusual mount layouts.

After password confirmation in the dashboard the worker resolves again, checks the local plan digest and consumes its authorization before installing. The root-only receipt survives connection loss. Interrupted tasks report an error on the next poll. No automatic rollback. Package hooks can restart services. Newly failed systemd services and reboot hints are reported after installation.

## Installation

The dashboard Linux connection wizard offers both combined and updater-only installation. For manual installation check out the reviewed revision specified in the dashboard in a root-owned directory. As root in that directory, replace the example URL and numeric server ID. Use the separate single-use updater code from the wizard.

```bash
read -rsp 'Updater code: ' code
printf '%s\n' "$code" | bash ./install.sh https://dashboard.example.org 12
unset code
systemctl status project-dashboard-server-updater.timer
journalctl -u project-dashboard-server-updater.service -n 30
```

The service polls over HTTPS about every 15 seconds. Its token and local journal live in /var/lib/project-dashboard-server-updater, mode 0700. Never commit or share that directory. One enrollment per OS installation. The existing inventory reporter remains independent.

## Maintenance

Stop the timer and wait until the oneshot service is inactive. Check for pending tasks and receipts before changing code or credentials. To update from a reviewed checkout, install packages.py and updater.py as root with mode 0600 into /opt/project-dashboard-server-updater and start the timer. To disconnect, disable the timer with systemctl disable --now project-dashboard-server-updater.timer and revoke the key in the dashboard. For a fresh enrollment securely retire the old state directory after resolving any interrupted work.

## Tests

Run `python3 -B -m unittest -v` as an ordinary Linux user. Unit tests use fake package transactions. Test on a disposable VM for the target distribution before production use.

## Automatic package checks

The dashboard requests a read-only plan on local package database or metadata changes
and daily, retrying failures after 15 minutes. APT and DNF use the same transaction
policy as a full update. Only a matching package, installed version and candidate can
be classified. A failed check leaves candidates unverified. Checks never approve or
apply a transaction. Manual refresh and full planning also supply a new assessment.
