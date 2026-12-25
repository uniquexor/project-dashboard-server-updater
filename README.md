# Project Dashboard Server Updater

Optional Linux package worker for Project Dashboard. Requires systemd and the distribution Python interpreter with python3-apt (APT) or python3-dnf (DNF 4). Python 3.6+ is required. No web listener, shell command API, remote package names, distribution upgrade or reboot action.

## Trust and policy

Enrolling grants the dashboard authority to schedule system package upgrades as root. Only connect a dashboard and OS repositories you trust. A compromised dashboard can approve its own plans. Use an independent backup and console or SSH recovery path. Stop the timer to suspend new jobs.

The worker refreshes metadata and resolves packages locally. Plans include versions, package checksums and estimated disk requirements. Security mode uses trusted APT candidate archives ending in -security or DNF security advisories. Dependencies may also be installed. Without relevant metadata, check manually. APT uses conservative upgrades and preserves existing dpkg configuration files on conflict. DNF requires GPG checks and already trusted keys. Removals, replacements and downgrades block the transaction except for the DNF kernel retention case described below. Review disk usage separately for unusual mount layouts.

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

## Managed components (protocol 2)

Install the dashboard migration and UI first. Use a reviewed Git checkout at the exact revision in the wizard. Requires Git, OpenSSL, flock, Python 3.6+ and systemd. Run as root when no job, review or receipt is pending. The legacy updater cannot upgrade itself until this one-time transition.

```bash
bash install.sh --upgrade
systemctl is-active project-dashboard-server-updater.timer
bash /opt/project-dashboard-server-updater/manage.sh agent
```

The agent command adopts an existing clean, root-owned /opt/project-dashboard-agent checkout reached through /opt/project-dashboard/agent. Its original checkout remains the rollback target. The worker unit must use /opt/project-dashboard/agent/account.php. Review systemd drop-ins and restart the worker units between jobs if you change their paths.

To adopt an existing systemd reporter, supply its non-root user, PHP binary, previous script, existing config and writable private state directory. For an existing periodic timer that runs the reporter in send mode, pass the literal `send` instead of a state directory. This preserves the schedule and requires no writable directory. The script creates a service override and keeps the existing timer. Remove duplicate cron scheduling for that exact reporter. The combined Linux wizard does this setup for new installations. Do not run adoption twice.

```bash
bash /opt/project-dashboard-server-updater/manage.sh reporter dashboard-inventory /usr/local/bin/php /opt/project-dashboard/server-reporter.php /etc/dashboard-inventory.json /var/lib/dashboard-inventory
```

The updater, agent and [server reporter](https://github.com/uniquexor/project-dashboard-server-reporter) use public GitHub HTTPS. Update the worker first if it still runs 1.0.0. The signed catalog retains its original reporter pin for that worker. Version 1.0.1 and later read the separate public_reporter pin. No dashboard deploy key is needed for server inventory.

In the server menu choose components, select a single managed component or all, review versions and approve. A legacy installation is displayed as 0.0.0 until the first managed release. Only higher versions are planned. Latest versions are cached for one hour, refreshed during plan and apply. Releases use fixed source repositories and an RSA/SHA-256 signed catalog. The approved digest includes the exact Git commits. Staging happens before activation. Keep enough disk for a shallow Git fetch. The updater does not execute repository installation scripts.

Version 1.0.2 can report preparation, activation and service restart to a compatible dashboard. Progress is optional. Success still requires the live version check and the final receipt.

The stable launcher and pinned public key are the local recovery boundary. The updater switches current and previous links under /opt/project-dashboard-releases, starts affected services and invokes a fresh updater process to check protocol, HTTPS and new component heartbeats. On failure it restores the old links. An outstanding trial after a power loss is rolled back on the next timer tick. If rollback itself fails inspect journalctl -u project-dashboard-server-updater, repair failed services and retry the timer. Keep the state directory and previous versions. The launcher and key are replaced only by a reviewed manual bootstrap. Rotating the signing key requires re-pinning it locally.

## Publishing

Review the release source, bump its advertised version, test and push the source commits before publishing the catalog. For the updater also change the bootstrap version in install.sh. Use Windows PowerShell with Python cryptography for the user who signs releases. Initialize once on a new trust domain with .\sign-release.ps1 -Initialize. Never replace an enrolled key silently. The private key stays in Windows CNG. Use the same version for each component's code and catalog, and never reuse a release version for changed code.

```powershell
.\sign-release.ps1 -Agent $agentCommit -AgentVersion 1.1.0 -Reporter $reporterCommit -ReporterVersion 1.0.1 -Builder $dashboardCommit -BuilderVersion 1.2.0 -Updater $updaterCommit -UpdaterVersion 1.0.4
git add releases.json
git commit -m "Publish reviewed component catalog"
git push origin main
```

On a separate, already linked Builder host only, `bash /opt/project-dashboard-server-updater/manage.sh builder` registers an existing project-agent.service. Its server association in the dashboard must match. This updates the PHP runner, not the Docker daemon or base images. Only Builder needs read access to the private project-dashboard repository. Configure non-interactive Git HTTPS or a read-only deploy key in /var/lib/project-dashboard-server-updater/reporter-ssh (legacy filename, root, 0600) with a verified GitHub host key in root's known_hosts.

## Tests

Run `python3 -B -m unittest -v` as an ordinary Linux user. Unit tests use fake package transactions. Test on a disposable VM for the target distribution before production use.

## Automatic package checks

DNF reason-only entries do not provide RPM versions. Version 1.0.4 permits one
removal exception at the configured retention limit. DNF must replace the oldest
native kernel, kernel-core and kernel-modules set with a newer complete set.
The running kernel and a separate installed fallback with boot files must remain.
Each removal has an empty target and checksum in the reviewed plan. The worker
rechecks the policy and plan digest before applying. Update the dashboard first
so the review screen supports removal rows.

The dashboard can show the failure code and, for
blocked DNF transactions, the candidate count before policy checks.

The dashboard requests a read-only plan on local package database or metadata changes
and daily, retrying failures after 15 minutes. APT and DNF use the same transaction
policy as a full update. Only a matching package, installed version and candidate can
be classified. A failed check leaves candidates unverified. Checks never approve or
apply a transaction. Manual refresh and full planning also supply a new assessment.
