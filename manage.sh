#!/bin/bash
# Adopt existing services explicitly. No credentials or application data are moved.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
base=/opt/project-dashboard-releases
state=/var/lib/project-dashboard-server-updater
[[ $EUID == 0 && -L $base/updater/current && -s $state/config ]] || exit 1
exec 9>"$state/lock"
flock -n 9 || { echo 'Retry when updater is idle.' >&2; exit 1; }
[[ ! -e $state/trial && ! -e $state/receipt ]] || exit 1
case $1 in
    agent)
        d=$base/agent
        repo=/opt/project-dashboard-agent
        [[ ! -e $d/current && ! -L $d/current && -f $repo/bin/agent/account.php ]]
        for path in /opt/project-dashboard "$repo" "$repo/bin" "$repo/bin/agent"; do
            [[ ! -L $path && $(stat -c %u "$path") == 0 && -z $(find "$path" -maxdepth 0 -perm /022 -print) ]]
        done
        git -C "$repo" diff --quiet HEAD --
        [[ -z $(git -C "$repo" status --porcelain) ]]
        [[ $(realpath /opt/project-dashboard/agent) == "$repo/bin/agent" && -L /opt/project-dashboard/agent ]]
        install -d -m755 "$d"
        ln -s "$repo" "$d/current"
        ln -sfnT "$d/current/bin/agent" /opt/project-dashboard/agent
        drop=/etc/systemd/system/project-dashboard-restart@.service.d
        install -d -m755 "$drop"
        printf '[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I /opt/project-dashboard/agent/restart.py\n' >"$drop/50-release.conf"
        ;;
    builder)
        d=$base/builder
        [[ ! -e $d/current && ! -L $d/current && -f /opt/project-agent/agent.php ]]
        [[ $(systemctl show -p User --value project-agent.service) == project-agent ]]
        install -d -m755 "$d" "$d/legacy" "$d/legacy/bin"
        ln -s /opt/project-agent "$d/legacy/bin/agent"
        ln -s "$d/legacy" "$d/current"
        drop=/etc/systemd/system/project-agent.service.d
        install -d -m755 "$drop"
        printf '[Service]\nExecStart=\nExecStart=/usr/bin/php %s/current/bin/agent/agent.php\n' "$d" >"$drop/50-release.conf"
        ;;
    reporter)
        # Arguments: non-root service account, PHP binary, existing script, JSON config, writable state folder or "send".
        [[ $# == 6 && $2 =~ ^[a-z_][a-z0-9_-]*$ && $(id -u "$2") != 0 ]]
        [[ $3 == /usr/bin/php || $3 == /usr/local/bin/php || $3 == /usr/bin/php82 ]]
        for file in "$4" "$5"; do [[ $file =~ ^/[A-Za-z0-9_./-]+$ ]]; done
        [[ -f $4 && -f $5 && -x $3 && $(id -u "$2") -gt 0 ]]
        runuser -u "$2" -- test -r "$5"
        if [[ $6 == send ]]; then
            # Keep the existing periodic schedule, including on rollback to a send-only reporter.
            systemctl cat dashboard-inventory.timer >/dev/null
            args="send $5"
        else
            [[ $6 =~ ^/[A-Za-z0-9_./-]+$ && -d $6 ]]
            runuser -u "$2" -- test -w "$6"
            args="auto $5 $6"
        fi
        d=$base/reporter
        [[ ! -e $d/current && ! -L $d/current ]]
        install -d -m755 "$d" "$d/legacy" "$d/legacy/bin"
        ln -s "$4" "$d/legacy/bin/server-reporter.php"
        ln -s "$d/legacy" "$d/current"
        if ! systemctl cat dashboard-inventory.service >/dev/null 2>&1; then
            printf '[Unit]\nDescription=Dashboard inventory\n[Service]\nType=oneshot\n' >/etc/systemd/system/dashboard-inventory.service
        fi
        drop=/etc/systemd/system/dashboard-inventory.service.d
        install -d -m755 "$drop"
        printf '[Service]\nUser=%s\nExecStart=\nExecStart=%s %s/current/bin/server-reporter.php %s\n' "$2" "$3" "$d" "$args" >"$drop/99-release.conf"
        if [[ $6 == /var/lib/dashboard-inventory ]]; then
            printf 'ReadWritePaths=/var/lib/dashboard-inventory\n' >>"$drop/99-release.conf"
        fi
        if ! systemctl cat dashboard-inventory.timer >/dev/null 2>&1; then
            printf '[Timer]\nOnBootSec=2min\nOnUnitInactiveSec=2min\n[Install]\nWantedBy=timers.target\n' >/etc/systemd/system/dashboard-inventory.timer
        fi
        ;;
    *) exit 1 ;;
esac
systemctl daemon-reload
if [[ $1 == reporter ]]; then
    systemctl enable --now dashboard-inventory.timer
    systemctl start dashboard-inventory.service
fi
