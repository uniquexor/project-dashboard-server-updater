#!/bin/bash
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && $# == 2 && -d /run/systemd/system ]] || { echo 'Run as root on systemd with HTTPS_ORIGIN SERVER_ID' >&2; exit 1; }
cd -- "$(dirname -- "$0")"
dir=/opt/project-dashboard-server-updater
state=/var/lib/project-dashboard-server-updater
[[ ! -e $state/config && ! -e $state/receipt ]] || { echo 'Already configured or a receipt is pending' >&2; exit 1; }
python=/usr/bin/python3
if [[ -x /usr/bin/apt-get ]]; then
    manager=apt
    "$python" -I -c 'import apt, apt_pkg'
elif [[ -x /usr/bin/dnf ]]; then
    manager=dnf
    if [[ -x /usr/libexec/platform-python ]]; then python=/usr/libexec/platform-python; fi
    "$python" -I -c 'import dnf, dnf.transaction'
else
    echo 'APT or DNF required' >&2
    exit 1
fi
for path in "$dir" "$state"; do
    [[ ! -L $path && ( ! -e $path || $(stat -c %u:%a "$path") == 0:700 ) ]] || exit 1
    install -d -m700 "$path"
done
install -m600 updater.py packages.py "$dir/"
"$python" -I "$dir/updater.py" --enroll "$1" "$2" "$manager"
cat >/etc/systemd/system/project-dashboard-server-updater.service <<EOF
[Unit]
Description=Project Dashboard OS package updater
After=network-online.target
[Service]
Type=oneshot
UMask=0077
TimeoutStartSec=infinity
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=$python -I $dir/updater.py
EOF
cat >/etc/systemd/system/project-dashboard-server-updater.timer <<EOF
[Unit]
Description=Poll Project Dashboard for package maintenance
[Timer]
OnBootSec=15s
OnUnitInactiveSec=15s
AccuracySec=2s
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now project-dashboard-server-updater.timer
