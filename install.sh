#!/bin/bash
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && -d /run/systemd/system ]] || { echo 'Run as root on systemd' >&2; exit 1; }
[[ $# == 2 || ( $# == 1 && $1 == --upgrade ) ]] || exit 1
for tool in git openssl flock; do command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }; done
cd -- "$(dirname -- "$0")"
dir=/opt/project-dashboard-server-updater
state=/var/lib/project-dashboard-server-updater
releases=/opt/project-dashboard-releases
for path in "$releases" "$releases/updater"; do
    [[ ! -L $path && ( ! -e $path || $(stat -c %u:%a "$path") == 0:755 ) ]] || exit 1
done
if [[ $1 == --upgrade ]]; then
    [[ -s $state/config && ! -e $releases/updater/current ]] || { echo 'Use --upgrade only for the legacy updater' >&2; exit 1; }
else
    [[ ! -e $state/config ]] || { echo 'Already configured' >&2; exit 1; }
fi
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
exec 9>"$state/lock"
flock -n 9 || { echo 'Updater busy, retry later.' >&2; exit 1; }
[[ ! -e $state/receipt && ! -e $state/trial ]] || { echo 'Pending operation' >&2; exit 1; }
"$python" -I -B updater.py --check 1.0.0
openssl pkey -pubin -in release.pem -noout
install -d -m755 "$releases" "$releases/updater"
release="$releases/updater/1.0.0-bootstrap"
[[ ! -L $release && ( ! -e $release || $(stat -c %u:%a "$release") == 0:700 ) ]] || exit 1
install -d -m700 "$release"
install -m600 updater.py packages.py components.py "$release/"
install -m600 launcher.py release.pem manage.sh "$dir/"
ln -sfnT "$release" "$releases/updater/current"
if [[ $1 != --upgrade ]]; then
    flock -u 9
    "$python" -I -B "$release/updater.py" --enroll "$1" "$2" "$manager"
fi
cat >/etc/systemd/system/project-dashboard-server-updater.service <<EOF
[Unit]
Description=Project Dashboard OS package updater
After=network-online.target
[Service]
Type=oneshot
UMask=0077
TimeoutStartSec=infinity
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
Environment=GIT_TERMINAL_PROMPT=0
ExecStart=$python -I -B $dir/launcher.py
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
flock -u 9
systemctl daemon-reload
systemctl enable --now project-dashboard-server-updater.timer
