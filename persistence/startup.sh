#!/bin/sh
# SSH-only startup, invoked by Homebrew Channel's persistent boot activity.
# Deliberately installed at /var/lib/webosbrew/startup.sh after review.
# Host syntax checked; device execution and reboot persistence are not yet tested.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
base=/var/lib/webosbrew
sshd="$base/sshd/dropbear"
pidfile=/var/run/lg-root-sshd.pid
keys=/home/root/.ssh/authorized_keys

[ "$(id -u)" = 0 ] || exit 1
[ -x "$sshd" ] && [ -s "$keys" ] || exit 1
[ ! -L "$keys" ] || exit 1
[ "$(sha256sum "$sshd" | cut -d' ' -f1)" = 8f5b03abd1075b843eba4b204de380cd30f7cb2940090f7c13276b54aab70f20 ] || exit 1
exec 9>/tmp/lg-root-sshd.lock
flock -n 9 || exit 0
chmod 700 /home/root/.ssh
chmod 600 "$keys"
chown 0:0 /home/root/.ssh "$keys"

if [ -f "$pidfile" ]; then
    pid=$(cat "$pidfile")
    case "$pid" in ''|*[!0-9]*) exit 1 ;; esac
    if kill -0 "$pid" 2>/dev/null; then
        [ "$(readlink "/proc/$pid/exe")" = "$sshd" ] || exit 1
        touch /tmp/webosbrew_startup
        exit 0
    fi
fi

# -s forbids password login. Host keys persist across full reboots.
"$sshd" -R -s -p 22 -P "$pidfile" 9>&-
attempt=0
while [ ! -s "$pidfile" ] && [ "$attempt" -lt 5 ]; do
    sleep 1
    attempt=$((attempt + 1))
done
[ -s "$pidfile" ]
kill -0 "$(cat "$pidfile")"
touch /tmp/webosbrew_startup
