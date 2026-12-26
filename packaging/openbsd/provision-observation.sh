#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Explicit fresh lab setup only. Never invoked by pkg_add.
set -eu
umask 077
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
test "$#" = 1 && test "$1" = --disposable-observation || exit 78
test "$(uname -srm)" = 'OpenBSD 8.0 amd64'
test "$(id -u)" = 0
cd /usr/local/share/arxwall
pkg_info -qe arxwall-core-0.0.0-observation
for path in /etc/rc.d/arxwall_clock /etc/rc.d/arxwall_observe /var/db/arxwall-observe /var/run/arxwall-ntpd-status; do
    if test -e "$path" || test -L "$path"; then exit 78; fi
done
for key in _arxobserve _arxclock 32762 32764; do
    if id -u "$key" >/dev/null 2>&1 || groupinfo -e "$key"; then exit 78; fi
done
for pair in _arxclock:32764 _arxobserve:32762; do
    name=${pair%:*}
    number=${pair#*:}
    groupadd -g "$number" "$name"
    useradd -u "$number" -g "$name" -d /var/empty -s /sbin/nologin "$name"
done
install -d -m 0700 -o _arxobserve -g _arxobserve /var/db/arxwall-observe
su -m _arxobserve -c '/usr/local/sbin/arxwall-core init --state-dir /var/db/arxwall-observe'
for service in arxwall_clock arxwall_observe; do
    install -m 0555 "$service.rc" "/etc/rc.d/$service"
    rcctl enable "$service"
done
