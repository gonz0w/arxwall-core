#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Invoked by the commissioning owner after obtaining the live target grant.
set -eu
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
umask 077
inputs=/var/db/bootweave-probe
share=/usr/local/share/arxwall
test "$(sha256 -q /etc/rc)" = be46291c25eb182a6a81e2004a468d2303002668caf74d316af87ffa1b76040c
# The third, read-only CD carries private per-target provisioning inputs.
# Its contents are checked against the build pins before they can be used.
if [ ! -b /dev/cd2c ]; then
    [ ! -e /dev/cd2c ] && [ ! -L /dev/cd2c ] || exit 1
    (cd /dev && /bin/sh MAKEDEV cd2)
fi
mkdir -m 0700 "$inputs"
mount -t cd9660 -o ro,nodev,nosuid,noexec /dev/cd2c "$inputs"
test "$(stat -f '%HT:%u:%g:%Lp:%l' "$inputs/confirmation.key")" = 'Regular File:0:0:400:1'
test "$(stat -f '%HT:%u:%g:%Lp:%l' "$inputs/confirmation.crt")" = 'Regular File:0:0:444:1'
test "$(sha256 -q "$inputs/confirmation.key")" = "$(cat "$share/ARX_RUNTIME_KEY.sha256")"
test "$(sha256 -q "$inputs/confirmation.crt")" = "$(cat "$share/ARX_RUNTIME_CERT.sha256")"
mkdir -m 0755 /etc/arxwall
mkdir -m 0700 /etc/arxwall/policy-state /etc/arxwall/confirmation
for account in _arxcmp _arxcore _arxverify; do
    groupadd "$account"
    useradd -g "$account" -d /var/empty -s /sbin/nologin "$account"
done
install -m 0400 "$inputs/confirmation.key" /etc/arxwall/confirmation/confirmation.key
install -m 0444 "$inputs/confirmation.crt" /etc/arxwall/confirmation/confirmation.crt
install -m 0600 /dev/null /etc/arxwall/guardian.lock
install -m 0555 "$share/recovery.rc" /etc/arxwall/rc.install
mv /etc/arxwall/rc.install /etc/rc
