#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Explicit disposable four-port guest exercise. No boot hook or PF writer.
set -eu
set -o pipefail
umask 077
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
test "$#" = 1 && test "$1" = --isolated-em2-em3 || exit 78
test "$(uname -srm)" = 'OpenBSD 8.0 amd64'
test "$(id -u)" = 0
test -S /var/run/arxwall-guardian/intent.sock
test "$(sysctl -n kern.watchdog.period)" = 0
test "$(sysctl -n net.inet.ip.forwarding)" = 0
test "$(sysctl -n net.inet6.ip6.forwarding)" = 0
for proc in dhcpd unbound rad; do
    if pgrep -x "$proc" >/dev/null; then exit 78; fi
done
for addr in em2:192.168.51.1 em3:192.168.60.1; do
    ifconfig "${addr%:*}" | grep -F "inet ${addr#*:} " >/dev/null
done
ifconfig em2 | grep -F 'inet6 2001:db8:48::1 prefixlen 64' >/dev/null
ifconfig em3 | grep -F 'inet6 2001:db8:48:1::1 prefixlen 64' >/dev/null
selected() {
    chroot -u _arxcore -g _arxcore / /usr/local/bin/arxwallctl gateway selected "$1" </mnt/policy.json
}
# Compare unprivileged output against trusted, independently staged bytes.
# Only the authenticated read-only media supplies daemon inputs.
check() {
    for service in dhcpd unbound rad; do
        selected "$service" | cmp -s - "/mnt/$service.conf"
    done
}
check
dhcpd -n -c /mnt/dhcpd.conf em2 em3
unbound-checkconf /mnt/unbound.conf
rad -n -f /mnt/rad.conf
test -s /var/unbound/db/root.key
before=$(pfctl -sr | sha256)
mkdir -m 0700 /var/run/arxwall-gateway-test
cd /var/run/arxwall-gateway-test
: > leases
unbound -c /mnt/unbound.conf
dhcpd -l /var/run/arxwall-gateway-test/leases -c /mnt/dhcpd.conf em2 em3
rad -f /mnt/rad.conf
sleep 2
for proc in dhcpd unbound rad; do pgrep -x "$proc" >/dev/null; done
check
test "$before" = "$(pfctl -sr | sha256)"
echo GATEWAY_SERVICES_MATCH_GUARDIAN
