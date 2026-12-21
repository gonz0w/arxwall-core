#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Fresh, disconnected test peer only. em0 is reserved for management.
set -eu
set -o pipefail
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
test "$#" = 1 || exit 78
case "$1" in
    --isolated-em1-em2|--recheck-em1-em2) ;;
    *) exit 78 ;;
esac
test "$(uname -srm)" = 'OpenBSD 8.0 amd64'
test "$(id -u)" = 0
for spec in em1:05 em2:06; do
    port=${spec%:*}
    ifconfig "$port" | grep -F "lladdr 52:54:00:00:48:${spec#*:}" >/dev/null
    if [ "$1" = --isolated-em1-em2 ] && ifconfig "$port" | grep -q 'inet '; then exit 78; fi
done
if [ "$1" = --isolated-em1-em2 ]; then
    ifconfig em1 rdomain 49
    ifconfig em2 rdomain 51
    for client in dhcpleased slaacd; do
        if ! pgrep -x "$client" >/dev/null; then /sbin/"$client"; fi
    done
    for port in em1 em2; do
        ifconfig "$port" inet autoconf
        ifconfig "$port" inet6 autoconf
    done
fi

verify() {
    port=$1 domain=$2 subnet=$3 prefix=$4
    for attempt in $(jot 60); do
        if ifconfig "$port" | awk -v v4="$subnet.100" -v v6="$prefix" '
            $1 == "inet" && $2 == v4 { lease = 1 }
            $1 == "inet6" && $2 !~ /^fe80:/ {
                if (index($2, v6) != 1 || $4 != 64) bad = 1
                if (v6 == "2001:db8:48:" && $2 !~ /^2001:db8:48:0?:/) bad = 1
                if ($0 !~ /tentative|duplicated|deprecated/) addr = 1
            }
            END { exit !(lease && addr && !bad) }
        '; then break; fi
        if [ "$attempt" = 60 ]; then ifconfig "$port"; exit 1; fi
        sleep 1
    done
    for server in "$subnet.1" "$prefix:1"; do
        for mode in +notcp +tcp; do
            answer=$(route -T "$domain" exec dig +short +tries=1 +time=4 "$mode" "@$server" localhost. A)
            test "$answer" = 127.0.0.1
        done
    done
    echo "$port DHCP, SLAAC and dual-stack UDP/TCP DNS passed"
}
verify em1 49 192.168.51 2001:db8:48:
verify em2 51 192.168.60 2001:db8:48:1:
