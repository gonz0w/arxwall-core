#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Explicit local operator step. Never run by pkg_add or boot.
set -eu
set -o pipefail
umask 077
ulimit -c 0
PATH=/bin:/sbin:/usr/bin:/usr/sbin
LC_ALL=C
export PATH LC_ALL

refuse() {
    echo 'Planning provisioning refused. Inspect the protected installation before retrying.' >&2
    exit 1
}
[ "$#" -eq 0 ] && [ "$(uname -srm)" = 'OpenBSD 8.0 amd64' ] || refuse
[ "$(id -u)" = 0 ] && [ "$(id -g)" = 0 ] || refuse
gid=$(id -g _arxcore)
[ "$gid" -gt 0 ] && [ "$(id -gn _arxcore)" = _arxcore ] || refuse
for dir in / /etc /etc/arxwall /var /var/run; do
    [ "$(stat -f '%HT:%u:%g:%Lp' "$dir")" = 'Directory:0:0:755' ] || refuse
done
[ "$(stat -f '%HT:%u:%g:%Lp' /var/run/arxwall-guardian)" = "Directory:0:$gid:750" ] || refuse
[ "$(stat -f '%HT:%u:%g:%Lp:%l' /var/run/arxwall-guardian/intent.sock)" = "Socket:0:$gid:660:1" ] || refuse

# Exclusive creation serializes provisioning. On interruption leave the
# directory private and refuse reuse, including symlinks and partial runs.
cd /etc/arxwall
mkdir -m 0700 core || refuse
cd core
mkdir -m 0700 clients
token() {
    openssl rand 32 | openssl base64 -A | tr '/+' '_-' | tr -d '=\r\n' > "$1"
    [ "$(stat -f %z "$1")" = 43 ] || refuse
    printf '\n' >> "$1"
    [ "$(stat -f '%HT:%u:%g:%Lp:%l' "$1")" = 'Regular File:0:0:600:1' ] || refuse
    # Hash the 43 bearer characters only. Keep the raw token out of argv.
    tr -d '\n' < "$1" | sha256 -q
}
observation=$(token clients/management.token)
planning=$(token clients/planning.token)
principal=$(openssl rand 32 | hexdump -ve '1/1 "%02x"')
for value in "$planning" "$observation" "$principal"; do
    [ "${#value}" -eq 64 ] || refuse
    case "$value" in *[!0-9a-f]*) refuse ;; esac
    [ -n "$(printf '%s' "$value" | tr -d 0)" ] || refuse
done
[ "$planning" != "$observation" ] || refuse
printf '%s\n' "$observation" > observation.sha256
printf '{"version":1,"principal":"%s","verifier":"sha256:%s"}\n' "$principal" "$planning" > planning-principal.json
chgrp _arxcore observation.sha256 planning-principal.json .
chmod 0640 observation.sha256 planning-principal.json
# Publish only the verifiers. The client directory stays root:wheel 0700.
chmod 0750 .
echo 'Planning credentials provisioned. Client tokens are in the root-only clients directory.'
