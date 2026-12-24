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
rotate=no
if [ "$#" -ne 0 ]; then
    [ "$#" -eq 1 ] && [ "$1" = --rotate ] || refuse
    rotate=yes
fi
[ "$(uname -srm)" = 'OpenBSD 8.0 amd64' ] || refuse
[ "$(id -u)" = 0 ] && [ "$(id -g)" = 0 ] || refuse
gid=$(id -g _arxcore)
[ "$gid" -gt 0 ] && [ "$(id -gn _arxcore)" = _arxcore ] || refuse
for dir in / /etc /etc/arxwall /var /var/run; do
    [ "$(stat -f '%HT:%u:%g:%Lp' "$dir")" = 'Directory:0:0:755' ] || refuse
done
[ "$(stat -f '%HT:%u:%g:%Lp' /var/run/arxwall-guardian)" = "Directory:0:$gid:750" ] || refuse
[ "$(stat -f '%HT:%u:%g:%Lp:%l' /var/run/arxwall-guardian/intent.sock)" = "Socket:0:$gid:660:1" ] || refuse

# Validate the exact pair produced by local provisioning. Never replace an
# unexpected object or copy a bearer to a process argument.
current_digest() {
    [ "$(stat -f '%HT:%u:%g:%Lp:%l:%z' "$1")" = 'Regular File:0:0:600:1:44' ] || refuse
    grep -Eq '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' "$1" || refuse
    tr -d '\n' < "$1" | sha256 -q
}
cd /etc/arxwall
if [ "$rotate" = yes ]; then
    [ "$(stat -f '%HT:%u:%g:%Lp' core)" = "Directory:0:$gid:750" ] || refuse
    cd core
    # Block new admissions before probing for any existing holder. Only
    # remove an empty barrier on a preflight failure. A partial publication
    # must stay private and blocked until operator recovery.
    mkdir -m 0700 .rotation || refuse
    trap 'rmdir .rotation 2>/dev/null || :' EXIT
    [ "$(stat -f '%HT:%u:%g:%Lp' clients)" = 'Directory:0:0:700' ] || refuse
    for f in planning-principal.json observation.sha256; do
        [ "$(stat -f '%HT:%u:%g:%Lp:%l' "$f")" = "Regular File:0:$gid:640:1" ] || refuse
        [ "$(stat -f %z "$f")" -le 4096 ] || refuse
    done
    /usr/bin/perl -T -MFcntl=:flock -e 'flock(STDIN, LOCK_EX|LOCK_NB) or exit 1' <planning-principal.json || refuse
    old_observation=$(current_digest clients/management.token)
    old_planning=$(current_digest clients/planning.token)
    [ "$old_observation" != "$old_planning" ] || refuse
    printf '%s\n' "$old_observation" | cmp -s - observation.sha256 || refuse
    principal=$(cut -d '"' -f 6 planning-principal.json)
    [ "${#principal}" -eq 64 ] || refuse
    case "$principal" in *[!0-9a-f]*) refuse ;; esac
    [ -n "$(printf '%s' "$principal" | tr -d 0)" ] || refuse
    printf '{"version":1,"principal":"%s","verifier":"sha256:%s"}\n' "$principal" "$old_planning" |
        cmp -s - planning-principal.json || refuse
    # On OpenBSD new files inherit the directory group. Stage the raw
    # client pair under wheel even though the live profile uses _arxcore.
    chgrp wheel .rotation
    trap - EXIT
    cd .rotation
else
    mkdir -m 0700 core || refuse
    cd core
    principal=$(openssl rand 32 | hexdump -ve '1/1 "%02x"')
fi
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
for value in "$planning" "$observation" "$principal"; do
    [ "${#value}" -eq 64 ] || refuse
    case "$value" in *[!0-9a-f]*) refuse ;; esac
    [ -n "$(printf '%s' "$value" | tr -d 0)" ] || refuse
done
[ "$planning" != "$observation" ] || refuse
printf '%s\n' "$observation" > observation.sha256
printf '{"version":1,"principal":"%s","verifier":"sha256:%s"}\n' "$principal" "$planning" > planning-principal.json
chgrp _arxcore observation.sha256 planning-principal.json
chmod 0640 observation.sha256 planning-principal.json
if [ "$rotate" = yes ]; then
    for digest in "$observation" "$planning"; do
        [ "$digest" != "$old_observation" ] && [ "$digest" != "$old_planning" ] || refuse
    done
    # The directory stays inaccessible while replacing all four entries.
    # Any error leaves the barrier in place. No old credential backup.
    chmod 0700 ..
    sync
    mv -f clients/management.token ../clients/management.token
    mv -f clients/planning.token ../clients/planning.token
    mv -f observation.sha256 ../observation.sha256
    mv -f planning-principal.json ../planning-principal.json
    rmdir clients
    cd ..
    sync
    rmdir .rotation
else
    chgrp _arxcore .
fi
# Publish only the verifiers. The client directory stays root:wheel 0700.
chmod 0750 .
if [ "$rotate" = yes ]; then
    echo 'Planning credentials rotated. Update both local clients before restarting.'
else
    echo 'Planning credentials provisioned. Client tokens are in the root-only clients directory.'
fi
