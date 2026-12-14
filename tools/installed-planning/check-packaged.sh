#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Exercise an already provisioned, disposable appliance on its local console.
# Never pass a token to a process as an argument or write HTTP output to stdout.
set -eu
set -o pipefail
umask 077
ulimit -c 0
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
[ "$#" -eq 1 ] && [ "$1" = --isolated-guest ] || exit 2
[ "$(uname -srm)" = 'OpenBSD 8.0 amd64' ] && [ "$(id -u)" = 0 ] || exit 1
core=/usr/local/sbin/arxwall-core
profile=/etc/arxwall/core
clients=$profile/clients
p=$profile/planning-principal.json
state=/etc/arxwall/policy-state
record=$state/current.record
[ "$(stat -f '%HT:%u:%g:%Lp' "$clients")" = 'Directory:0:0:700' ]
for file in management planning; do
    [ "$(stat -f '%HT:%u:%g:%Lp:%l:%z' "$clients/$file.token")" = 'Regular File:0:0:600:1:44' ]
done
work=$(mktemp -d /var/tmp/arxwall-read.XXXXXXXX)
cd "$work"
pid=
stage=EXPECT
finish() {
    if [ -n "$pid" ]; then
        kill -TERM "$pid" 2>/dev/null || :
        wait "$pid" || :
    fi
    echo "STAGE_$stage"
    rm -f expected actual reply ready err
    cd /
    rmdir "$work"
}
trap finish EXIT
cold() {
    if nc -z -w 1 127.0.0.1 8181 >/dev/null 2>&1; then exit 1; fi
}
# The protected manifest is independent of the HTTP and guardian responses.
gen=$(dd if="$record" bs=1 skip=88 count=32 2>/dev/null | hexdump -ve '1/1 "%02x"')
test "$(printf %s "$gen" | wc -c)" -eq 64
manifest=$state/generations/$gen/manifest
test -f "$manifest"
principal=$(cut -d '"' -f 6 "$p")
epoch=$(dd if="$manifest" bs=1 skip=72 count=32 2>/dev/null | hexdump -ve '1/1 "%02x"')
seq=$(perl -e 'seek(STDIN,104,0) or die; read(STDIN,$b,8)==8 or die; print unpack("Q>",$b)' < "$manifest")
revision=$(dd if="$manifest" bs=1 skip=304 count=32 2>/dev/null | hexdump -ve '1/1 "%02x"')
printf '{"version":1,"principal":"%s","authority":{"epoch":"%s","sequence":"%s","confirmed_revision":"sha256:%s"}}\n' "$principal" "$epoch" "$seq" "$revision" >expected
request() {
    {
        printf 'GET /api/v1/%s HTTP/1.1\r\nHost: 127.0.0.1:8181\r\nConnection: close\r\n' "$1"
        if [ "$2" != none ]; then
            printf 'Authorization: Bearer '
            tr -d '\n' <"$clients/$2.token"
            printf '\r\n'
        fi
        printf '\r\n'
    } | nc -w 8 127.0.0.1 8181 | tr -d '\r' >reply
    grep -q "^HTTP/1[.]1 $3 " reply
    grep -qi '^Cache-Control: no-store$' reply
}
for n in 1 2; do
    echo "Read cycle $n"
    stage=PORT
    cold
    stage=START
    : >ready
    /usr/sbin/chroot -u _arxcore -g _arxcore / "$core" serve-planning >ready 2>err </dev/null &
    pid=$!
    for _ in $(jot 60); do
        if grep -Fqx 'Planning API listening on 127.0.0.1:8181' ready; then break; fi
        if ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid" || :
            pid=
            stage=EARLY_EXIT
            if grep -Fqx 'planning read unavailable or unqualified' err; then stage=ADMISSION; fi
            exit 1
        fi
        sleep 0.25
    done
    stage=READINESS
    grep -Fqx 'Planning API listening on 127.0.0.1:8181' ready
    stage=IDENTITY
    test "$(ps -o user= -p "$pid" | tr -d ' ')" = _arxcore
    echo UNPRIVILEGED_LISTENER
    stage=MISSING_AUTH
    request policy-authority none 401
    stage=WRONG_OBSERVER
    request policy-authority management 403
    stage=WRONG_PLANNER
    request status planning 401
    stage=STATUS
    request status management 200
    stage=AUTHORITY
    request policy-authority planning 200
    stage=MATCH
    tail -1 reply >actual
    cmp -s expected actual
    echo INSTALLED_HTTP_MATCHED
    stage=STOP
    kill -TERM "$pid"
    code=0
    wait "$pid" || code=$?
    pid=
    test "$code" = 0
    cold
    echo CLEAN_SHUTDOWN
done
stage=COMPLETE
