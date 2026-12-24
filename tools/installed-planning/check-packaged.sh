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
[ "$#" -eq 1 ] || exit 2
case "$1" in
    --isolated-guest|--isolated-service|--isolated-reboot|--isolated-changes|--isolated-changes-reboot) mode=$1 ;;
    *) exit 2 ;;
esac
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
    rm -f expected actual reply ready err old-management.token old-planning.token before after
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
            tr -d '\n' <"${4:-$clients}/$2.token"
            printf '\r\n'
        fi
        printf '\r\n'
    } | nc -w 8 127.0.0.1 8181 | tr -d '\r' >reply
    grep -q "^HTTP/1[.]1 $3 " reply
    grep -qi '^Cache-Control: no-store$' reply
}
check_http() {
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
}

role_name=planning
case "$mode" in
    --isolated-changes|--isolated-changes-reboot) role_name=changes ;;
esac
service=arxwall_$role_name
provision=/usr/local/share/arxwall/provision-planning.sh
script=/etc/rc.d/$service
template=/usr/local/share/arxwall/$service.rc
role() { /usr/sbin/chroot -u _arxcore -g _arxcore / "$@"; }
supervisor() { pgrep -u _arxcore -xf "$core supervise-$role_name"; }
worker() { pgrep -u _arxcore -xf "$core $role_name-worker"; }
ready() {
    for _ in $(jot 90); do
        if worker >/dev/null && nc -z -w 1 127.0.0.1 8181 >/dev/null 2>&1; then
            rcctl check "$service"
            parent=$(supervisor)
            child=$(worker)
            case "$parent$child" in *[!0-9]*|'') exit 1 ;; esac
            test "$(ps -o ppid= -p "$child" | tr -d ' ')" = "$parent"
            echo SUPERVISED_WORKER_READY
            return
        fi
        sleep 0.5
    done
    if supervisor >/dev/null; then echo NO_READY_WORKER; else echo NO_SUPERVISOR; fi
    exit 1
}
stopped() {
    if worker >/dev/null || supervisor >/dev/null; then exit 1; fi
    cold
    echo CLEAN_SHUTDOWN
}
unchanged() {
    sha256 "$p" "$profile/observation.sha256" "$clients"/*.token >after
    cmp -s before after
}
change_read() {
    binding=$(openssl rand 32 | hexdump -ve '1/1 "%02x"')
    body='{"version":1,"operation":"current","session":"'"$binding"'","epoch":"","sequence":"","confirmed_revision":"","plan":"","candidate_revision":"","policy":"","disconnect":false}'
    {
        printf 'POST /api/v1/firewall-change HTTP/1.1\r\nHost: 127.0.0.1:8181\r\nConnection: close\r\n'
        printf 'Content-Type: application/json\r\nX-Arxwall-Request: 1\r\nContent-Length: %s\r\n' "${#body}"
        printf 'Authorization: Bearer '
        tr -d '\n' <"$clients/$1.token"
        printf '\r\n\r\n%s' "$body"
    } | nc -w 8 127.0.0.1 8181 | tr -d '\r' >reply
    grep -q "^HTTP/1[.]1 $2 " reply
    if [ "$2" = 200 ]; then
        grep -Fq "\"state\":\"current\",\"epoch\":\"$epoch\",\"sequence\":\"$seq\",\"confirmed_revision\":\"sha256:$revision\"" reply
    fi
}
if [ "$role_name" = changes ]; then
    # Use only on an idle, disposable guest. Never retry an apply here.
    stage=CHANGES_BOOT
    cmp -s "$template" "$script"
    test "$(sysctl -n kern.watchdog.period)" = 0
    test "$(stat -f '%HT:%u:%g:%Lp:%l:%z' "$clients/changes.token")" = 'Regular File:0:0:600:1:44'
    ready
    stage=CHANGES_AUTHORITY
    change_read management 403
    change_read planning 403
    change_read changes 200
    if [ "$mode" = --isolated-changes ]; then
        stage=CHANGES_REPLACEMENT
        previous=$child
        owner=$parent
        test "$(worker)" = "$previous"
        kill -TERM "$previous"
        for _ in $(jot 40); do
            if [ "$(worker || :)" != "$previous" ]; then break; fi
            sleep 0.5
        done
        ready
        test "$parent" = "$owner" && test "$child" != "$previous" || exit 1
        change_read changes 200
        echo CHANGE_WORKER_REPLACED
    fi
    echo SUPERVISED_CHANGE_AUTHORITY_MATCHED
    stage=COMPLETE
    exit 0
fi
if [ "$mode" = --isolated-reboot ]; then
    stage=BOOT
    cmp -s "$template" "$script"
    # Do not start it here. Only the boot sequence may start the service.
    ready
    check_http
    stage=SUPERVISOR_LOSS
    kill -KILL "$parent"
    for _ in $(jot 40); do
        if ! worker >/dev/null; then break; fi
        sleep 0.5
    done
    stopped
    echo WORKER_EXITED_ON_PARENT_LOSS
    stage=RESTART
    rcctl start "$service"
    ready
    check_http
    stage=DISABLE
    rcctl stop "$service"
    stopped
    rcctl disable "$service"
    stage=COMPLETE
    exit 0
fi
if [ "$mode" = --isolated-service ]; then
    stage=INSTALL
    [ ! -e "$script" ] && [ ! -L "$script" ] || exit 1
    test "$(stat -f '%HT:%u:%g:%Lp:%l' "$template")" = 'Regular File:0:0:444:1'
    stopped
    install -o root -g wheel -m 0555 "$template" "$script"
    rcctl enable "$service"
    stage=START
    rcctl start "$service"
    ready
    check_http
    stage=LIVE_ROTATION
    if role "$core" serve-planning </dev/null >/dev/null 2>&1; then exit 1; fi
    sha256 "$p" "$profile/observation.sha256" "$clients"/*.token >before
    if /bin/ksh "$provision" --rotate >/dev/null 2>&1; then exit 1; fi
    test ! -e "$profile/.rotation"
    unchanged
    echo LIVE_ROTATION_REFUSED
    stage=WORKER_LOSS
    previous=$child
    owner=$parent
    kill -KILL "$previous"
    ready
    test "$parent" = "$owner"
    test "$child" != "$previous"
    echo WORKER_REPLACED
    check_http
    stage=STOP
    rcctl stop "$service"
    stopped
    stage=REFUSALS
    if role /bin/ksh "$provision" --rotate >/dev/null 2>&1; then exit 1; fi
    if /bin/ksh "$provision" --rotate extra >/dev/null 2>&1; then exit 1; fi
    mkdir -m 0700 "$profile/.rotation"
    if role "$core" serve-planning </dev/null >/dev/null 2>&1; then exit 1; fi
    if /bin/ksh "$provision" --rotate >/dev/null 2>&1; then exit 1; fi
    rmdir "$profile/.rotation"
    chmod 0400 "$clients/planning.token"
    if /bin/ksh "$provision" --rotate >/dev/null 2>&1; then exit 1; fi
    chmod 0600 "$clients/planning.token"
    # Two well-formed tokens with the wrong bindings must also fail.
    cp "$clients/planning.token" old-planning.token
    cat "$clients/management.token" >"$clients/planning.token"
    if /bin/ksh "$provision" --rotate >/dev/null 2>&1; then exit 1; fi
    cat old-planning.token >"$clients/planning.token"
    unchanged
    echo UNSAFE_ROTATION_REFUSED
    stage=ROTATE
    for file in management planning; do cp "$clients/$file.token" "old-$file.token"; done
    /bin/ksh "$provision" --rotate
    test ! -e "$profile/.rotation"
    test "$principal" = "$(cut -d '"' -f 6 "$p")"
    for file in management planning; do
        test "$(stat -f '%HT:%u:%g:%Lp:%l:%z' "$clients/$file.token")" = 'Regular File:0:0:600:1:44'
        if cmp -s "$clients/$file.token" "old-$file.token"; then exit 1; fi
    done
    echo ROTATION_PRESERVED_PRINCIPAL
    stage=ROTATED_START
    rcctl start "$service"
    ready
    stage=REVOKED
    request status old-management 401 .
    request policy-authority old-planning 401 .
    echo OLD_BEARERS_REFUSED
    check_http
    stage=FINAL_STOP
    rcctl stop "$service"
    stopped
    stage=COMPLETE
    exit 0
fi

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
    check_http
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
