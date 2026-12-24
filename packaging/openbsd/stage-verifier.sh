#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Isolated commissioned guest only. Never replace a live identity.
set -eu
set -o pipefail
umask 077
ulimit -c 0
PATH=/bin:/sbin:/usr/bin:/usr/sbin
LC_ALL=C
export PATH LC_ALL
refuse() {
    echo 'Verifier staging refused. Inspect the protected staging directory locally.' >&2
    exit 1
}
[ "$(uname -srm)" = 'OpenBSD 8.0 amd64' ] && [ "$(id -u)" = 0 ] &&
    [ "$(id -g)" = 0 ] || refuse
for dir in / /etc /etc/arxwall; do
    [ "$(stat -f '%HT:%u:%g:%Lp' "$dir")" = 'Directory:0:0:755' ] || refuse
done
cd /etc/arxwall
[ "$(stat -f '%HT:%u:%g:%Lp' confirmation)" = 'Directory:0:0:700' ] || refuse
[ "$#" = 2 ] || refuse
mode=$1
address=$2
# One literal address only, never a name or an OpenSSL configuration fragment.
case "$address" in ''|*[!0-9A-Fa-f.:]*) refuse ;; esac
/usr/bin/perl -T -MSocket=inet_pton,AF_INET,AF_INET6 -e '
    my $ip = shift;
    my $family = index($ip, ":") < 0 ? AF_INET : AF_INET6;
    exit(defined inet_pton($family, $ip) ? 0 : 1);
' "$address" || refuse
case "$mode" in
    prepare) mkdir -m 0700 confirmation.next || refuse ;;
    check) ;;
    *) refuse ;;
esac
[ "$(stat -f '%HT:%u:%g:%Lp' confirmation.next)" = 'Directory:0:0:700' ] || refuse
cd confirmation.next
if [ "$mode" = prepare ]; then
    openssl ecparam -name prime256v1 -genkey -noout -out confirmation.key
    chmod 0400 confirmation.key
    # Create a dedicated one-use issuer. The builder gets only two hashes.
    trap 'rm -f issuer.key' EXIT
    openssl ecparam -name prime256v1 -genkey -noout -out issuer.key
    cat >extensions.cnf <<EOF
[req]
distinguished_name = fixed
prompt = no
[fixed]
CN = Arxwall isolated verifier issuer
[issuer]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign
subjectKeyIdentifier = hash
[leaf]
subjectAltName = IP:$address
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
authorityKeyIdentifier = keyid
EOF
    openssl req -new -sha256 -x509 -days 31 -key issuer.key -out issuer.crt \
        -config extensions.cnf -extensions issuer
    openssl req -new -sha256 -key confirmation.key -subj "/CN=$address" -out leaf.csr
    openssl x509 -req -sha256 -days 30 -in leaf.csr -CA issuer.crt -CAkey issuer.key \
        -set_serial 1 -extfile extensions.cnf -extensions leaf -out confirmation.crt
    rm issuer.key
    trap - EXIT
    rm extensions.cnf leaf.csr
    chmod 0444 confirmation.crt issuer.crt
fi
[ "$(stat -f '%HT:%u:%g:%Lp:%l' confirmation.key)" = 'Regular File:0:0:400:1' ] || refuse
[ "$(stat -f '%HT:%u:%g:%Lp:%l' confirmation.crt)" = 'Regular File:0:0:444:1' ] || refuse
[ "$(stat -f '%HT:%u:%g:%Lp:%l' issuer.crt)" = 'Regular File:0:0:444:1' ] || refuse
# Check the emitted signatures as well as the requested digest. Some
# implementations accept legacy defaults that the actual TLS client refuses.
for cert in issuer.crt confirmation.crt; do
    openssl x509 -in "$cert" -noout -text |
        grep -Ei 'Signature Algorithm: ecdsa-with-SHA256[[:space:]]*$' >/dev/null || refuse
done
openssl verify -purpose sslserver -CAfile issuer.crt confirmation.crt
openssl x509 -in confirmation.crt -noout -checkend 86400 || refuse
openssl x509 -in confirmation.crt -noout -text |
    /usr/bin/perl -T -MSocket=inet_pton,AF_INET,AF_INET6 -e '
        my $ip = shift;
        my $family = index($ip, ":") < 0 ? AF_INET : AF_INET6;
        while (<STDIN>) {
            next unless /^\s*IP Address:([0-9A-Fa-f.:]+)\s*$/;
            my $san = inet_pton($family, $1);
            exit 0 if defined $san && $san eq inet_pton($family, $ip);
        }
        exit 1;
    ' "$address" || refuse
pub=$(openssl x509 -in confirmation.crt -noout -pubkey)
[ -n "$pub" ] && [ "$pub" = "$(openssl ec -in confirmation.key -pubout 2>/dev/null)" ] || refuse
for name in CERT KEY; do
    case "$name" in CERT) file=confirmation.crt ;; KEY) file=confirmation.key ;; esac
    digest=$(sha256 -q "$file")
    [ "$digest" != "$(sha256 -q "../confirmation/$file")" ] || refuse
    if [ "$mode" = check ]; then
        printf '%s\n' "$digest" | cmp -s - "/usr/local/share/arxwall/ARX_RUNTIME_$name.sha256" || refuse
    else
        printf 'ARX_RUNTIME_%s %s\n' "$name" "$digest"
    fi
done
openssl x509 -in confirmation.crt -noout -dates
