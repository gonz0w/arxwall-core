# SPDX-License-Identifier: BSD-3-Clause
# Native source recipe only. Portable/source checks never invoke this target.
PACKAGE= arxwall-core-0.0.0
ROOT= ${.CURDIR}/../..
WORK= ${.CURDIR}/.source-package
STAGE= ${WORK}/root
# Actual base libc is resolved from one native regular file below, never guessed.
ARXWALL_GO_ENV= GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOENV=off GOWORK=off GOVCS=off GOFLAGS= GOOS=openbsd GOARCH=amd64 GOMAXPROCS=2 GOCACHE=${WORK}/go-cache GOTMPDIR=${WORK}/gotmp
COMMON= ${ROOT}/native/guardian/admission.c ${ROOT}/native/guardian/pending.c ${ROOT}/native/guardian/store-open.c ${ROOT}/native/guardian/store-platform.c
COMPILER= ${ROOT}/native/guardian/compiler.c ${ROOT}/native/guardian/compiler-admission.c
WATCHDOG= ${ROOT}/native/guardian/watchdog.c ${ROOT}/native/guardian/platform.c
LAN= ${ROOT}/native/guardian/lan.c ${ROOT}/native/guardian/lan-platform.c
V2= ${ROOT}/native/guardian/preapply.c ${ROOT}/native/guardian/verifier-job.c ${ROOT}/native/guardian/store-v2.c ${ROOT}/native/guardian/store-v2-platform.c

RUN= ${ROOT}/native/guardian/plan-realtime.c ${ROOT}/native/guardian/run.c ${ROOT}/native/guardian/run-platform.c ${ROOT}/native/guardian/activation-dispatch.c
INSTALL= ${COMMON} ${COMPILER} ${WATCHDOG} ${LAN} ${V2} ${RUN} ${ROOT}/native/guardian/boot-owner.c ${ROOT}/native/guardian/commit.c ${ROOT}/native/guardian/boot-prepare.c ${ROOT}/native/guardian/initial.c ${ROOT}/native/guardian/install.c ${ROOT}/native/guardian/install-platform.c

all:
	@echo 'No qualified Arxwall release package; native custody and activation gates remain.' >&2
	@exit 77

# No fetch, install, root hook, key/account/state creation or cleanup target.
source-package:
	@test "$$(uname -s)" = OpenBSD && test "$$(uname -r)" = 8.0 && test "$$(uname -m)" = amd64
	@test "$$(id -u)" != 0
	@test "$$(env GOTOOLCHAIN=local GOENV=off go env GOVERSION)" = go1.27.3
	@test ! -e '${WORK}'
	@umask 077; mkdir '${WORK}'
	@env GOTOOLCHAIN=local GOENV=off go env GOROOT > '${WORK}/go-root'
	@test "$$(env GOTOOLCHAIN=local GOENV=off "$$(cat '${WORK}/go-root')/bin/go" env GOVERSION)" = go1.27.3
	@set -eu; set -- /usr/lib/libc.so.*; \
	    { test "$$#" -eq 1 && test -f "$$1" && test ! -L "$$1"; } || exit 77; \
	    base=$${1##*/}; version=$${base#libc.so.}; major=$${version%%.*}; minor=$${version#*.}; \
	    test "$$major" != "$$version" || exit 77; \
	    case "$$major" in ''|*[!0-9]*) exit 77;; esac; \
	    case "$$minor" in ''|*[!0-9]*) exit 77;; esac; \
	    printf 'c.%s.%s\n' "$$major" "$$minor" > '${WORK}/base-libspec'
	install -d -m 0755 '${STAGE}/usr/local/sbin' '${STAGE}/usr/local/bin' '${STAGE}/usr/local/libexec' '${STAGE}/usr/local/share/arxwall' '${WORK}/gotmp'
	cd '${ROOT}' && env ${ARXWALL_GO_ENV} CGO_ENABLED=1 CC=/usr/bin/cc "$$(cat '${WORK}/go-root')/bin/go" build -p=2 -mod=readonly -trimpath -buildvcs=false -ldflags='-linkmode external -extldflags "-static"' -o '${STAGE}/usr/local/sbin/arxwall-core' ./cmd/arxwall-core
	cd '${ROOT}' && env ${ARXWALL_GO_ENV} CGO_ENABLED=1 CC=/usr/bin/cc "$$(cat '${WORK}/go-root')/bin/go" build -p=2 -mod=readonly -trimpath -buildvcs=false -ldflags='-linkmode external -extldflags "-static"' -o '${STAGE}/usr/local/bin/arxwallctl' ./cmd/arxwallctl
	cd '${ROOT}' && env ${ARXWALL_GO_ENV} CGO_ENABLED=0 "$$(cat '${WORK}/go-root')/bin/go" build -p=2 -mod=readonly -trimpath -buildvcs=false -o '${STAGE}/usr/local/libexec/arxwall-policy-compiler' ./cmd/arxwall-policy-compiler
	cd '${ROOT}' && env ${ARXWALL_GO_ENV} CGO_ENABLED=0 "$$(cat '${WORK}/go-root')/bin/go" build -p=2 -mod=readonly -trimpath -buildvcs=false -o '${STAGE}/usr/local/libexec/arxwall-lan-verifier' ./cmd/arxwall-lan-verifier
	/usr/bin/cc -std=c11 -O2 -static -Wall -Wextra -Werror ${INSTALL} '${ROOT}/native/guardian/guardian-main.c' -o '${STAGE}/usr/local/libexec/arxwall-guardian'
	/usr/bin/cc -std=c11 -O2 -static -Wall -Wextra -Werror ${INSTALL} '${ROOT}/native/guardian/boot-main.c' -o '${STAGE}/usr/local/libexec/arxwall-policy-boot'
	/usr/bin/cc -std=c11 -O2 -static -Wall -Wextra -Werror ${COMMON} '${ROOT}/native/guardian/initial.c' '${ROOT}/native/guardian/commission-v2.c' '${ROOT}/native/guardian/store-v2-platform.c' '${ROOT}/native/guardian/commission-entry.c' '${ROOT}/native/guardian/commission-grant.c' '${ROOT}/native/guardian/commission-main.c' -o '${STAGE}/usr/local/libexec/arxwall-commission-initial'
	chmod 0555 '${STAGE}/usr/local/sbin/arxwall-core' '${STAGE}/usr/local/bin/arxwallctl' '${STAGE}/usr/local/libexec/arxwall-policy-compiler' '${STAGE}/usr/local/libexec/arxwall-lan-verifier'
	chmod 0500 '${STAGE}/usr/local/libexec/arxwall-guardian' '${STAGE}/usr/local/libexec/arxwall-policy-boot' '${STAGE}/usr/local/libexec/arxwall-commission-initial'
	install -m 0444 '${ROOT}/LICENSE' '${STAGE}/usr/local/share/arxwall/LICENSE'
	install -m 0444 README.md '${STAGE}/usr/local/share/arxwall/package-source.md'
	install -d -m 0755 '${STAGE}/usr/local/share/arxwall/licenses/go' '${STAGE}/usr/local/share/arxwall/licenses/golang.org-x-crypto' '${STAGE}/usr/local/share/arxwall/licenses/golang.org-x-net' '${STAGE}/usr/local/share/arxwall/licenses/golang.org-x-sys' '${STAGE}/usr/local/share/arxwall/licenses/golang.org-x-text'
	@set -eu; arxwall_go_root="$$(cat '${WORK}/go-root')"; \
	    install -m 0444 "$$arxwall_go_root/LICENSE" "$$arxwall_go_root/PATENTS" '${STAGE}/usr/local/share/arxwall/licenses/go/'; \
	    for arxwall_go_module in crypto net sys text; do \
	        install -m 0444 "$$arxwall_go_root/src/vendor/golang.org/x/$$arxwall_go_module/LICENSE" "$$arxwall_go_root/src/vendor/golang.org/x/$$arxwall_go_module/PATENTS" "${STAGE}/usr/local/share/arxwall/licenses/golang.org-x-$$arxwall_go_module/"; \
	    done
	pkg_create -A amd64 -B '${STAGE}' -p /usr/local -d DESCR -f PLIST -W "$$(cat '${WORK}/base-libspec')" -D COMMENT='Arxwall firewall source candidate' -D FULLPKGPATH=local/arxwall-core -D PORTSDIR=/usr/ports '${WORK}/${PACKAGE}'
