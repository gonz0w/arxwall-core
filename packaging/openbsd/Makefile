# SPDX-License-Identifier: BSD-3-Clause
# Native source recipe only. Portable/source checks never invoke this target.
PACKAGE= arxwall-core-0.0.0
ROOT= ${.CURDIR}/../..
WORK= ${.CURDIR}/.source-package
STAGE= ${WORK}/root
# Native library requirements come from the packaged ELF files and the base image.
ARXWALL_GO_CACHE?= ${WORK}/go-cache
ARXWALL_GO_ENV= GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOENV=off GOWORK=off GOVCS=off GOFLAGS= GOOS=openbsd GOARCH=amd64 GOMAXPROCS=2 GOCACHE=${ARXWALL_GO_CACHE} GOTMPDIR=${WORK}/gotmp
COMMON= ${ROOT}/native/guardian/admission.c ${ROOT}/native/guardian/pending.c ${ROOT}/native/guardian/store-open.c ${ROOT}/native/guardian/store-platform.c
COMPILER= ${ROOT}/native/guardian/compiler.c ${ROOT}/native/guardian/compiler-admission.c
WATCHDOG= ${ROOT}/native/guardian/watchdog.c ${ROOT}/native/guardian/platform.c
LAN= ${ROOT}/native/guardian/lan.c ${ROOT}/native/guardian/lan-platform.c
V2= ${ROOT}/native/guardian/preapply.c ${ROOT}/native/guardian/verifier-job.c ${ROOT}/native/guardian/store-v2.c ${ROOT}/native/guardian/store-v2-platform.c

RUN= ${ROOT}/native/guardian/plan-realtime.c ${ROOT}/native/guardian/run.c ${ROOT}/native/guardian/run-platform.c ${ROOT}/native/guardian/activation-dispatch.c
INSTALL= ${COMMON} ${COMPILER} ${WATCHDOG} ${LAN} ${V2} ${RUN} ${ROOT}/native/guardian/boot-owner.c ${ROOT}/native/guardian/commit.c ${ROOT}/native/guardian/boot-prepare.c ${ROOT}/native/guardian/initial.c ${ROOT}/native/guardian/install.c ${ROOT}/native/guardian/install-platform.c

# The builder supplies public per-install pins and the exact rendered rc only.
.if make(commissioned-package)
PACKAGE= arxwall-core-0.0.0-commissioned
WORK= ${.CURDIR}/.commissioned-package
PLIST_FILE= ${WORK}/PLIST
COMPILER_GO= CGO_ENABLED=1 CC=/usr/bin/cc
COMPILER_FLAGS= -ldflags='-linkmode external -extldflags "-static"'
CORE_FLAGS= -tags arxwall_commissioned
VERIFIER_FLAGS= -tags arxwall_runtime_sealed
GUARDIAN_FLAGS= -include '${WORK}/profile.h' -DARX_RECOVERY_SEALED -DARX_RUNTIME_SEALED -DARX_COMMISSIONED_BOOT
GUARDIAN_EXTRA= ${ROOT}/native/guardian/network.c ${ROOT}/native/guardian/boot-seal.c ${ROOT}/native/guardian/runtime-seal.c
COMMISSION_FLAGS= -include '${WORK}/profile.h' -DARX_COMMISSION_SEALED -DARX_COMMISSIONED_BOOT
COMMISSION_EXTRA= ${COMPILER} ${ROOT}/native/guardian/commission-owned.c
.elif make(observation-package)
PACKAGE= arxwall-core-0.0.0-observation
WORK= ${.CURDIR}/.observation-package
PLIST_FILE= ${WORK}/PLIST
COMPILER_GO= CGO_ENABLED=0
CORE_FLAGS= -tags arxwall_observe80
.else
PLIST_FILE= PLIST
COMPILER_GO= CGO_ENABLED=0
.endif

all:
	@echo 'No qualified Arxwall release package; native custody and activation gates remain.' >&2
	@exit 77

# No fetch, install, root hook, key/account/state creation or cleanup target.
source-package commissioned-package observation-package:
	@test "$$(uname -s)" = OpenBSD && test "$$(uname -r)" = 8.0 && test "$$(uname -m)" = amd64
	@test "$$(id -u)" != 0
	@test "$$(env GOTOOLCHAIN=local GOENV=off go env GOVERSION)" = go1.27.3
	@test ! -e '${WORK}'
	@umask 077; mkdir '${WORK}'
	@env GOTOOLCHAIN=local GOENV=off go env GOROOT > '${WORK}/go-root'
	@test "$$(env GOTOOLCHAIN=local GOENV=off "$$(cat '${WORK}/go-root')/bin/go" env GOVERSION)" = go1.27.3
	install -d -m 0755 '${STAGE}/usr/local/sbin' '${STAGE}/usr/local/bin' '${STAGE}/usr/local/libexec' '${STAGE}/usr/local/share/arxwall' '${WORK}/gotmp'
	cd '${ROOT}' && env ${ARXWALL_GO_ENV} CGO_ENABLED=1 CC=/usr/bin/cc "$$(cat '${WORK}/go-root')/bin/go" build -p=2 -mod=readonly -trimpath -buildvcs=false -ldflags='-linkmode external -extldflags "-static"' ${CORE_FLAGS} -o '${STAGE}/usr/local/sbin/arxwall-core' ./cmd/arxwall-core
	cd '${ROOT}' && env ${ARXWALL_GO_ENV} CGO_ENABLED=1 CC=/usr/bin/cc "$$(cat '${WORK}/go-root')/bin/go" build -p=2 -mod=readonly -trimpath -buildvcs=false -ldflags='-linkmode external -extldflags "-static"' -o '${STAGE}/usr/local/bin/arxwallctl' ./cmd/arxwallctl
	cd '${ROOT}/console' && env ${ARXWALL_GO_ENV} CGO_ENABLED=0 "$$(cat '${WORK}/go-root')/bin/go" build -p=2 -mod=readonly -trimpath -buildvcs=false -o '${STAGE}/usr/local/bin/arxwall-console' ./cmd/arxwall-console
	cd '${ROOT}' && env ${ARXWALL_GO_ENV} ${COMPILER_GO} "$$(cat '${WORK}/go-root')/bin/go" build -p=2 -mod=readonly -trimpath -buildvcs=false ${COMPILER_FLAGS} -o '${STAGE}/usr/local/libexec/arxwall-policy-compiler' ./cmd/arxwall-policy-compiler
	cd '${ROOT}' && env ${ARXWALL_GO_ENV} CGO_ENABLED=0 "$$(cat '${WORK}/go-root')/bin/go" build -p=2 -mod=readonly -trimpath -buildvcs=false ${VERIFIER_FLAGS} -o '${STAGE}/usr/local/libexec/arxwall-lan-verifier' ./cmd/arxwall-lan-verifier
.if make(commissioned-package)
	cd '${ROOT}' && env ${ARXWALL_GO_ENV} CGO_ENABLED=0 "$$(cat '${WORK}/go-root')/bin/go" build -p=2 -mod=readonly -trimpath -buildvcs=false -o '${STAGE}/usr/local/libexec/arxwall-network' ./cmd/arxwall-network
	chmod 0500 '${STAGE}/usr/local/libexec/arxwall-network'
	/bin/ksh -n arxwall_network.rc
	install -m 0444 arxwall_network.rc '${STAGE}/usr/local/share/arxwall/arxwall_network.rc'
	sh commissioned-profile.sh '${PROFILE}' '${STAGE}/usr/local/libexec' > '${WORK}/profile.h'
	install -m 0444 '${PROFILE}/recovery.rc' '${STAGE}/usr/local/share/arxwall/recovery.rc'
	@for pin in ARX_RUNTIME_KEY ARX_RUNTIME_CERT; do install -m 0444 "${PROFILE}/$$pin.sha256" "${STAGE}/usr/local/share/arxwall/$$pin.sha256" || exit 1; done
	install -m 0444 commissioned-setup.sh '${STAGE}/usr/local/share/arxwall/commission-setup.sh'
	/bin/ksh -n arxwall_planning.rc
	install -m 0444 arxwall_planning.rc '${STAGE}/usr/local/share/arxwall/arxwall_planning.rc'
	/bin/ksh -n arxwall_changes.rc
	install -m 0444 arxwall_changes.rc '${STAGE}/usr/local/share/arxwall/arxwall_changes.rc'
	/bin/ksh -n stage-verifier.sh
	install -m 0444 stage-verifier.sh '${STAGE}/usr/local/share/arxwall/stage-verifier.sh'
	/bin/ksh -n provision-planning.sh
	install -m 0444 provision-planning.sh '${STAGE}/usr/local/share/arxwall/provision-planning.sh'
	cat PLIST PLIST.commissioned > '${PLIST_FILE}'
.endif
	/usr/bin/cc -std=c11 -O2 -static -Wall -Wextra -Werror ${GUARDIAN_FLAGS} ${INSTALL} ${GUARDIAN_EXTRA} '${ROOT}/native/guardian/guardian-main.c' -o '${STAGE}/usr/local/libexec/arxwall-guardian'
	/usr/bin/cc -std=c11 -O2 -static -Wall -Wextra -Werror ${INSTALL} '${ROOT}/native/guardian/boot-main.c' -o '${STAGE}/usr/local/libexec/arxwall-policy-boot'
	/usr/bin/cc -std=c11 -O2 -static -Wall -Wextra -Werror ${COMMISSION_FLAGS} ${COMMON} ${COMMISSION_EXTRA} '${ROOT}/native/guardian/initial.c' '${ROOT}/native/guardian/commission-v2.c' '${ROOT}/native/guardian/store-v2-platform.c' '${ROOT}/native/guardian/commission-entry.c' '${ROOT}/native/guardian/commission-grant.c' '${ROOT}/native/guardian/commission-main.c' -o '${STAGE}/usr/local/libexec/arxwall-commission-initial'
	chmod 0555 '${STAGE}/usr/local/bin/arxwall-console' '${STAGE}/usr/local/sbin/arxwall-core' '${STAGE}/usr/local/bin/arxwallctl' '${STAGE}/usr/local/libexec/arxwall-policy-compiler' '${STAGE}/usr/local/libexec/arxwall-lan-verifier'
	chmod 0500 '${STAGE}/usr/local/libexec/arxwall-guardian' '${STAGE}/usr/local/libexec/arxwall-policy-boot' '${STAGE}/usr/local/libexec/arxwall-commission-initial'
	install -m 0444 '${ROOT}/LICENSE' '${STAGE}/usr/local/share/arxwall/LICENSE'
	install -m 0444 console-startup.md '${STAGE}/usr/local/share/arxwall/console-startup.md'
	install -d -m 0755 '${STAGE}/usr/local/share/arxwall/licenses/console' '${STAGE}/usr/local/share/arxwall/licenses/htmx'
	install -m 0444 '${ROOT}/console/LICENSE' '${STAGE}/usr/local/share/arxwall/licenses/console/LICENSE'
	install -m 0444 '${ROOT}/console/third_party/htmx-LICENSE.txt' '${STAGE}/usr/local/share/arxwall/licenses/htmx/LICENSE'
	install -m 0444 '${ROOT}/console/third_party/htmx.json' '${STAGE}/usr/local/share/arxwall/licenses/htmx/source.json'
	install -m 0444 README.md '${STAGE}/usr/local/share/arxwall/package-source.md'
	install -d -m 0755 '${STAGE}/usr/local/share/arxwall/licenses/go' '${STAGE}/usr/local/share/arxwall/licenses/golang.org-x-crypto' '${STAGE}/usr/local/share/arxwall/licenses/golang.org-x-net' '${STAGE}/usr/local/share/arxwall/licenses/golang.org-x-sys' '${STAGE}/usr/local/share/arxwall/licenses/golang.org-x-text'
	@set -eu; arxwall_go_root="$$(cat '${WORK}/go-root')"; \
	    install -m 0444 "$$arxwall_go_root/LICENSE" "$$arxwall_go_root/PATENTS" '${STAGE}/usr/local/share/arxwall/licenses/go/'; \
	    for arxwall_go_module in crypto net sys text; do \
	        install -m 0444 "$$arxwall_go_root/src/vendor/golang.org/x/$$arxwall_go_module/LICENSE" "$$arxwall_go_root/src/vendor/golang.org/x/$$arxwall_go_module/PATENTS" "${STAGE}/usr/local/share/arxwall/licenses/golang.org-x-$$arxwall_go_module/"; \
	    done
.if make(observation-package)
	@test "$$(sha256 -q /usr/include/imsg.h)" = c6e390d23ef37a2d679bd422cc934f5482c37b5e266054e60fd7f5c2bdaa9c35
	@test "$$(sha256 -q '${NTPD_HEADERS}/ntpd.h')" = 20187f5ebbe70464a4edddafd5f806323fb0b7eb754d3d4c3d4ce8340923b44d
	@test "$$(sha256 -q '${NTPD_HEADERS}/ntp.h')" = 514e4943333941424ce4adfffb2e5fd11afde371f49407013629c440ab52847f
	@test "$$(sha256 -q '${NTPD_HEADERS}/log.h')" = 63b277d4f787aee53066086538f6fcf2680e260f330358e9d71508a8e235afce
	mkdir '${WORK}/headers'
	cp '${NTPD_HEADERS}/ntpd.h' '${NTPD_HEADERS}/ntp.h' '${NTPD_HEADERS}/log.h' '${WORK}/headers/'
	cc -Wall -Wextra -Werror -static -O2 -DARX_OBSERVE80 -I'${WORK}/headers' -o '${STAGE}/usr/local/libexec/arxwall-ntpd-status' '${ROOT}/native/ntpd-status/reader.c'
	cc -Wall -Wextra -Werror -static -O2 -o '${STAGE}/usr/local/libexec/arxwall-readiness' '${ROOT}/native/service-readiness/readiness.c'
	chmod 0555 '${STAGE}/usr/local/libexec/arxwall-ntpd-status' '${STAGE}/usr/local/libexec/arxwall-readiness'
	install -m 0444 arxwall_clock.rc arxwall_observe.rc provision-observation.sh '${STAGE}/usr/local/share/arxwall/'
	cat PLIST PLIST.observation > '${PLIST_FILE}'
.endif
	sh check-libraries.sh '${STAGE}/usr/local' '${WORK}' > '${WORK}/base-libspecs'
	@set -eu; set --; while read -r libspec; do set -- "$$@" -W "$$libspec"; done < '${WORK}/base-libspecs'; \
	    pkg_create -A amd64 -B '${STAGE}' -p /usr/local -d DESCR -f '${PLIST_FILE}' "$$@" -D COMMENT='Arxwall firewall source candidate' -D FULLPKGPATH=local/arxwall-core -D PORTSDIR=/usr/ports '${WORK}/${PACKAGE}.tgz'
	@test -s '${WORK}/${PACKAGE}.tgz'
