.PHONY: tools go-toolchain check lint test secrets go-check go-race go-fuzz native-spike-build native-spike native-bindings native-helper native-pf-interruption native-pf-signal-control native-inventory native-cache native-management native-startup native-pf native-rules native-worker native-go-worker native-worker-startup native-rule-supervision native-rule-transport native-rule-listener native-rule-observations build hooks

tools:
	python3 tools/bootstrap-tools.py

go-toolchain:
	python3 tools/bootstrap-go.py

check:
	python3 tools/storage_guard.py tree --repo .
	python3 tools/storage_guard.py staged --repo .
	sh tools/check-repo.sh

lint:
	.tools/bin/shellcheck tools/check-repo.sh tools/go.sh .githooks/commit-msg .githooks/pre-commit packaging/openbsd/check-installed.sh packaging/openbsd/check-libraries.sh packaging/openbsd/commissioned-profile.sh packaging/openbsd/commissioned-setup.sh packaging/openbsd/check-commissioned-history.sh packaging/openbsd/provision-planning.sh packaging/openbsd/arxwall_planning.rc packaging/openbsd/arxwall_clock.rc packaging/openbsd/arxwall_observe.rc packaging/openbsd/provision-observation.sh tools/installed-planning/check-packaged.sh
	PATH="$(CURDIR)/.tools/bin:$$PATH" .tools/bin/actionlint -config-file .github/actionlint.yaml .github/workflows/repository.yml .github/workflows/source-audit.yml

test:
	python3 -B tools/run_retained.py core-tools -- .tools/venv/bin/python3 -m unittest discover -s tools/tests -v

.PHONY: recovery-model
recovery-model:
	python3 -B tools/run_retained.py core-recovery-model -- python3 tools/recovery-model.py

.PHONY: native-storage
native-storage: native-spike-build
	python3 tools/native-storage.py

secrets:
	.tools/bin/gitleaks dir --redact --no-banner --config .gitleaks.toml .

go-check:
	@test -z "$$(sh tools/go.sh fmt ./...)"
	sh tools/go.sh vet ./...
	python3 -B tools/run_retained.py core-go-unit -- sh tools/go.sh test -count=1 ./...
	CGO_ENABLED=0 python3 -B tools/run_retained.py core-go-static -- sh tools/go.sh test -count=1 ./...
	@mkdir -p .tools/build
	GOOS=openbsd GOARCH=amd64 sh tools/go.sh build -trimpath -o .tools/build/go-smoke-openbsd-amd64 ./tools/go-smoke
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh test -c -trimpath -o .tools/build/inventory-test-openbsd-amd64 ./internal/inventory
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh test -c -trimpath -buildvcs=false -o .tools/build/cache-test-openbsd-amd64 ./internal/observation
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh test -c -trimpath -buildvcs=false -o .tools/build/management-test-openbsd-amd64 ./internal/management
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-core-openbsd-amd64 ./cmd/arxwall-core
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwallctl-openbsd-amd64 ./cmd/arxwallctl
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-policy-compiler-openbsd-amd64 ./cmd/arxwall-policy-compiler
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-lan-verifier-openbsd-amd64 ./cmd/arxwall-lan-verifier
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-network-openbsd-amd64 ./cmd/arxwall-network

build:
	@mkdir -p .tools/build
	sh tools/go.sh build -trimpath -o .tools/build/arxwall-core ./cmd/arxwall-core
	sh tools/go.sh build -trimpath -o .tools/build/arxwallctl ./cmd/arxwallctl
	sh tools/go.sh build -trimpath -o .tools/build/arxwall-policy-compiler ./cmd/arxwall-policy-compiler
	sh tools/go.sh build -trimpath -o .tools/build/arxwall-lan-verifier ./cmd/arxwall-lan-verifier
	sh tools/go.sh build -trimpath -o .tools/build/startup-probe ./tools/native-startup

hooks:
	git config core.hooksPath .githooks

go-race:
	python3 -B tools/run_retained.py core-go-race -- sh tools/go.sh test -race -count=1 ./...

native-spike-build:
	@mkdir -p .tools/build
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/native-go-probe ./tools/native-spike/go

native-spike: native-spike-build
	python3 tools/native-spike.py

native-bindings: native-spike-build
	python3 tools/native-bindings.py

native-pf-signal-control: native-spike-build
	python3 tools/native-helper.py --signal-control

native-pf-interruption: native-spike-build
	python3 tools/native-helper.py --interruption

native-helper: native-spike-build
	python3 tools/native-helper.py

native-inventory: native-spike-build
	python3 tools/native-inventory.py

native-services: native-spike-build
	python3 tools/native-services.py

.PHONY: native-services native-service-observations

.PHONY: native-ntpd
native-ntpd: native-spike-build
	python3 tools/native-ntpd.py

.PHONY: native-ntpd-protocol
native-ntpd-protocol: native-spike-build
	python3 tools/native-ntpd-protocol.py

native-service-observations: native-spike-build
	python3 tools/native-service-observations.py

native-cache: native-spike-build
	python3 tools/native-cache.py

native-management: native-spike-build
	python3 tools/native-management.py

native-startup: native-spike-build
	python3 tools/native-startup.py

native-pf: native-spike-build
	python3 tools/native-pf.py

native-rules: native-spike-build
	python3 tools/native-rules.py

native-worker: native-spike-build
	python3 tools/native-worker.py

native-go-worker: native-spike-build
	python3 tools/native-go-worker.py

native-rule-observations: native-spike-build
	python3 tools/native-rule-observations.py

native-rule-listener: native-spike-build
	python3 tools/native-rule-listener.py

native-rule-transport: native-spike-build
	python3 tools/native-rule-transport.py

native-rule-supervision: native-spike-build
	python3 tools/native-rule-supervision.py

native-worker-startup: native-spike-build
	python3 tools/native-worker-startup.py

go-fuzz:
	python3 -B tools/run_retained.py core-go-FuzzStatusFrame -- sh tools/go.sh test ./internal/ntpdstatus -run '^$$' -fuzz FuzzStatusFrame -fuzztime 5s
	python3 -B tools/run_retained.py core-go-FuzzServices -- sh tools/go.sh test ./internal/inventory -run '^$$' -fuzz FuzzServices -fuzztime 5s
	python3 -B tools/run_retained.py core-go-FuzzWorkerFrame -- sh tools/go.sh test ./internal/pfruleworker -run '^$$' -fuzz FuzzWorkerFrame -fuzztime 5s
	python3 -B tools/run_retained.py core-go-FuzzPFRules -- sh tools/go.sh test ./internal/platform/openbsd -run '^$$' -fuzz FuzzPFRules -fuzztime 5s
	python3 -B tools/run_retained.py core-go-FuzzHistorySelectors -- sh tools/go.sh test ./internal/management -run '^$$' -fuzz FuzzHistorySelectors -fuzztime 5s
	python3 -B tools/run_retained.py core-go-FuzzTrafficDifference -- sh tools/go.sh test ./internal/observation -run '^$$' -fuzz FuzzTrafficDifference -fuzztime 5s
	python3 -B tools/run_retained.py core-go-FuzzDecodeRequest -- sh tools/go.sh test ./internal/pfhelper -run '^$$' -fuzz FuzzDecodeRequest -fuzztime 5s
	python3 -B tools/run_retained.py core-go-FuzzDecodeResponse -- sh tools/go.sh test ./internal/pfhelper -run '^$$' -fuzz FuzzDecodeResponse -fuzztime 5s
	python3 -B tools/run_retained.py core-go-FuzzNativeParsers -- sh tools/go.sh test ./internal/inventory -run '^$$' -fuzz FuzzNativeParsers -fuzztime 5s
	python3 -B tools/run_retained.py core-go-FuzzManagementSelectors -- sh tools/go.sh test ./internal/management -run '^$$' -fuzz FuzzManagementSelectors -fuzztime 5s

.PHONY: native-ntpd-status
native-ntpd-status: native-spike-build
	python3 tools/native-ntpd-status.py

.PHONY: model-race model-fuzz filter-fuzz source-nat-fuzz
model-race:
	python3 -B tools/run_retained.py core-model-race -- sh tools/go.sh test -race -count=1 -timeout=60s ./internal/policy
model-fuzz:
	python3 -B tools/run_retained.py core-go-FuzzModel -- sh tools/go.sh test ./internal/policy -run '^$$' -fuzz '^FuzzModel$$' -fuzztime=3s -parallel=1 -timeout=20s

filter-fuzz:
	python3 -B tools/run_retained.py core-go-FuzzFilter -- sh tools/go.sh test ./internal/policy -run '^$$' -fuzz '^FuzzFilter$$' -fuzztime=3s -parallel=1 -timeout=20s

source-nat-fuzz:
	python3 -B tools/run_retained.py core-go-FuzzSourceNAT -- sh tools/go.sh test ./internal/policy -run '^$$' -fuzz '^FuzzSourceNAT$$' -fuzztime=3s -parallel=1 -timeout=20s

.PHONY: publication-fuzz
publication-fuzz:
	python3 -B tools/run_retained.py core-go-FuzzPublications -- sh tools/go.sh test ./internal/policy -run '^$$' -fuzz '^FuzzPublications$$' -fuzztime=3s -parallel=1 -timeout=20s

.PHONY: policy-change-fuzz
policy-change-fuzz:
	python3 -B tools/run_retained.py core-go-FuzzPolicyChange -- sh tools/go.sh test ./internal/policy -run '^$$' -fuzz '^FuzzPolicyChange$$' -fuzztime=3s -parallel=1 -timeout=20s

.PHONY: deny-sample-fuzz
deny-sample-fuzz:
	python3 -B tools/run_retained.py core-go-FuzzDenySamples -- sh tools/go.sh test ./internal/policy -run '^$$' -fuzz '^FuzzDenySamples$$' -fuzztime=3s -parallel=1 -timeout=20s

# Exact component order; stop on the first failure and cap recursive work at -j1.
.PHONY: monorepo-source-tools monorepo-precommit-tools monorepo-source monorepo-precommit monorepo-full monorepo-tools

monorepo-source-tools:
	@set -eu; for component in . console conformance; do \
		for tool in venv/bin/python3 bin/shellcheck bin/actionlint bin/gitleaks; do \
			test -x "$$component/.tools/$$tool" || { echo "Missing cached tool: $$component/.tools/$$tool" >&2; exit 1; }; \
		done; \
	done

monorepo-precommit-tools:
	@set -eu; for component in . console conformance; do \
		for tool in venv/bin/python3 bin/gitleaks; do \
			test -x "$$component/.tools/$$tool" || { echo "Missing cached tool: $$component/.tools/$$tool" >&2; exit 1; }; \
		done; \
	done

monorepo-source: monorepo-source-tools
	$(MAKE) -j1 check lint secrets
	$(MAKE) -j1 -C console check lint secrets
	$(MAKE) -j1 -C conformance check lint secrets

monorepo-precommit: monorepo-precommit-tools
	$(MAKE) -j1 check secrets
	$(MAKE) -j1 -C console check secrets
	$(MAKE) -j1 -C conformance check secrets

# Preserve each component's exact full CI recipe, including Core native cross-build.
monorepo-full: monorepo-source-tools
	$(MAKE) -j1 check lint test secrets go-check go-race go-fuzz native-spike-build
	$(MAKE) -j1 -C console check lint test secrets go-check go-race go-fuzz
	$(MAKE) -j1 -C conformance check lint test secrets go-check go-race go-fuzz

# Preparation is full-route-only; source/precommit never bootstrap missing tools.
monorepo-tools:
	$(MAKE) -j1 tools go-toolchain
	$(MAKE) -j1 -C console tools go-toolchain
	$(MAKE) -j1 -C conformance tools go-toolchain
