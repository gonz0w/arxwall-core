.PHONY: tools go-toolchain check lint test secrets go-check go-race go-fuzz build native-read native-rules native-services native-history native-forwarding native-forwarding-core native-forwarding-console native-forwarding-pf native-forwarding-rules native-forwarding-admission native-forwarding-active local-composition native-named-checks named-consumers native-ntpd-consumers hooks

tools:
	python3 tools/bootstrap-tools.py

go-toolchain:
	python3 tools/bootstrap-go.py

check:
	sh tools/check-repo.sh

lint:
	.tools/bin/shellcheck tools/check-repo.sh tools/go.sh .githooks/commit-msg .githooks/pre-commit
	PATH="$(CURDIR)/.tools/bin:$$PATH" .tools/bin/actionlint -config-file .github/actionlint.yaml .github/workflows/repository.yml

test:
	python3 -B ../tools/run_retained.py conformance-tools -- .tools/venv/bin/python3 -m unittest discover -s tools/tests -v

secrets:
	.tools/bin/gitleaks dir --redact --no-banner --config .gitleaks.toml .

go-check: build
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-ntpd-check-openbsd-amd64 ./cmd/arxwall-ntpd-check
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-named-check-openbsd-amd64 ./cmd/arxwall-named-check
	@test -z "$$(sh tools/go.sh fmt ./...)"
	sh tools/go.sh vet ./...
	python3 -B ../tools/run_retained.py conformance-go-unit -- sh tools/go.sh test -count=1 ./...
	CGO_ENABLED=0 python3 -B ../tools/run_retained.py conformance-go-static -- sh tools/go.sh test -count=1 ./...
	@mkdir -p .tools/build
	GOOS=openbsd GOARCH=amd64 sh tools/go.sh build -trimpath -o .tools/build/go-smoke-openbsd-amd64 ./tools/go-smoke
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-check-openbsd-amd64 ./cmd/arxwall-check
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-pf-check-openbsd-amd64 ./cmd/arxwall-pf-check
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-rule-check-openbsd-amd64 ./cmd/arxwall-rule-check
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-worker-check-openbsd-amd64 ./cmd/arxwall-worker-check
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-service-check-openbsd-amd64 ./cmd/arxwall-service-check
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-history-check-openbsd-amd64 ./cmd/arxwall-history-check

build:
	sh tools/go.sh build -trimpath -o .tools/build/arxwall-ntpd-check ./cmd/arxwall-ntpd-check
	sh tools/go.sh build -trimpath -o .tools/build/arxwall-named-check ./cmd/arxwall-named-check
	@mkdir -p .tools/build
	sh tools/go.sh build -trimpath -o .tools/build/arxwall-history-check ./cmd/arxwall-history-check
	sh tools/go.sh build -trimpath -o .tools/build/arxwall-check ./cmd/arxwall-check
	sh tools/go.sh build -trimpath -o .tools/build/arxwall-pf-check ./cmd/arxwall-pf-check
	sh tools/go.sh build -trimpath -o .tools/build/arxwall-rule-check ./cmd/arxwall-rule-check
	sh tools/go.sh build -trimpath -o .tools/build/arxwall-worker-check ./cmd/arxwall-worker-check
	sh tools/go.sh build -trimpath -o .tools/build/arxwall-service-check ./cmd/arxwall-service-check
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-forwarding-core-check-openbsd-amd64 ./cmd/arxwall-forwarding-core-check
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-forwarding-console-check-openbsd-amd64 ./cmd/arxwall-forwarding-console-check
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-forwarding-pf-check-openbsd-amd64 ./cmd/arxwall-forwarding-pf-check
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-forwarding-rules-check-openbsd-amd64 ./cmd/arxwall-forwarding-rules-check
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-forwarding-admission-check-openbsd-amd64 ./cmd/arxwall-forwarding-admission-check
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-forwarding-active-check-openbsd-amd64 ./cmd/arxwall-forwarding-active-check

go-race:
	python3 -B ../tools/run_retained.py conformance-go-race -- sh tools/go.sh test -race -count=1 ./...

go-fuzz:
	python3 -B ../tools/run_retained.py conformance-go-FuzzNTPDEvidenceTransitions -- sh tools/go.sh test ./internal/readcheck -run '^$$' -fuzz FuzzNTPDEvidenceTransitions -fuzztime 5s
	python3 -B ../tools/run_retained.py conformance-go-FuzzNamedCheckEnvelopeAndHTML -- sh tools/go.sh test ./internal/readcheck -run '^$$' -fuzz FuzzNamedCheckEnvelopeAndHTML -fuzztime 5s
	python3 -B ../tools/run_retained.py conformance-go-FuzzWorkerFrameAndCleanup -- sh tools/go.sh test ./internal/readcheck -run '^$$' -fuzz FuzzWorkerFrameAndCleanup -fuzztime 5s
	python3 -B ../tools/run_retained.py conformance-go-FuzzKernelCounterAndPublicRows -- sh tools/go.sh test ./internal/readcheck -run '^$$' -fuzz FuzzKernelCounterAndPublicRows -fuzztime 5s
	python3 -B ../tools/run_retained.py conformance-go-FuzzRouteOracleAndPublicTopology -- sh tools/go.sh test ./internal/readcheck -run '^$$' -fuzz FuzzRouteOracleAndPublicTopology -fuzztime 5s
	python3 -B ../tools/run_retained.py conformance-go-FuzzServicePublicAndKernelEnvelope -- sh tools/go.sh test ./internal/readcheck -run '^$$' -fuzz FuzzServicePublicAndKernelEnvelope -fuzztime 5s
	python3 -B ../tools/run_retained.py conformance-go-FuzzPublicEnvelope -- sh tools/go.sh test ./internal/readcheck -run '^$$' -fuzz FuzzPublicEnvelope -fuzztime 5s
	python3 -B ../tools/run_retained.py conformance-go-FuzzHistoryEnvelopeAndHTML -- sh tools/go.sh test ./internal/readcheck -run '^$$' -fuzz FuzzHistoryEnvelopeAndHTML -fuzztime 10s
	python3 -B ../tools/run_retained.py conformance-go-FuzzPFContractAndNativeText -- sh tools/go.sh test ./internal/readcheck -run '^$$' -fuzz FuzzPFContractAndNativeText -fuzztime 5s
	python3 -B ../tools/run_retained.py conformance-go-FuzzRuleEnvelopeAndNativeOracle -- sh tools/go.sh test ./internal/readcheck -run '^$$' -fuzz FuzzRuleEnvelopeAndNativeOracle -fuzztime 5s

native-read:
	python3 tools/native-read.py

native-history:
	python3 tools/native-history.py

native-services:
	python3 tools/native-services.py

native-forwarding:
	python3 tools/native-forwarding.py

native-forwarding-core:
	python3 tools/native-forwarding-core.py

native-forwarding-console:
	python3 tools/native-forwarding-console.py

native-forwarding-pf:
	python3 tools/native-forwarding-pf.py

native-forwarding-rules:
	python3 tools/native-forwarding-rules.py

native-forwarding-admission:
	python3 tools/native-forwarding-admission.py

native-forwarding-active:
	python3 tools/native-forwarding-active.py

native-rules:
	python3 tools/native-rules.py

local-composition: build
	"$$(pwd)/.tools/build/arxwall-check" --disposable --core "$$(cd .. && pwd)/.tools/build/arxwall-core" --control "$$(cd .. && pwd)/.tools/build/arxwallctl" --console "$$(cd ../console && pwd)/.tools/build/arxwall-console"

hooks:
	@echo "Install the shared repository hooks with make -C .. hooks" >&2
	@exit 1

native-named-checks:
	python3 tools/native-named-checks.py

named-consumers: build
	"$$(pwd)/.tools/build/arxwall-named-check" --disposable --core "$$(cd .. && pwd)/.tools/build/arxwall-core" --control "$$(cd .. && pwd)/.tools/build/arxwallctl" --console "$$(cd ../console && pwd)/.tools/build/arxwall-console"

.PHONY: native-ntpd-synchronized
native-ntpd-synchronized:
	python3 tools/native-ntpd-consumers.py --synchronized-loopback

native-ntpd-consumers:
	python3 tools/native-ntpd-consumers.py

.PHONY: native-forwarding-ntpd
native-forwarding-ntpd:
	python3 tools/native-forwarding-ntpd.py

.PHONY: native-resources
native-resources:
	python3 tools/native-resources.py
